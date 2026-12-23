#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <sys/time.h>

#include "architecture.hh"
#include "capability.hh"
#include "comment.hh"
#include "database.hh"
#include "dynamic.hh"
#include "fspec.hh"
#include "funcdata.hh"
#include "printlanguage.hh"
#include "sleigh_arch.hh"

#include "protocol.hh"
#include "target.hh"

namespace reve {

/// The host cuts longer strings here.
constexpr size_t MAX_STRING_LEN = 512;
constexpr size_t MAX_STRING_NAME = 24;
const std::string UNDEFINED = "undefined";

class DecompileWorker {
public:
  DecompileWorker(std::string sleigh_home, std::string arch_id, unsigned budget_seconds)
      : sleigh_home_(std::move(sleigh_home)),
        arch_id_(std::move(arch_id)),
        budget_seconds_(budget_seconds) {}

  int run() {
    InitPayload payload;
    if (!channel_.readInitPayload(payload)) return 1;
    if (!initializeArchitecture(payload)) return 3;
    populateSymbols(payload);

    if (!channel_.writeU8(STATUS_OK)) return 1;
    channel_.flush();

    uint8_t cmd = 0;
    while (channel_.readU8(cmd)) {
      if (cmd == CMD_QUIT) return 0;
      if (cmd == CMD_DECOMPILE) {
        if (!handleDecompile()) return 1;
      } else if (cmd == CMD_RENAME) {
        if (!handleRename()) return 1;
      } else if (cmd == CMD_COMMENT) {
        if (!handleComment()) return 1;
      } else if (cmd == CMD_DECLARE) {
        if (!handleDeclare()) return 1;
      } else if (cmd == CMD_FIND_VARIABLES) {
        if (!handleFindVariables()) return 1;
      } else {
        return 1;
      }
    }
    return 0;
  }

private:
  bool initializeArchitecture(InitPayload &payload) {
    ghidra::AttributeId::initialize();
    ghidra::ElementId::initialize();
    ghidra::CapabilityPoint::initializeAll();
    ghidra::ArchitectureCapability::sortCapabilities();

    const std::filesystem::path x86_langs =
        std::filesystem::path(sleigh_home_) / "Ghidra/Processors/x86/data/languages";
    if (std::filesystem::is_directory(x86_langs)) {
      ghidra::SleighArchitecture::specpaths.addDir2Path(x86_langs.string());
    } else {
      ghidra::SleighArchitecture::scanForSleighDirectories(sleigh_home_);
    }

    try {
      arch_ = std::make_unique<SleighTarget>("reve-image",
                                             arch_id_,
                                             &err_sink_,
                                             std::move(payload.segments),
                                             std::move(payload.readonly_ranges));
      ghidra::DocumentStorage store;
      arch_->init(store);
      arch_->allacts.setCurrent("decompile");
      arch_->print->setMarkup(true);
      arch_->print->setPackedOutput(false);
      arch_->print->setMaxLineSize(100);
      code_space_ = arch_->getDefaultCodeSpace();
      global_scope_ = arch_->symboltab->getGlobalScope();
      return true;
    } catch (const ghidra::LowlevelError &e) {
      std::cerr << "init failed: " << e.explain << "\n";
      return false;
    } catch (const std::exception &e) {
      std::cerr << "init failed: " << e.what() << "\n";
      return false;
    }
  }

  void populateSymbols(const InitPayload &payload) {
    func_map_.reserve(payload.funcs.size() * 2 + 1);
    func_meta_.reserve(payload.funcs.size() * 2 + 1);

    for (const auto &fn : payload.funcs) {
      if (func_map_.count(fn.entry) != 0) continue;
      try {
        registerFunction(fn, nullptr);
        func_meta_.emplace(fn.entry, fn);
      } catch (const ghidra::LowlevelError &) {
      }
    }

    for (const auto &g : payload.globals) {
      if (g.name.empty() || func_map_.count(g.addr) != 0) continue;
      try {
        ghidra::Address addr(code_space_, g.addr);
        if (global_scope_->queryContainer(addr, 1, ghidra::Address()) != nullptr) continue;
        ghidra::int4 sz = static_cast<ghidra::int4>(
            std::clamp<uint32_t>(g.size == 0 ? 8 : g.size, 1, 8));
        ghidra::Datatype *dt = arch_->types->getBase(sz, ghidra::TYPE_UNKNOWN);
        global_scope_->addSymbol(g.name, dt, addr, ghidra::Address());
      } catch (const ghidra::LowlevelError &) {
      }
    }

    for (const auto &s : payload.strings) registerString(s);

    for (const auto &c : payload.comments) {
      if (!c.text.empty()) {
        arch_->commentdb->addComment(ghidra::Comment::user2,
                                     ghidra::Address(code_space_, c.func_entry),
                                     ghidra::Address(code_space_, c.addr),
                                     c.text);
      }
    }
  }

  /// Gives the string a symbol, which is how the decompiler tells its address from a number.
  void registerString(const StringInit &string) {
    try {
      ghidra::Address addr(code_space_, string.addr);
      arch_->strings().add(addr, string.text, string.text.size() >= MAX_STRING_LEN);
      if (global_scope_->queryContainer(addr, 1, ghidra::Address()) != nullptr) return;
      std::ostringstream name;
      name << "s_";
      for (char c : string.text.substr(0, MAX_STRING_NAME)) {
        name << (std::isalnum(static_cast<unsigned char>(c)) != 0 ? c : '_');
      }
      name << '_' << std::hex << std::setw(8) << std::setfill('0') << string.addr;
      ghidra::TypeFactory *tf = arch_->types;
      ghidra::Datatype *type =
          tf->getTypeArray(static_cast<ghidra::int4>(string.text.size()), tf->getTypeChar(1));
      global_scope_->addSymbol(name.str(), type, addr, ghidra::Address());
    } catch (const ghidra::LowlevelError &) {
    }
  }

  void registerFunction(const FuncInit &fn, ghidra::Scope *existing_scope) {
    ghidra::Scope *scope = existing_scope;
    if (scope == nullptr) {
      scope = global_scope_;
      for (const auto &part : fn.ns) {
        if (part.empty() || part == "<EXTERNAL>") continue;
        auto key = std::make_pair(scope, part);
        auto sit = sub_scopes_.find(key);
        if (sit != sub_scopes_.end()) {
          scope = sit->second;
        } else {
          ghidra::uint8 scope_id = next_scope_id_++;
          ghidra::Scope *created = arch_->symboltab->findCreateScope(scope_id, part, scope);
          sub_scopes_.emplace(std::move(key), created);
          scope = created;
        }
      }
      if (scope != global_scope_) {
        arch_->symboltab->addRange(scope, code_space_, fn.entry, fn.entry);
      }
    }

    ghidra::FunctionSymbol *fsym =
        scope->addFunction(ghidra::Address(code_space_, fn.entry), fn.name);
    if (fsym == nullptr) return;

    func_map_[fn.entry] = fsym;
    ghidra::Funcdata *fd = fsym->getFunction();
    if (fd == nullptr) return;

    for (uint64_t call : fn.call_returns) {
      fd->getOverride().insertFlowOverride(ghidra::Address(code_space_, call), "callreturn");
    }
    for (const auto &sw : fn.unbounded_switches) {
      std::vector<ghidra::Address> cases;
      for (uint64_t target : sw.cases) cases.emplace_back(code_space_, target);
      fd->installJumpTable(ghidra::Address(code_space_, sw.jump))
          ->setOverride(cases, ghidra::Address(), 0, 0);
    }
    if ((fn.flags & FUNC_NORETURN) != 0) {
      fd->getFuncProto().setNoReturn(true);
    }
    if ((fn.flags & FUNC_HAS_PROTO) != 0) {
      ghidra::PrototypePieces pieces;
      pieces.model = ((fn.flags & FUNC_THISCALL) != 0 && arch_->hasModel("__thiscall"))
                         ? arch_->getModel("__thiscall")
                         : arch_->defaultfp;
      pieces.name = fn.name;
      bool lock_out = !fn.ret_type.empty() && fn.ret_type != "undefined";
      pieces.outtype = lock_out ? resolveType(fn.ret_type) : arch_->types->getTypeVoid();
      bool has_storage = !fn.params.empty() && !fn.params.front().space.empty();
      for (const auto &p : fn.params) {
        if (has_storage) break;
        pieces.intypes.push_back(resolveType(p.ty));
        pieces.innames.push_back(p.name);
      }
      pieces.firstVarArgSlot =
          (fn.flags & FUNC_VARARGS) != 0 ? static_cast<ghidra::int4>(pieces.intypes.size()) : -1;
      fd->getFuncProto().setPieces(pieces);
      if (has_storage) placeParameters(fd->getFuncProto(), fn.params);
      if (!lock_out) {
        fd->getFuncProto().setOutputLock(false);
      }
      if ((fn.flags & FUNC_NORETURN) != 0) {
        fd->getFuncProto().setNoReturn(true);
      }
    } else if ((fn.flags & FUNC_THISCALL) != 0 && arch_->hasModel("__thiscall")) {
      fd->getFuncProto().setModel(arch_->getModel("__thiscall"));
    }
    registerVariables(*fd, fn.variables);
  }

  void placeParameters(ghidra::FuncProto &proto, const std::vector<ParamInit> &params) {
    proto.setInputLock(false);
    ghidra::int4 slot = 0;
    for (const auto &param : params) {
      ghidra::ParameterPieces piece;
      piece.addr = ghidra::Address(arch_->getSpaceByName(param.space), param.offset);
      piece.type = resolveType(param.ty);
      piece.flags = ghidra::ParameterPieces::namelock | ghidra::ParameterPieces::typelock;
      proto.setParam(slot++, param.name, piece);
    }
    proto.setInputLock(true);
  }

  void registerVariables(ghidra::Funcdata &fd, const std::vector<VariableInit> &variables) {
    if (variables.empty()) return;
    ghidra::ScopeLocal *locals = fd.getScopeLocal();
    for (const auto &variable : variables) {
      ghidra::Datatype *type = resolveType(variable.ty);
      ghidra::Address use;
      if (variable.has_use_point) use = ghidra::Address(code_space_, variable.use_point);
      ghidra::Symbol *symbol = nullptr;
      if (variable.hash != 0) {
        symbol = locals->addDynamicSymbol(variable.name, type, use, variable.hash);
      } else if (ghidra::AddrSpace *space = arch_->getSpaceByName(variable.space)) {
        ghidra::Address storage(space, variable.offset);
        symbol = locals->addSymbol(variable.name, type, storage, use)->getSymbol();
      }
      if (symbol == nullptr) continue;
      locals->setAttribute(symbol, ghidra::Varnode::namelock);
      if (!isUndefined(variable.ty)) locals->setAttribute(symbol, ghidra::Varnode::typelock);
    }
    // Decoding ends by making recommendations of the names without a type. A locked type would
    // change the code around the variable.
    std::istringstream nothing("<symbollist/>");
    ghidra::XmlDecode decoder(arch_.get());
    decoder.ingestStream(nothing);
    locals->decode(decoder);
  }

  static bool isUndefined(const std::string &type) {
    return type.rfind(UNDEFINED, 0) == 0 &&
           type.find_first_not_of("0123456789", UNDEFINED.size()) == std::string::npos;
  }

  /// Reads `name`, `type *` and `type[count]`. A pointer can lead to a type nothing defines.
  ghidra::Datatype *resolveType(std::string text, bool is_target = false) {
    static const std::map<std::string, std::string> aliases = {
        {"uchar", "byte"},      {"schar", "sbyte"},  {"longlong", "long"},
        {"ulonglong", "ulong"}, {"size_t", "ulong"},
    };
    ghidra::TypeFactory *types = arch_->types;
    while (!text.empty() && text.back() == ' ') text.pop_back();
    if (!text.empty() && text.back() == '*') {
      text.pop_back();
      ghidra::AddrSpace *space = arch_->getDefaultDataSpace();
      return types->getTypePointer(space->getAddrSize(), resolveType(text, true),
                                   space->getWordSize());
    }
    size_t open = text.rfind('[');
    if (open != std::string::npos && text.back() == ']') {
      int count = std::atoi(text.c_str() + open + 1);
      return types->getTypeArray(std::max(count, 1), resolveType(text.substr(0, open)));
    }
    auto alias = aliases.find(text);
    if (alias != aliases.end()) text = alias->second;
    if (ghidra::Datatype *known = types->findByName(text)) return known;
    if (text.rfind(UNDEFINED, 0) == 0) {
      int size = std::atoi(text.c_str() + UNDEFINED.size());
      return types->getBase(size > 0 ? size : 8, ghidra::TYPE_UNKNOWN);
    }
    if (!is_target) return types->getBase(8, ghidra::TYPE_UNKNOWN);
    if (isIdentifier(text)) return types->getTypeStruct(text);
    return types->getTypeVoid();
  }

  /// Writes a type so that `resolveType` reads it back.
  static std::string typeText(const ghidra::Datatype *type) {
    if (const auto *pointer = dynamic_cast<const ghidra::TypePointer *>(type)) {
      return typeText(pointer->getPtrTo()) + " *";
    }
    if (const auto *array = dynamic_cast<const ghidra::TypeArray *>(type)) {
      return typeText(array->getBase()) + "[" + std::to_string(array->numElements()) + "]";
    }
    if (type->getMetatype() == ghidra::TYPE_CODE) return "code";
    if (!type->getName().empty()) return type->getName();
    return UNDEFINED + std::to_string(type->getSize());
  }

  static bool isIdentifier(const std::string &s) {
    return !s.empty() && std::isdigit(static_cast<unsigned char>(s.front())) == 0 &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isalnum(c) != 0 || c == '_'; });
  }

  /// Counts the time spent working and not waiting, so a busy machine does not fail functions.
  static void limitProcessorTime(unsigned seconds) {
    itimerval budget = {};
    budget.it_value.tv_sec = seconds;
    setitimer(ITIMER_PROF, &budget, nullptr);
  }

  void analyze(ghidra::Funcdata &fd) {
    arch_->clearAnalysis(&fd);
    ghidra::Action *action = arch_->allacts.getCurrent();
    action->reset(fd);
    action->perform(fd);
  }

  bool handleDecompile() {
    uint64_t entry = 0;
    if (!channel_.readU64(entry)) return false;

    std::string payload;
    std::vector<std::pair<uint32_t, uint64_t>> op_addrs;
    uint8_t status = STATUS_ERR;

    // SIGPROF's default action ends the worker; the host reports the function as timed out.
    limitProcessorTime(budget_seconds_);
    try {
      ghidra::Funcdata *fd = nullptr;
      auto it = func_map_.find(entry);
      if (it != func_map_.end() && it->second != nullptr) {
        fd = it->second->getFunction();
      } else {
        fd = global_scope_->queryFunction(ghidra::Address(code_space_, entry));
      }

      if (fd == nullptr) {
        payload = "No function registered at requested entry address.";
      } else {
        analyze(*fd);
        if (!fd->isProcComplete()) {
          payload = "Decompilation did not complete.";
        } else {
          for (auto oit = fd->beginOpAll(); oit != fd->endOpAll(); ++oit) {
            const ghidra::PcodeOp *op = oit->second;
            if (op != nullptr) {
              const ghidra::Address &oaddr = op->getAddr();
              if (!oaddr.isInvalid() && oaddr.getSpace() == code_space_) {
                op_addrs.emplace_back(static_cast<uint32_t>(op->getTime()), oaddr.getOffset());
              }
            }
          }

          dropOverrideWarnings(fd->getAddress());
          std::ostringstream ss;
          arch_->print->setOutputStream(&ss);
          arch_->print->setMarkup(true);
          arch_->print->setPackedOutput(false);
          arch_->print->docFunction(fd);
          payload = ss.str();
          status = STATUS_OK;
        }
        arch_->clearAnalysis(fd);
      }
    } catch (const ghidra::LowlevelError &e) {
      payload = e.explain;
      auto it = func_map_.find(entry);
      if (it != func_map_.end() && it->second != nullptr) {
        try {
          arch_->clearAnalysis(it->second->getFunction());
        } catch (...) {
        }
      }
    } catch (const std::exception &e) {
      payload = e.what();
    }
    limitProcessorTime(0);

    if (!channel_.writeU8(status) || !channel_.writeString(payload)) return false;
    if (!channel_.writeU32(static_cast<uint32_t>(op_addrs.size()))) return false;
    for (const auto &pair : op_addrs) {
      if (!channel_.writeU32(pair.first) || !channel_.writeU64(pair.second)) return false;
    }
    channel_.flush();
    return true;
  }

  /// The decompiler notes each switch whose cases it was given, which no user has overridden here.
  void dropOverrideWarnings(const ghidra::Address &entry) {
    std::vector<ghidra::Comment *> notes;
    for (auto it = arch_->commentdb->beginComment(entry); it != arch_->commentdb->endComment(entry);
         ++it) {
      if ((*it)->getText().find("Switch is manually overridden") != std::string::npos) {
        notes.push_back(*it);
      }
    }
    for (ghidra::Comment *note : notes) arch_->commentdb->deleteComment(note);
  }

  /// Recreates the symbol: ScopeInternal::renameSymbol leaves Funcdata::name stale, and locals keep
  /// what they were given.
  void registerAgain(const FuncInit &fn) {
    auto it = func_map_.find(fn.entry);
    ghidra::Scope *scope = it->second->getScope();
    scope->removeSymbol(it->second);
    func_map_.erase(it);
    registerFunction(fn, scope);
  }

  bool handleDeclare() {
    FuncInit declared;
    if (!channel_.readU64(declared.entry) || !channel_.readU8(declared.flags) ||
        !channel_.readPrototype(declared) || !channel_.readVariables(declared.variables)) {
      return false;
    }
    uint8_t status = STATUS_OK;
    try {
      auto meta = func_meta_.find(declared.entry);
      if (meta != func_meta_.end() && func_map_.count(declared.entry) != 0) {
        constexpr uint8_t PROTOTYPE = FUNC_HAS_PROTO | FUNC_VARARGS;
        FuncInit &fn = meta->second;
        fn.flags = static_cast<uint8_t>((fn.flags & ~PROTOTYPE) | (declared.flags & PROTOTYPE));
        fn.ret_type = std::move(declared.ret_type);
        fn.params = std::move(declared.params);
        fn.variables = std::move(declared.variables);
        registerAgain(fn);
      }
    } catch (...) {
      status = STATUS_ERR;
    }
    if (!channel_.writeU8(status)) return false;
    channel_.flush();
    return true;
  }

  struct FoundVariable {
    uint8_t kind = FOUND_NOTHING;
    uint32_t index = 0;
    FuncInit prototype;
    VariableInit local;
  };

  /// Decompiles the function to tell which variables go by the names in its C.
  bool handleFindVariables() {
    uint64_t entry = 0;
    uint32_t count = 0;
    if (!channel_.readU64(entry) || !channel_.readU32(count)) return false;
    std::vector<std::string> names(count);
    for (auto &name : names) {
      if (!channel_.readString(name)) return false;
    }

    std::vector<FoundVariable> found(count);
    limitProcessorTime(budget_seconds_);
    try {
      auto it = func_map_.find(entry);
      ghidra::Funcdata *fd = it == func_map_.end() ? nullptr : it->second->getFunction();
      if (fd != nullptr) {
        analyze(*fd);
        for (size_t i = 0; i < names.size(); ++i) {
          try {
            found[i] = findVariable(*fd, names[i]);
          } catch (const ghidra::LowlevelError &) {
            // It could not be found again in the next decompilation.
          }
        }
        arch_->clearAnalysis(fd);
      }
    } catch (...) {
      found.assign(count, {});
    }
    limitProcessorTime(0);

    for (const auto &variable : found) {
      if (!channel_.writeU8(variable.kind)) return false;
      if (variable.kind == FOUND_PARAMETER &&
          (!channel_.writeU32(variable.index) || !channel_.writePrototype(variable.prototype))) {
        return false;
      }
      if (variable.kind == FOUND_LOCAL && !channel_.writeVariable(variable.local)) return false;
    }
    channel_.flush();
    return true;
  }

  static FoundVariable findVariable(ghidra::Funcdata &fd, const std::string &name) {
    FoundVariable out;
    std::vector<ghidra::Symbol *> symbols;
    fd.getScopeLocal()->findByName(name, symbols);
    if (symbols.size() != 1) return out;
    ghidra::Symbol *symbol = symbols.front();
    if (symbol->getCategory() == ghidra::Symbol::function_parameter) {
      out.index = symbol->getCategoryIndex();
      out.prototype = prototypeOf(fd);
      if (out.index < out.prototype.params.size()) out.kind = FOUND_PARAMETER;
    } else {
      settleConflict(fd, symbol);
      out.local = variableOf(*symbol);
      out.kind = FOUND_LOCAL;
    }
    return out;
  }

  /// Several variables can be written to the same storage by one instruction. Such a variable is
  /// told apart by the hash of one of its values.
  static void settleConflict(ghidra::Funcdata &fd, ghidra::Symbol *symbol) {
    if (!symbol->getFirstWholeMap()->isConflict()) return;
    for (auto it = fd.beginLoc(); it != fd.endLoc(); ++it) {
      if ((*it)->isAnnotation() || (*it)->getHigh()->getSymbol() != symbol) continue;
      ghidra::Varnode *value = (*it)->getHigh()->getNameRepresentative();
      ghidra::DynamicHash hash;
      hash.uniqueHash(value, &fd);
      if (hash.getHash() == 0) break;
      return fd.remapDynamicVarnode(value, symbol, value->getUsePoint(fd), hash.getHash());
    }
    throw ghidra::LowlevelError("No value tells the variable apart.");
  }

  static FuncInit prototypeOf(const ghidra::Funcdata &fd) {
    const ghidra::FuncProto &proto = fd.getFuncProto();
    FuncInit out;
    out.flags = static_cast<uint8_t>(FUNC_HAS_PROTO | (proto.isDotdotdot() ? FUNC_VARARGS : 0));
    out.ret_type = proto.isOutputLocked() ? typeText(proto.getOutputType()) : UNDEFINED;
    for (ghidra::int4 i = 0; i < proto.numParams(); ++i) {
      const ghidra::ProtoParameter *param = proto.getParam(i);
      bool is_chosen = param->isTypeLocked() && !param->isSizeTypeLocked();
      ghidra::Address storage = param->getAddress();
      out.params.push_back({keptType(param->getType(), is_chosen), param->getName(),
                            storage.getSpace()->getName(), storage.getOffset()});
    }
    return out;
  }

  /// An undefined type fixes the size alone, and leaves the rest for the decompiler to infer.
  static std::string keptType(const ghidra::Datatype *type, bool is_chosen) {
    bool is_scalar = type->getMetatype() != ghidra::TYPE_ARRAY &&
                     type->getMetatype() != ghidra::TYPE_STRUCT;
    return is_scalar && !is_chosen ? UNDEFINED + std::to_string(type->getSize()) : typeText(type);
  }

  static VariableInit variableOf(const ghidra::Symbol &symbol) {
    VariableInit out;
    out.name = symbol.getName();
    const ghidra::Datatype *type = symbol.getType();
    out.ty = symbol.isTypeLocked() ? typeText(type) : UNDEFINED + std::to_string(type->getSize());
    const ghidra::SymbolEntry *entry = symbol.getMapEntry(0);
    if (const auto *dynamic = dynamic_cast<const ghidra::DynamicEntry *>(entry)) {
      out.hash = dynamic->getHash();
    } else if (const auto *mapped = dynamic_cast<const ghidra::MapEntry *>(entry)) {
      out.space = mapped->getAddr().getSpace()->getName();
      out.offset = mapped->getAddr().getOffset();
    }
    ghidra::Address use = entry->getFirstUseAddress();
    out.has_use_point = !use.isInvalid();
    if (out.has_use_point) out.use_point = use.getOffset();
    return out;
  }

  bool handleRename() {
    uint64_t entry = 0;
    std::string new_name;
    if (!channel_.readU64(entry) || !channel_.readString(new_name)) return false;

    uint8_t status = STATUS_OK;
    try {
      auto it = func_map_.find(entry);
      auto mit = func_meta_.find(entry);
      if (it != func_map_.end() && it->second != nullptr && mit != func_meta_.end() &&
          !new_name.empty()) {
        mit->second.name = new_name;
        registerAgain(mit->second);
      }
    } catch (...) {
      status = STATUS_ERR;
    }

    if (!channel_.writeU8(status)) return false;
    channel_.flush();
    return true;
  }

  bool handleComment() {
    uint64_t func_entry = 0;
    uint64_t addr = 0;
    std::string text;
    if (!channel_.readU64(func_entry) || !channel_.readU64(addr) || !channel_.readString(text)) {
      return false;
    }

    uint8_t status = STATUS_OK;
    try {
      ghidra::Address fad(code_space_, func_entry);
      ghidra::Address cad(code_space_, addr);
      std::vector<ghidra::Comment *> to_delete;
      for (auto it = arch_->commentdb->beginComment(fad);
           it != arch_->commentdb->endComment(fad); ++it) {
        ghidra::Comment *c = *it;
        if (c != nullptr && c->getAddr() == cad && c->getType() == ghidra::Comment::user2) {
          to_delete.push_back(c);
        }
      }
      for (ghidra::Comment *c : to_delete) {
        arch_->commentdb->deleteComment(c);
      }
      if (!text.empty()) {
        arch_->commentdb->addComment(ghidra::Comment::user2, fad, cad, text);
      }
    } catch (...) {
      status = STATUS_ERR;
    }

    if (!channel_.writeU8(status)) return false;
    channel_.flush();
    return true;
  }

  std::string sleigh_home_;
  std::string arch_id_;
  unsigned budget_seconds_ = 0;
  BinaryChannel channel_;
  std::ostringstream err_sink_;
  std::unique_ptr<SleighTarget> arch_;
  ghidra::AddrSpace *code_space_ = nullptr;
  ghidra::Scope *global_scope_ = nullptr;
  std::unordered_map<uint64_t, ghidra::FunctionSymbol *> func_map_;
  std::unordered_map<uint64_t, FuncInit> func_meta_;
  std::map<std::pair<ghidra::Scope *, std::string>, ghidra::Scope *> sub_scopes_;
  ghidra::uint8 next_scope_id_ = 1;
};

} // namespace reve
