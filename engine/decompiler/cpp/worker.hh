#pragma once

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <iomanip>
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
#include "fspec.hh"
#include "funcdata.hh"
#include "printlanguage.hh"
#include "sleigh_arch.hh"

#include "protocol.hh"
#include "target.hh"

namespace reve {

class DecompileWorker {
/// The host cuts longer strings here.
constexpr size_t MAX_STRING_LEN = 512;
constexpr size_t MAX_STRING_NAME = 24;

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

    for (const auto &c : payload.comments) {
    for (const auto &s : payload.strings) registerString(s);

      if (!c.text.empty()) {
        arch_->commentdb->addComment(ghidra::Comment::user2,
                                     ghidra::Address(code_space_, c.func_entry),
                                     ghidra::Address(code_space_, c.addr),
                                     c.text);
      }
    }
  }

  void registerFunction(const FuncInit &fn, ghidra::Scope *existing_scope) {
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
      for (const auto &p : fn.params) {
        pieces.intypes.push_back(resolveType(p.ty));
        pieces.innames.push_back(p.name);
      }
      pieces.firstVarArgSlot =
          (fn.flags & FUNC_VARARGS) != 0 ? static_cast<ghidra::int4>(pieces.intypes.size()) : -1;
      fd->getFuncProto().setPieces(pieces);
      if (!lock_out) {
        fd->getFuncProto().setOutputLock(false);
      }
      if ((fn.flags & FUNC_NORETURN) != 0) {
        fd->getFuncProto().setNoReturn(true);
      }
    } else if ((fn.flags & FUNC_THISCALL) != 0 && arch_->hasModel("__thiscall")) {
      fd->getFuncProto().setModel(arch_->getModel("__thiscall"));
    }
  }

  ghidra::Datatype *resolveType(const std::string &raw) {
    std::string s = raw;
    while (!s.empty() && s.back() == ' ') s.pop_back();
    size_t ptr_depth = 0;
    while (!s.empty() && s.back() == '*') {
      ++ptr_depth;
      s.pop_back();
      while (!s.empty() && s.back() == ' ') s.pop_back();
    }

    ghidra::TypeFactory *tf = arch_->types;
    ghidra::Datatype *base = nullptr;
    if (s == "void") base = tf->getTypeVoid();
    else if (s == "bool") base = tf->getBase(1, ghidra::TYPE_BOOL);
    else if (s == "char") base = tf->getBase(1, ghidra::TYPE_INT, "char");
    else if (s == "uchar" || s == "byte") base = tf->getBase(1, ghidra::TYPE_UINT);
    else if (s == "schar" || s == "sbyte") base = tf->getBase(1, ghidra::TYPE_INT);
    else if (s == "short") base = tf->getBase(2, ghidra::TYPE_INT);
    else if (s == "ushort") base = tf->getBase(2, ghidra::TYPE_UINT);
    else if (s == "int") base = tf->getBase(4, ghidra::TYPE_INT);
    else if (s == "uint") base = tf->getBase(4, ghidra::TYPE_UINT);
    else if (s == "long" || s == "longlong") base = tf->getBase(8, ghidra::TYPE_INT);
    else if (s == "ulong" || s == "ulonglong" || s == "size_t")
      base = tf->getBase(8, ghidra::TYPE_UINT);
    else if (s == "float") base = tf->getBase(4, ghidra::TYPE_FLOAT);
    else if (s == "double") base = tf->getBase(8, ghidra::TYPE_FLOAT);
    else if (s == "undefined1") base = tf->getBase(1, ghidra::TYPE_UNKNOWN);
    else if (s == "undefined2") base = tf->getBase(2, ghidra::TYPE_UNKNOWN);
    else if (s == "undefined4") base = tf->getBase(4, ghidra::TYPE_UNKNOWN);
    else if (s == "undefined8") base = tf->getBase(8, ghidra::TYPE_UNKNOWN);
    else base = ptr_depth > 0 ? tf->getTypeVoid() : tf->getBase(8, ghidra::TYPE_UNKNOWN);

    ghidra::AddrSpace *spc = arch_->getDefaultDataSpace();
    ghidra::uint4 wordsize = spc->getWordSize();
    for (size_t i = 0; i < ptr_depth; ++i) {
      base = tf->getTypePointer(spc->getAddrSize(), base, wordsize);
    }
    return base;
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

      } else {
        arch_->clearAnalysis(fd);
        ghidra::Action *act = arch_->allacts.getCurrent();
        act->reset(*fd);
        act->perform(*fd);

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
        // ScopeInternal::renameSymbol leaves Funcdata::name stale; recreate the FunctionSymbol.
        ghidra::Scope *old_scope = it->second->getScope();
        old_scope->removeSymbol(it->second);
        func_map_.erase(it);
        mit->second.name = new_name;
        registerFunction(mit->second, old_scope);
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
