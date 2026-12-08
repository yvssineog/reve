// Standalone native Sleigh decompiler worker bridging Rust (`reve-native`) directly to
// Ghidra's Apache-2.0 C++ `SleighArchitecture` decompiler — zero JVM, zero headless Ghidra.

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "architecture.hh"
#include "capability.hh"
#include "comment.hh"
#include "database.hh"
#include "fspec.hh"
#include "funcdata.hh"
#include "loadimage.hh"
#include "printlanguage.hh"
#include "sleigh_arch.hh"
#include "varnode.hh"

using namespace ghidra;

namespace {

struct Segment {
  uint64_t vaddr = 0;
  uint64_t mem_size = 0;
  uint8_t flags = 0;
  std::vector<uint8_t> data;
};

struct AddrRange {
  uint64_t start = 0;
  uint64_t end = 0; // inclusive
};

struct ParamInit {
  std::string ty;
  std::string name;
};

struct FuncInit {
  uint64_t entry = 0;
  uint8_t flags = 0; // bit 0 = noreturn, bit 1 = thunk, bit 2 = thiscall, bit 3 = has_proto, bit 4 = varargs
  std::vector<std::string> ns;
  std::string name;
  std::string ret_type;
  std::vector<ParamInit> params;
};

struct GlobalInit {
  uint64_t addr = 0;
  uint32_t size = 0;
  std::string name;
};

struct CommentInit {
  uint64_t func_entry = 0;
  uint64_t addr = 0;
  std::string text;
};

bool read_exact(void *buf, size_t n) {
  if (n == 0) return true;
  std::cin.read(reinterpret_cast<char *>(buf), static_cast<std::streamsize>(n));
  return std::cin.gcount() == static_cast<std::streamsize>(n);
}

bool write_exact(const void *buf, size_t n) {
  if (n == 0) return true;
  std::cout.write(reinterpret_cast<const char *>(buf), static_cast<std::streamsize>(n));
  return std::cout.good();
}

bool read_u8(uint8_t &v) { return read_exact(&v, 1); }
bool read_u32(uint32_t &v) { return read_exact(&v, 4); }
bool read_u64(uint64_t &v) { return read_exact(&v, 8); }

bool read_string(std::string &out) {
  uint32_t len = 0;
  if (!read_u32(len)) return false;
  out.resize(len);
  return read_exact(out.data(), len);
}

bool write_u8(uint8_t v) { return write_exact(&v, 1); }
bool write_u32(uint32_t v) { return write_exact(&v, 4); }
bool write_u64(uint64_t v) { return write_exact(&v, 8); }

bool write_string(const std::string &s) {
  uint32_t len = static_cast<uint32_t>(s.size());
  return write_u32(len) && write_exact(s.data(), len);
}

class ReveLoadImage : public LoadImage {
  std::vector<Segment> segments;
  std::vector<AddrRange> readonly_ranges;
  AddrSpace *code_space = nullptr;

public:
  ReveLoadImage(std::string fname, std::vector<Segment> segs, std::vector<AddrRange> ro)
      : LoadImage(std::move(fname)),
        segments(std::move(segs)),
        readonly_ranges(std::move(ro)) {}

  void attachToSpace(AddrSpace *spc) { code_space = spc; }

  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    if (size <= 0) return;
    uint64_t cur = addr.getOffset();
    int4 remaining = size;
    uint1 *dst = ptr;
    bool hit_any = false;

    while (remaining > 0) {
      const Segment *found = nullptr;
      for (const auto &seg : segments) {
        if (cur >= seg.vaddr && cur < seg.vaddr + seg.mem_size) {
          found = &seg;
          break;
        }
      }
      if (found == nullptr) {
        if (!hit_any) {
          std::ostringstream msg;
          msg << "Address out of loaded image: 0x" << std::hex << cur;
          throw DataUnavailError(msg.str());
        }
        std::memset(dst, 0, static_cast<size_t>(remaining));
        return;
      }
      hit_any = true;
      uint64_t seg_off = cur - found->vaddr;
      uint64_t seg_avail = found->mem_size - seg_off;
      uint64_t chunk = std::min<uint64_t>(static_cast<uint64_t>(remaining), seg_avail);
      if (seg_off < found->data.size()) {
        uint64_t file_avail = found->data.size() - seg_off;
        uint64_t copy_n = std::min<uint64_t>(chunk, file_avail);
        std::memcpy(dst, found->data.data() + seg_off, static_cast<size_t>(copy_n));
        if (copy_n < chunk) {
          std::memset(dst + copy_n, 0, static_cast<size_t>(chunk - copy_n));
        }
      } else {
        std::memset(dst, 0, static_cast<size_t>(chunk));
      }
      dst += chunk;
      cur += chunk;
      remaining -= static_cast<int4>(chunk);
    }
  }

  void getReadonly(RangeList &list) const override {
    if (code_space == nullptr) return;
    for (const auto &r : readonly_ranges) {
      if (r.start <= r.end) {
        list.insertRange(code_space, r.start, r.end);
      }
    }
  }

  std::string getArchType(void) const override { return "reve-elf"; }
  void adjustVma(long /*adjust*/) override {}
};

class ReveArchitecture : public SleighArchitecture {
  std::vector<Segment> init_segments;
  std::vector<AddrRange> init_readonly;
  ReveLoadImage *reve_loader = nullptr;

protected:
  void buildLoader(DocumentStorage & /*store*/) override {
    collectSpecFiles(*errorstream);
    auto ldr = std::make_unique<ReveLoadImage>(
        getFilename(), std::move(init_segments), std::move(init_readonly));
    reve_loader = ldr.get();
    loader = ldr.release();
  }

  void resolveArchitecture(void) override {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }

  // Match Ghidra GUI's x86-64 core type names (`undefined1`..`undefined8`, `uint`, `ulong`,
  // `byte`, `ushort`, `float`, `double`) rather than standalone console `xunknown*`/`uint4`.
  void buildCoreTypes(DocumentStorage & /*store*/) override {
    types->setCoreType("void", 1, TYPE_VOID, false);
    types->setCoreType("bool", 1, TYPE_BOOL, false);
    types->setCoreType("byte", 1, TYPE_UINT, false);
    types->setCoreType("ushort", 2, TYPE_UINT, false);
    types->setCoreType("uint", 4, TYPE_UINT, false);
    types->setCoreType("ulong", 8, TYPE_UINT, false);
    types->setCoreType("sbyte", 1, TYPE_INT, false);
    types->setCoreType("short", 2, TYPE_INT, false);
    types->setCoreType("int", 4, TYPE_INT, false);
    types->setCoreType("long", 8, TYPE_INT, false);
    types->setCoreType("float", 4, TYPE_FLOAT, false);
    types->setCoreType("double", 8, TYPE_FLOAT, false);
    types->setCoreType("float10", 10, TYPE_FLOAT, false);
    types->setCoreType("float16", 16, TYPE_FLOAT, false);
    types->setCoreType("undefined1", 1, TYPE_UNKNOWN, false);
    types->setCoreType("undefined2", 2, TYPE_UNKNOWN, false);
    types->setCoreType("undefined4", 4, TYPE_UNKNOWN, false);
    types->setCoreType("undefined8", 8, TYPE_UNKNOWN, false);
    types->setCoreType("code", 1, TYPE_CODE, false);
    types->setCoreType("char", 1, TYPE_INT, true);
    types->setCoreType("wchar16", 2, TYPE_INT, true);
    types->setCoreType("wchar32", 4, TYPE_INT, true);
    types->cacheCoreTypes();
  }

  void postSpecFile(void) override {
    Architecture::postSpecFile();
    if (reve_loader != nullptr) {
      reve_loader->attachToSpace(getDefaultCodeSpace());
      RangeList ro;
      reve_loader->getReadonly(ro);
      for (auto it = ro.begin(); it != ro.end(); ++it) {
        symboltab->setPropertyRange(Varnode::readonly, *it);
      }
    }
  }

public:
  ReveArchitecture(const std::string &fname,
                   const std::string &targ,
                   std::ostream *estream,
                   std::vector<Segment> segs,
                   std::vector<AddrRange> ro)
      : SleighArchitecture(fname, targ, estream),
        init_segments(std::move(segs)),
        init_readonly(std::move(ro)) {}
};

constexpr uint8_t CMD_QUIT = 0;
constexpr uint8_t CMD_DECOMPILE = 1;
constexpr uint8_t CMD_RENAME = 2;
constexpr uint8_t CMD_COMMENT = 3;

constexpr uint8_t STATUS_OK = 1;
constexpr uint8_t STATUS_ERR = 2;

Datatype *resolve_type(Architecture *arch, const std::string &raw) {
  std::string s = raw;
  while (!s.empty() && s.back() == ' ') s.pop_back();
  size_t ptr_depth = 0;
  while (!s.empty() && s.back() == '*') {
    ++ptr_depth;
    s.pop_back();
    while (!s.empty() && s.back() == ' ') s.pop_back();
  }
  TypeFactory *tf = arch->types;
  Datatype *base = nullptr;
  if (s == "void") base = tf->getTypeVoid();
  else if (s == "bool") base = tf->getBase(1, TYPE_BOOL);
  else if (s == "char") base = tf->getBase(1, TYPE_INT, "char");
  else if (s == "uchar" || s == "byte") base = tf->getBase(1, TYPE_UINT);
  else if (s == "schar" || s == "sbyte") base = tf->getBase(1, TYPE_INT);
  else if (s == "short") base = tf->getBase(2, TYPE_INT);
  else if (s == "ushort") base = tf->getBase(2, TYPE_UINT);
  else if (s == "int") base = tf->getBase(4, TYPE_INT);
  else if (s == "uint") base = tf->getBase(4, TYPE_UINT);
  else if (s == "long" || s == "longlong") base = tf->getBase(8, TYPE_INT);
  else if (s == "ulong" || s == "ulonglong" || s == "size_t") base = tf->getBase(8, TYPE_UINT);
  else if (s == "float") base = tf->getBase(4, TYPE_FLOAT);
  else if (s == "double") base = tf->getBase(8, TYPE_FLOAT);
  else if (s == "undefined1") base = tf->getBase(1, TYPE_UNKNOWN);
  else if (s == "undefined2") base = tf->getBase(2, TYPE_UNKNOWN);
  else if (s == "undefined4") base = tf->getBase(4, TYPE_UNKNOWN);
  else if (s == "undefined8") base = tf->getBase(8, TYPE_UNKNOWN);
  else if (s == "undefined" || s.empty()) {
    base = ptr_depth > 0 ? tf->getTypeVoid() : tf->getBase(8, TYPE_UNKNOWN);
  } else {
    // Unknown struct/class name (e.g. FILE, string, Range): represent pointer targets as void
    // so `FILE *` / `string *` become clean `void *` pointers of width 8.
    base = ptr_depth > 0 ? tf->getTypeVoid() : tf->getBase(8, TYPE_UNKNOWN);
  }
  AddrSpace *spc = arch->getDefaultDataSpace();
  uint4 wordsize = spc->getWordSize();
  for (size_t i = 0; i < ptr_depth; ++i) {
    base = tf->getTypePointer(spc->getAddrSize(), base, wordsize);
  }
  return base;
}

} // namespace

int main(int argc, char **argv) {
  std::ios::sync_with_stdio(false);
  std::cin.tie(nullptr);

  if (argc < 3) {
    std::cerr << "usage: reve-decompile-worker <sleigh_home> <arch_id>\n";
    return 2;
  }
  const std::string sleigh_home = argv[1];
  const std::string arch_id = argv[2];

  // Read initialization payload from Rust parent.
  uint32_t num_segments = 0;
  if (!read_u32(num_segments)) return 1;
  std::vector<Segment> segments(num_segments);
  for (uint32_t i = 0; i < num_segments; ++i) {
    uint32_t data_len = 0;
    if (!read_u64(segments[i].vaddr) || !read_u64(segments[i].mem_size) ||
        !read_u8(segments[i].flags) || !read_u32(data_len)) {
      return 1;
    }
    segments[i].data.resize(data_len);
    if (!read_exact(segments[i].data.data(), data_len)) return 1;
  }

  uint32_t num_ro = 0;
  if (!read_u32(num_ro)) return 1;
  std::vector<AddrRange> readonly_ranges(num_ro);
  for (uint32_t i = 0; i < num_ro; ++i) {
    if (!read_u64(readonly_ranges[i].start) || !read_u64(readonly_ranges[i].end)) {
      return 1;
    }
  }

  uint32_t num_funcs = 0;
  if (!read_u32(num_funcs)) return 1;
  std::vector<FuncInit> funcs(num_funcs);
  for (uint32_t i = 0; i < num_funcs; ++i) {
    uint32_t ns_len = 0;
    if (!read_u64(funcs[i].entry) || !read_u8(funcs[i].flags) || !read_u32(ns_len)) {
      return 1;
    }
    funcs[i].ns.resize(ns_len);
    for (uint32_t j = 0; j < ns_len; ++j) {
      if (!read_string(funcs[i].ns[j])) return 1;
    }
    if (!read_string(funcs[i].name)) return 1;
    if ((funcs[i].flags & 8u) != 0) {
      uint32_t param_len = 0;
      if (!read_string(funcs[i].ret_type) || !read_u32(param_len)) return 1;
      funcs[i].params.resize(param_len);
      for (uint32_t p = 0; p < param_len; ++p) {
        if (!read_string(funcs[i].params[p].ty) || !read_string(funcs[i].params[p].name)) {
          return 1;
        }
      }
    }
  }

  uint32_t num_globals = 0;
  if (!read_u32(num_globals)) return 1;
  std::vector<GlobalInit> globals(num_globals);
  for (uint32_t i = 0; i < num_globals; ++i) {
    if (!read_u64(globals[i].addr) || !read_u32(globals[i].size) ||
        !read_string(globals[i].name)) {
      return 1;
    }
  }

  uint32_t num_comments = 0;
  if (!read_u32(num_comments)) return 1;
  std::vector<CommentInit> comments(num_comments);
  for (uint32_t i = 0; i < num_comments; ++i) {
    if (!read_u64(comments[i].func_entry) || !read_u64(comments[i].addr) ||
        !read_string(comments[i].text)) {
      return 1;
    }
  }

  // Initialize Ghidra's native C++ SLEIGH decompiler library. Load only the x86 languages
  // directory when present so workers skip scanning all ~40 other processor specs.
  AttributeId::initialize();
  ElementId::initialize();
  CapabilityPoint::initializeAll();
  ArchitectureCapability::sortCapabilities();
  const std::filesystem::path x86_langs =
      std::filesystem::path(sleigh_home) / "Ghidra/Processors/x86/data/languages";
  if (std::filesystem::is_directory(x86_langs)) {
    SleighArchitecture::specpaths.addDir2Path(x86_langs.string());
  } else {
    SleighArchitecture::scanForSleighDirectories(sleigh_home);
  }

  std::ostringstream err_sink;
  std::unique_ptr<ReveArchitecture> arch;
  try {
    arch = std::make_unique<ReveArchitecture>(
        "reve-image", arch_id, &err_sink, std::move(segments), std::move(readonly_ranges));
    DocumentStorage store;
    arch->init(store);
    arch->allacts.setCurrent("decompile");
    arch->print->setMarkup(true);
    arch->print->setPackedOutput(false);
    arch->print->setMaxLineSize(100);
  } catch (const LowlevelError &e) {
    std::cerr << "init failed: " << e.explain << "\n";
    return 3;
  } catch (const std::exception &e) {
    std::cerr << "init failed: " << e.what() << "\n";
    return 3;
  }

  AddrSpace *code_space = arch->getDefaultCodeSpace();
  Scope *global_scope = arch->symboltab->getGlobalScope();
  std::unordered_map<uint64_t, FunctionSymbol *> func_map;
  std::unordered_map<uint64_t, FuncInit> func_meta;
  func_map.reserve(funcs.size() * 2 + 1);
  func_meta.reserve(funcs.size() * 2 + 1);
  std::map<std::pair<Scope *, std::string>, Scope *> sub_scopes;
  uint8 next_scope_id = 1;

  auto register_function = [&](const FuncInit &fn, Scope *existing_scope) {
    Scope *scope = existing_scope;
    if (scope == nullptr) {
      scope = global_scope;
      for (const auto &part : fn.ns) {
        if (part.empty() || part == "<EXTERNAL>") continue;
        auto key = std::make_pair(scope, part);
        auto sit = sub_scopes.find(key);
        if (sit != sub_scopes.end()) {
          scope = sit->second;
        } else {
          uint8 scope_id = next_scope_id++;
          Scope *created = arch->symboltab->findCreateScope(scope_id, part, scope);
          sub_scopes.emplace(std::move(key), created);
          scope = created;
        }
      }
      if (scope != global_scope) {
        arch->symboltab->addRange(scope, code_space, fn.entry, fn.entry);
      }
    }
    FunctionSymbol *fsym = scope->addFunction(Address(code_space, fn.entry), fn.name);
    if (fsym != nullptr) {
      func_map[fn.entry] = fsym;
      Funcdata *fd = fsym->getFunction();
      if (fd != nullptr) {
        if ((fn.flags & 1u) != 0) {
          fd->getFuncProto().setNoReturn(true);
        }
        if ((fn.flags & 8u) != 0) {
          PrototypePieces pieces;
          pieces.model = ((fn.flags & 4u) != 0 && arch->hasModel("__thiscall"))
                             ? arch->getModel("__thiscall")
                             : arch->defaultfp;
          pieces.name = fn.name;
          bool lock_out = !fn.ret_type.empty() && fn.ret_type != "undefined";
          pieces.outtype = lock_out ? resolve_type(arch.get(), fn.ret_type)
                                    : arch->types->getTypeVoid();
          for (const auto &p : fn.params) {
            pieces.intypes.push_back(resolve_type(arch.get(), p.ty));
            pieces.innames.push_back(p.name);
          }
          pieces.firstVarArgSlot =
              (fn.flags & 16u) != 0 ? static_cast<int4>(pieces.intypes.size()) : -1;
          fd->getFuncProto().setPieces(pieces);
          if (!lock_out) {
            fd->getFuncProto().setOutputLock(false);
          }
          if ((fn.flags & 1u) != 0) {
            fd->getFuncProto().setNoReturn(true);
          }
        } else if ((fn.flags & 4u) != 0 && arch->hasModel("__thiscall")) {
          fd->getFuncProto().setModel(arch->getModel("__thiscall"));
        }
      }
    }
  };

  for (const auto &fn : funcs) {
    if (func_map.count(fn.entry) != 0) continue;
    try {
      register_function(fn, nullptr);
      func_meta.emplace(fn.entry, fn);
    } catch (const LowlevelError &) {
      // Skip duplicate or colliding symbols gracefully.
    }
  }

  // Register global data symbols so PrintC emits real global variable names.
  for (const auto &g : globals) {
    if (g.name.empty() || func_map.count(g.addr) != 0) continue;
    try {
      Address addr(code_space, g.addr);
      if (global_scope->queryContainer(addr, 1, Address()) != nullptr) continue;
      int4 sz = static_cast<int4>(std::clamp<uint32_t>(g.size == 0 ? 8 : g.size, 1, 8));
      Datatype *dt = arch->types->getBase(sz, TYPE_UNKNOWN);
      global_scope->addSymbol(g.name, dt, addr, Address());
    } catch (const LowlevelError &) {
    }
  }

  for (const auto &c : comments) {
    if (!c.text.empty()) {
      arch->commentdb->addComment(
          Comment::user2,
          Address(code_space, c.func_entry),
          Address(code_space, c.addr),
          c.text);
    }
  }

  // Signal READY to Rust parent.
  if (!write_u8(STATUS_OK)) return 1;
  std::cout.flush();

  // Command loop.
  uint8_t cmd = 0;
  while (read_u8(cmd)) {
    if (cmd == CMD_QUIT) {
      return 0;
    }

    if (cmd == CMD_DECOMPILE) {
      uint64_t entry = 0;
      if (!read_u64(entry)) return 1;

      std::string payload;
      std::vector<std::pair<uint32_t, uint64_t>> op_addrs;
      uint8_t status = STATUS_ERR;

      try {
        Funcdata *fd = nullptr;
        auto it = func_map.find(entry);
        if (it != func_map.end() && it->second != nullptr) {
          fd = it->second->getFunction();
        } else {
          fd = global_scope->queryFunction(Address(code_space, entry));
        }
        if (fd == nullptr) {
          payload = "No function registered at requested entry address.";
        } else {
          arch->clearAnalysis(fd);
          Action *act = arch->allacts.getCurrent();
          act->reset(*fd);
          act->perform(*fd);

          if (!fd->isProcComplete()) {
            payload = "Decompilation did not complete.";
          } else {
            // Capture opref (PcodeOp::getTime) -> instruction offset before clearing analysis.
            for (auto oit = fd->beginOpAll(); oit != fd->endOpAll(); ++oit) {
              const PcodeOp *op = oit->second;
              if (op != nullptr) {
                const Address &oaddr = op->getAddr();
                if (!oaddr.isInvalid() && oaddr.getSpace() == code_space) {
                  op_addrs.emplace_back(static_cast<uint32_t>(op->getTime()), oaddr.getOffset());
                }
              }
            }

            std::ostringstream ss;
            arch->print->setOutputStream(&ss);
            arch->print->setMarkup(true);
            arch->print->setPackedOutput(false);
            arch->print->docFunction(fd);
            payload = ss.str();
            status = STATUS_OK;
          }
          arch->clearAnalysis(fd);
        }
      } catch (const LowlevelError &e) {
        payload = e.explain;
        auto it = func_map.find(entry);
        if (it != func_map.end() && it->second != nullptr) {
          try {
            arch->clearAnalysis(it->second->getFunction());
          } catch (...) {
          }
        }
      } catch (const std::exception &e) {
        payload = e.what();
      }

      if (!write_u8(status) || !write_string(payload)) return 1;
      uint32_t num_ops = static_cast<uint32_t>(op_addrs.size());
      if (!write_u32(num_ops)) return 1;
      for (const auto &pair : op_addrs) {
        if (!write_u32(pair.first) || !write_u64(pair.second)) return 1;
      }
      std::cout.flush();
      continue;
    }

    if (cmd == CMD_RENAME) {
      uint64_t entry = 0;
      std::string new_name;
      if (!read_u64(entry) || !read_string(new_name)) return 1;
      uint8_t status = STATUS_OK;
      try {
        auto it = func_map.find(entry);
        auto mit = func_meta.find(entry);
        if (it != func_map.end() && it->second != nullptr && mit != func_meta.end() &&
            !new_name.empty()) {
          // `ScopeInternal::renameSymbol` only updates `Symbol::name`, leaving `Funcdata::name`
          // unchanged; recreate the `FunctionSymbol` in-place so both the function signature and
          // every caller reflect the new name immediately.
          Scope *old_scope = it->second->getScope();
          old_scope->removeSymbol(it->second);
          func_map.erase(it);
          mit->second.name = new_name;
          register_function(mit->second, old_scope);
        }
      } catch (...) {
        status = STATUS_ERR;
      }
      if (!write_u8(status)) return 1;
      std::cout.flush();
      continue;
    }

    if (cmd == CMD_COMMENT) {
      uint64_t func_entry = 0;
      uint64_t addr = 0;
      std::string text;
      if (!read_u64(func_entry) || !read_u64(addr) || !read_string(text)) return 1;
      uint8_t status = STATUS_OK;
      try {
        Address fad(code_space, func_entry);
        Address cad(code_space, addr);
        // Remove any prior user2 comment at this exact instruction address.
        std::vector<Comment *> to_delete;
        for (auto it = arch->commentdb->beginComment(fad);
             it != arch->commentdb->endComment(fad); ++it) {
          Comment *c = *it;
          if (c != nullptr && c->getAddr() == cad && c->getType() == Comment::user2) {
            to_delete.push_back(c);
          }
        }
        for (Comment *c : to_delete) {
          arch->commentdb->deleteComment(c);
        }
        if (!text.empty()) {
          arch->commentdb->addComment(Comment::user2, fad, cad, text);
        }
      } catch (...) {
        status = STATUS_ERR;
      }
      if (!write_u8(status)) return 1;
      std::cout.flush();
      continue;
    }

    return 1;
  }

  return 0;
}
