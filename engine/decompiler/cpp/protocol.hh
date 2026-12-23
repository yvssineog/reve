#pragma once

#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

namespace reve {

constexpr uint8_t CMD_QUIT = 0;
constexpr uint8_t CMD_DECOMPILE = 1;
constexpr uint8_t CMD_RENAME = 2;
constexpr uint8_t CMD_COMMENT = 3;

constexpr uint8_t STATUS_OK = 1;
constexpr uint8_t STATUS_ERR = 2;

constexpr uint8_t FUNC_NORETURN = 0x01;
constexpr uint8_t FUNC_THUNK = 0x02;
constexpr uint8_t FUNC_THISCALL = 0x04;
constexpr uint8_t FUNC_HAS_PROTO = 0x08;
constexpr uint8_t FUNC_VARARGS = 0x10;

struct Segment {
  uint64_t vaddr = 0;
  uint64_t mem_size = 0;
  uint8_t flags = 0;
  std::vector<uint8_t> data;
};

struct AddrRange {
  uint64_t start = 0;
  uint64_t end = 0;
};

struct ParamInit {
  std::string ty;
  std::string name;
};

struct SwitchInit {
  uint64_t jump = 0;
  std::vector<uint64_t> cases;
};

struct FuncInit {
  uint64_t entry = 0;
  uint8_t flags = 0;
  std::vector<std::string> ns;
  std::string name;
  std::string ret_type;
  std::vector<ParamInit> params;
  /// Calls and jumps to other functions after which this function is over.
  std::vector<uint64_t> call_returns;
  /// Switches whose jump table has no size the decompiler could find.
  std::vector<SwitchInit> unbounded_switches;
};

struct GlobalInit {
  uint64_t addr = 0;
  uint32_t size = 0;
  std::string name;
};

struct StringInit {
  uint64_t addr = 0;
  std::string text;
};

struct CommentInit {
  uint64_t func_entry = 0;
  uint64_t addr = 0;
  std::string text;
};

struct InitPayload {
  std::vector<Segment> segments;
  std::vector<AddrRange> readonly_ranges;
  std::vector<FuncInit> funcs;
  std::vector<GlobalInit> globals;
  std::vector<StringInit> strings;
  std::vector<CommentInit> comments;
};

class BinaryChannel {
public:
  bool readU8(uint8_t &v) { return readExact(&v, 1); }
  bool readU32(uint32_t &v) { return readExact(&v, 4); }
  bool readU64(uint64_t &v) { return readExact(&v, 8); }

  bool readString(std::string &out) {
    uint32_t len = 0;
    if (!readU32(len)) return false;
    out.resize(len);
    return readExact(out.data(), len);
  }

  bool writeU8(uint8_t v) { return writeExact(&v, 1); }
  bool writeU32(uint32_t v) { return writeExact(&v, 4); }
  bool writeU64(uint64_t v) { return writeExact(&v, 8); }

  bool writeString(const std::string &s) {
    uint32_t len = static_cast<uint32_t>(s.size());
    return writeU32(len) && writeExact(s.data(), len);
  }

  void flush() { std::cout.flush(); }

  bool readInitPayload(InitPayload &payload) {
    uint32_t num_segments = 0;
    if (!readU32(num_segments)) return false;
    payload.segments.resize(num_segments);
    for (auto &seg : payload.segments) {
      uint32_t data_len = 0;
      if (!readU64(seg.vaddr) || !readU64(seg.mem_size) || !readU8(seg.flags) ||
          !readU32(data_len)) {
        return false;
      }
      seg.data.resize(data_len);
      if (!readExact(seg.data.data(), data_len)) return false;
    }

    uint32_t num_ro = 0;
    if (!readU32(num_ro)) return false;
    payload.readonly_ranges.resize(num_ro);
    for (auto &ro : payload.readonly_ranges) {
      if (!readU64(ro.start) || !readU64(ro.end)) return false;
    }

    uint32_t num_funcs = 0;
    if (!readU32(num_funcs)) return false;
    payload.funcs.resize(num_funcs);
    for (auto &fn : payload.funcs) {
      uint32_t ns_len = 0;
      if (!readU64(fn.entry) || !readU8(fn.flags) || !readU32(ns_len)) return false;
      fn.ns.resize(ns_len);
      for (auto &part : fn.ns) {
        if (!readString(part)) return false;
      }
      if (!readString(fn.name)) return false;
      if ((fn.flags & FUNC_HAS_PROTO) != 0) {
        uint32_t param_len = 0;
        if (!readString(fn.ret_type) || !readU32(param_len)) return false;
        fn.params.resize(param_len);
        for (auto &param : fn.params) {
          if (!readString(param.ty) || !readString(param.name)) return false;
        }
      }
      uint32_t num_switches = 0;
      if (!readAddresses(fn.call_returns) || !readU32(num_switches)) return false;
      fn.unbounded_switches.resize(num_switches);
      for (auto &sw : fn.unbounded_switches) {
        if (!readU64(sw.jump) || !readAddresses(sw.cases)) return false;
      }
    }

    uint32_t num_globals = 0;
    if (!readU32(num_globals)) return false;
    payload.globals.resize(num_globals);
    for (auto &g : payload.globals) {
      if (!readU64(g.addr) || !readU32(g.size) || !readString(g.name)) return false;
    }

    uint32_t num_strings = 0;
    if (!readU32(num_strings)) return false;
    payload.strings.resize(num_strings);
    for (auto &s : payload.strings) {
      if (!readU64(s.addr) || !readString(s.text)) return false;
    }

    uint32_t num_comments = 0;
    if (!readU32(num_comments)) return false;
    payload.comments.resize(num_comments);
    for (auto &c : payload.comments) {
      if (!readU64(c.func_entry) || !readU64(c.addr) || !readString(c.text)) return false;
    }

    return true;
  }

private:
  bool readAddresses(std::vector<uint64_t> &out) {
    uint32_t count = 0;
    if (!readU32(count)) return false;
    out.resize(count);
    for (auto &address : out) {
      if (!readU64(address)) return false;
    }
    return true;
  }

  bool readExact(void *buf, size_t n) {
    if (n == 0) return true;
    std::cin.read(reinterpret_cast<char *>(buf), static_cast<std::streamsize>(n));
    return std::cin.gcount() == static_cast<std::streamsize>(n);
  }

  bool writeExact(const void *buf, size_t n) {
    if (n == 0) return true;
    std::cout.write(reinterpret_cast<const char *>(buf), static_cast<std::streamsize>(n));
    return std::cout.good();
  }
};

} // namespace reve
