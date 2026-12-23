#pragma once

#include <algorithm>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "loadimage.hh"
#include "sleigh_arch.hh"
#include "varnode.hh"

#include "protocol.hh"

namespace reve {

class MemoryLoadImage : public ghidra::LoadImage {
public:
  MemoryLoadImage(std::string fname, std::vector<Segment> segs, std::vector<AddrRange> ro)
      : ghidra::LoadImage(std::move(fname)),
        segments_(std::move(segs)),
        readonly_ranges_(std::move(ro)) {}

  void attachToSpace(ghidra::AddrSpace *spc) { code_space_ = spc; }

  std::string getArchType(void) const override { return "reve-elf"; }
  void adjustVma(long /*adjust*/) override {}

  void getReadonly(ghidra::RangeList &list) const override {
    if (code_space_ == nullptr) return;
    for (const auto &r : readonly_ranges_) {
      if (r.start <= r.end) {
        list.insertRange(code_space_, r.start, r.end);
      }
    }
  }

  void loadFill(ghidra::uint1 *ptr, ghidra::int4 size, const ghidra::Address &addr) override {
    if (size <= 0) return;
    uint64_t cur = addr.getOffset();
    ghidra::int4 remaining = size;
    ghidra::uint1 *dst = ptr;
    bool hit_any = false;

    while (remaining > 0) {
      const Segment *found = findSegment(cur);
      if (found == nullptr) {
        if (!hit_any) {
          std::ostringstream msg;
          msg << "Address out of loaded image: 0x" << std::hex << cur;
          throw ghidra::DataUnavailError(msg.str());
        }
        std::memset(dst, 0, static_cast<size_t>(remaining));
        return;
      }
      hit_any = true;
      uint64_t seg_off = cur - found->vaddr;
      uint64_t seg_avail = found->mem_size - seg_off;
      uint64_t chunk = std::min<uint64_t>(static_cast<uint64_t>(remaining), seg_avail);
      if (seg_off < found->data.size()) {
        uint64_t copy_n = std::min<uint64_t>(chunk, found->data.size() - seg_off);
        std::memcpy(dst, found->data.data() + seg_off, static_cast<size_t>(copy_n));
        if (copy_n < chunk) {
          std::memset(dst + copy_n, 0, static_cast<size_t>(chunk - copy_n));
        }
      } else {
        std::memset(dst, 0, static_cast<size_t>(chunk));
      }
      dst += chunk;
      cur += chunk;
      remaining -= static_cast<ghidra::int4>(chunk);
    }
  }

private:
  const Segment *findSegment(uint64_t addr) const {
    for (const auto &seg : segments_) {
      if (addr >= seg.vaddr && addr < seg.vaddr + seg.mem_size) {
        return &seg;
      }
    }
    return nullptr;
  }

  std::vector<Segment> segments_;
  std::vector<AddrRange> readonly_ranges_;
  ghidra::AddrSpace *code_space_ = nullptr;
};

constexpr ghidra::int4 MAX_LITERAL_CHARS = 2048;

/// Knows where strings without a NUL end.
class KnownStrings : public ghidra::StringManagerUnicode {
public:
  using ghidra::StringManagerUnicode::StringManagerUnicode;

  void add(const ghidra::Address &addr, const std::string &text, bool is_cut) {
    StringData &known = stringMap[addr];
    known.isTruncated = is_cut;
    known.byteData.assign(text.begin(), text.end());
    known.byteData.push_back(0);
  }
};

class SleighTarget : public ghidra::SleighArchitecture {
public:
  SleighTarget(const std::string &fname,
               const std::string &targ,
               std::ostream *estream,
               std::vector<Segment> segs,
               std::vector<AddrRange> ro)
      : ghidra::SleighArchitecture(fname, targ, estream),
        init_segments_(std::move(segs)),
        init_readonly_(std::move(ro)) {}

  KnownStrings &strings() { return *strings_; }

protected:
  void buildLoader(ghidra::DocumentStorage & /*store*/) override {
    collectSpecFiles(*errorstream);
    auto ldr = std::make_unique<MemoryLoadImage>(
        getFilename(), std::move(init_segments_), std::move(init_readonly_));
    load_image_ = ldr.get();
    loader = ldr.release();
  }

  void buildStringManager(ghidra::DocumentStorage & /*store*/) override {
    strings_ = new KnownStrings(this, MAX_LITERAL_CHARS);
    stringManager = strings_;
  }

  void resolveArchitecture(void) override {
    archid = getTarget();
    ghidra::SleighArchitecture::resolveArchitecture();
  }

  void buildCoreTypes(ghidra::DocumentStorage & /*store*/) override {
    types->setCoreType("void", 1, ghidra::TYPE_VOID, false);
    types->setCoreType("bool", 1, ghidra::TYPE_BOOL, false);
    types->setCoreType("byte", 1, ghidra::TYPE_UINT, false);
    types->setCoreType("ushort", 2, ghidra::TYPE_UINT, false);
    types->setCoreType("uint", 4, ghidra::TYPE_UINT, false);
    types->setCoreType("ulong", 8, ghidra::TYPE_UINT, false);
    types->setCoreType("sbyte", 1, ghidra::TYPE_INT, false);
    types->setCoreType("short", 2, ghidra::TYPE_INT, false);
    types->setCoreType("int", 4, ghidra::TYPE_INT, false);
    types->setCoreType("long", 8, ghidra::TYPE_INT, false);
    types->setCoreType("float", 4, ghidra::TYPE_FLOAT, false);
    types->setCoreType("double", 8, ghidra::TYPE_FLOAT, false);
    types->setCoreType("float10", 10, ghidra::TYPE_FLOAT, false);
    types->setCoreType("float16", 16, ghidra::TYPE_FLOAT, false);
    types->setCoreType("undefined1", 1, ghidra::TYPE_UNKNOWN, false);
    types->setCoreType("undefined2", 2, ghidra::TYPE_UNKNOWN, false);
    types->setCoreType("undefined4", 4, ghidra::TYPE_UNKNOWN, false);
    types->setCoreType("undefined8", 8, ghidra::TYPE_UNKNOWN, false);
    types->setCoreType("code", 1, ghidra::TYPE_CODE, false);
    types->setCoreType("char", 1, ghidra::TYPE_INT, true);
    types->setCoreType("wchar16", 2, ghidra::TYPE_INT, true);
    types->setCoreType("wchar32", 4, ghidra::TYPE_INT, true);
    types->cacheCoreTypes();
  }

  void postSpecFile(void) override {
    ghidra::Architecture::postSpecFile();
    if (load_image_ != nullptr) {
      load_image_->attachToSpace(getDefaultCodeSpace());
      ghidra::RangeList ro;
      load_image_->getReadonly(ro);
      for (auto it = ro.begin(); it != ro.end(); ++it) {
        symboltab->setPropertyRange(ghidra::Varnode::readonly, *it);
      }
    }
  }

private:
  std::vector<Segment> init_segments_;
  std::vector<AddrRange> init_readonly_;
  MemoryLoadImage *load_image_ = nullptr;
  KnownStrings *strings_ = nullptr;
};

} // namespace reve
