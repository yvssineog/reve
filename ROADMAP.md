# Roadmap

What to build next, in order. Take the top open item of a section, open a pull request, and tick the item in that same pull request. An item is done when its "Done when" line is true.

## Now

- [ ] **A download that runs.** Trying rêve today needs Rust, Python, a C++ toolchain and a long build. The Release workflow signs, notarizes and publishes from a tag. What is missing is a Developer ID Application certificate and the secrets the [README](README.md#make-a-release) lists.
  Done when a Mac with no developer tools downloads rêve, opens it without a warning and decompiles an ELF.
- [ ] **Retake the product shots.** `brand/screenshot.webp`, `brand/window.webp` and `brand/og.png` date from before the tabs at the bottom and the fixed columns. `apps/website/src/lib/program.ts` transcribes them, so update it too.
- [x] **Strings and data references.** `Program` has both. Add a Strings tab on the shared table.
  Done when picking a string lists the instructions that use it.
- [x] **Fix the known analysis bugs.** Each has a reproduction and a location.
  - [x] Nothing propagates past an indirect jump, so strings and calls inside switch cases are missed (`passes/constants.rs`).
  - [x] GCC `-O0` switches are not recovered (`passes/switches.rs`).
  - [x] Functions called only from a switch case of an unsized function are never found (`passes/discovery.rs`).

## Next

- [ ] **Match Ghidra exactly.** `scripts/parity/compare.py` measures it. `scripts/parity/corpus.py` does so for ten binaries. rêve misses 26 of the functions Ghidra finds in nine of them, and none in `sshd`, `rg` and `libssl`. Ghidra 12.2 crashes on the tenth, `age`, which is written in Go.
  - [ ] Get more of `rg`'s function bodies right: 38% match, against 83% or more in the others.
  - [ ] Know the prototypes of common libraries beyond libc. Ghidra has them for OpenSSL, which is all of the convention difference in `libcrypto` (31%) and `libssl` (11%).
  - [ ] Show code that belongs to no function, such as exception landing pads. Bodies can then follow control flow only, which matches 94% of the C++ sample.
  - [ ] Tell static C++ methods from instance methods, most of the remaining convention differences.
  - [ ] Join a cold block that has its own unwind entry to the function that jumps to it when no symbol says so. On the stripped fixture this makes one extra function.
  - [ ] Give `_start` Ghidra's `processEntry` convention.
  - [ ] Run the comparison in CI on two samples and fail when a number drops.
- [x] **Rename and retype variables** in Decompile, saved with the other edits.
  Done when a retyped parameter changes the C of every caller.
- [ ] **Name every variable.** rêve refuses a few, 7 of 285 tried in `nginx`, because the decompiler cannot find their value again in its next run.
- [ ] **Retype the return value** of a function.
- [ ] **Patch instructions** and export the changed binary.
- [ ] **Open the same binary faster the second time.** Cache decompiled C by SHA-256 and edit state.

## Later

- [ ] Local variables, structure fields and lines from DWARF. Function names, parameters and return types are read already.
- [ ] Windows. The decompiler worker is not built there, so the app starts but cannot open a binary.
- [ ] Windows PE files.
- [ ] Split `loader.rs`, `constants.rs`, `discovery.rs` and `signatures.rs` in `engine/analysis`, which are over the 400 lines [CONVENTIONS.md](CONVENTIONS.md) allows.
- [ ] `object`, `gimli` and `cpp_demangle` major upgrades, which need code changes in `engine/analysis/src/elf`.
