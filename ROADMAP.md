# Roadmap

What to build next, in order. Take the top open item of a section, open a pull request, and tick the item in that same pull request. An item is done when its "Done when" line is true.

## Now

- [ ] **A download that runs.** Trying rêve today needs Rust, Python, a C++ toolchain and a long build. Sign and notarize the bundle `scripts/install_macos.sh` makes, and publish it from a tagged GitHub release.
  Done when a Mac with no developer tools downloads rêve, opens it without a warning and decompiles an ELF.
- [ ] **Retake the product shots.** `brand/screenshot.webp`, `brand/window.webp` and `brand/og.png` date from before References, Bookmarks and the fixed columns. `apps/website/src/lib/program.ts` transcribes them, so update it too.
- [ ] **Strings and data references.** `BinaryAnalyzer::analyze_image` drops every reference whose target is not code, so nothing can answer "who uses this string?". Keep them, then add a Strings tab on the shared table.
  Done when picking a string lists the instructions that use it.
- [ ] **Fix the known analysis bugs.** Each has a reproduction and a location.
  - [ ] Nothing propagates past an indirect jump, so strings and calls inside switch cases are missed (`passes/constants.rs`).
  - [ ] GCC `-O0` switches are not recovered (`passes/switches.rs`).
  - [ ] Functions called only from a switch case of an unsized function are never found (`passes/discovery.rs`).

## Next

- [ ] **Match Ghidra exactly.** `scripts/parity/compare.py` measures it. On a C++ sample of 2,764 functions, names match for 2,761, calling conventions for 2,603 and bodies for 2,360. On a C sample, names and bodies match for all 279.
  - [ ] Show code that belongs to no function, such as exception landing pads. Bodies can then follow control flow only, which matches 94% of the C++ sample.
  - [ ] Tell static C++ methods from instance methods, most of the remaining convention differences.
  - [ ] Join a cold block that has its own unwind entry to the function that jumps to it when no symbol says so. On the stripped fixture this makes one extra function.
  - [ ] Give `_start` Ghidra's `processEntry` convention.
  - [ ] Run the comparison in CI on two samples and fail when a number drops.
- [ ] **Rename and retype variables** in Decompile, saved with the other edits.
  Done when a retyped parameter changes the C of every caller.
- [ ] **Patch instructions** and export the changed binary.
- [ ] **Open the same binary faster the second time.** Cache decompiled C by SHA-256 and edit state.
- [ ] **Bring back the Project pane.** The first design had one above the Symbol Tree. It left when the app began to open one binary instead of a folder. Decide what a project holds before building it.

## Later

- [ ] Names and prototypes from DWARF. `gimli` is already a dependency.
- [ ] Windows. The decompiler worker is not built there, so the app starts but cannot open a binary.
- [ ] Windows PE files.
- [ ] Split `loader.rs`, `constants.rs`, `discovery.rs` and `signatures.rs` in `engine/analysis`, which are over the 400 lines [CONVENTIONS.md](CONVENTIONS.md) allows.
- [ ] `object`, `gimli` and `cpp_demangle` major upgrades, which need code changes in `engine/analysis/src/elf`.
