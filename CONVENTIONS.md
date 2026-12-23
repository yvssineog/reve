# Codebase Conventions

## Architecture & Dependencies

- Strict unidirectional crate graph:
  - `engine/model` — pure domain types and engine traits (zero external dependencies)
  - `engine/analysis` — binary loading, disassembly, and static analysis passes (depends on `model`)
  - `engine/decompiler` — C++ SLEIGH worker, worker pool, live edits, and `Engine` facade (depends on `model`, `analysis`)
  - `apps/desktop` — GPUI desktop app (depends on `model`, `decompiler`)
- Inside `apps/desktop`, keep strict Model-View separation:
  - `state/` never imports from `panes/` or `dialogs/`.
  - Sibling panes never import from one another; they observe `Document` and `SessionController`.

## Object-Oriented Design

- **One primary object per file**: Name the file after its primary struct/class (`edits.rs`, `picker.rs`), or after the job when the module is stateless (`demangler.rs`).
- **Encapsulate state in objects**: Avoid procedural free functions with long argument lists; zero `#[allow(clippy::too_many_arguments)]`.
- **Stateless code is module functions**: A struct with no fields is not an object. Write plain functions in a module named for the job (`demangler::demangle`), not a unit struct used as a namespace.
- **Private fields by default**: Only pure value/DTO structs in `engine/model` expose public fields.
- **Single inherent `impl` block**: Keep all inherent methods of a type in one `impl` block in the same file.
- **Minimal crate facades**: `lib.rs` only declares modules and re-exports the public API. Keep internal modules private or `pub(crate)`.

## Member Ordering (Top to Bottom)

1. Imports (`std`, external crates, workspace crates, `crate::` / `super::`)
2. Module constants and private supporting types
3. Primary `struct` / `class` definition
4. Inherent `impl` block:
   1. Constructors / factories (`new`, `open`, `from_*`, `discover`)
   2. Public base operations (getters, predicates, lookups)
   3. Public complex operations (orchestration, algorithms, mutations)
   4. Private base helpers
   5. Private complex helpers
5. Trait implementations (`Drop`, `Default`, `Display`, `Render`, domain traits)
6. Stateless helper functions (never interleave `pub fn` among private helpers)
7. `#[cfg(test)] mod tests`

In C++ classes: `public:` (constructors -> base ops -> complex ops), `protected:` overrides, `private:` (helpers -> fields).

## Naming & File Hygiene

- Use plain, literal `snake_case` filenames (1-2 words). Avoid vague or historical names (`utils`, `helpers`, `misc`, `native`, `ghidra`, `hybrid`).
- Use `dir/mod.rs` uniformly for multi-file modules.
- Target `< 400` lines of production code per file (excluding tests).

## Minimal Comments

- Prefer self-documenting names over comments; delete comments that restate what the code does.
- Comment *why* only for non-obvious invariants, ABI/hardware quirks, or concurrency guarantees.
- Keep `///` doc comments concise (1-2 lines) on public API boundaries where needed.
