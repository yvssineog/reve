<p align="center">
  <img src="brand/reve.svg" width="96" alt="">
</p>

<h1 align="center">rêve</h1>

<p align="center"><b>R</b>everse <b>E</b>ngineering <b>V</b>isual <b>E</b>nvironment</p>

<p align="center">Open-source reverse engineering application.</p>

<p align="center">
  <img src="brand/screenshot.webp" alt="rêve with main open in the Symbol Tree, Listing, Decompile and Functions panes">
</p>

- `engine/model/`: shared domain models and engine traits.
- `engine/analysis/`: pure Rust ELF x86-64 loader, disassembler, and static analysis passes.
- `engine/decompiler/`: native C++ SLEIGH decompiler worker pool and live edit session.
- `apps/desktop/`: GPUI desktop application.
- `apps/website/`: the showcase site at reve.elazdi.com (Astro, shadcn/ui on Base UI).
- `brand/`: the logo and product shots the app and the website share.

See [CONVENTIONS.md](CONVENTIONS.md) for codebase structure and style rules.

Initial target: Linux ELF x86-64. Windows PE support may follow.

## Development tools

The decompiler is **SLEIGH**'s C++ engine, compiled natively. It needs no JVM or Java installation.

From the repository root, run the bootstrap script with Python 3.9 or newer (macOS's built-in `python3` works):

```sh
python3 scripts/bootstrap.py
```

It downloads the Ghidra 12.2 release archive, verifies its SHA-256 checksum, and extracts only the C++ decompiler sources and x86 SLEIGH processor specifications (~11 MB) into `.tools/sleigh/`. `cargo build` then compiles the native C++ worker automatically.

## Run the UI

Run `cargo run -p reve-desktop` to start the GPUI application. Run `scripts/bootstrap.py` once beforehand so the native SLEIGH sources and processor specs are present in `.tools/sleigh/`.

Press `I` on the home screen to pick a binary, drop one on the window, or name it on the command line (`cargo run -p reve-desktop -- path/to/elf`). Several files open in a window each. The workspace opens immediately after static analysis completes, placing the cursor at the binary's starting symbol (`main` first, else the first executable instruction). Worker threads then decompile every function in parallel and stream each function's C as it completes, prioritizing the cursor's function and functions in view. The workspace shows:

- Listing: instructions with address, bytes, mnemonic, operands, EOL comments, and automatic string previews (`= "…"`, hidden while a manual comment is set). Code runs in address order, and a piece of a function placed away from its entry says which function it is part of. Function headers show plate comments, signatures, simplified template names, and clickable `XREF[n]:` lists; calls resolve qualified names and highlight imports. Navigate with arrows or `j`/`k`, page keys, `ctrl-d`/`ctrl-u`, and `enter` or double-click to follow references. A gutter bar marks bookmarks.
- Decompile: the cursor's function as decompiled C, colored by syntax class, with the program's strings in it. Parameters have the names and types that debug information gives them. Lines corresponding to the cursor's instruction are highlighted and scrolled into view; clicking a line moves the cursor to its instruction. Functions still in flight show "Decompiling…" until ready.
- Symbol Tree: Imports (grouped by library and namespace, showing original names and opening References on click) and Functions (grouped by namespace, with unnamed `FUN_<address>` muted).
- Functions: every function in address order with its address, signature once decompiled, and size.
- References, in a tab between Functions and Bookmarks: press `X` or `⌘⇧F` to list references to the cursor's target, instruction, or function, with source location, function, instruction, and Ref Type.
- Bookmarks, in a tab beside References: every bookmarked instruction with its function and comment.

Clicking a function in Symbol Tree or Functions, a reference in References, or a bookmark in Bookmarks navigates every pane to it.

Every pane works from the keyboard. `tab` and `shift-tab` move between the panes that show, and a blue line marks the one with the keys. Arrows, `j`/`k` and page keys pick a row, `enter` goes to it, `left` and `right` switch the bottom tabs, and `esc` returns to the Listing. Commands act on the picked row.

`⌘C` copies the instruction, line, row or symbol that is selected. The `⌘K` list also has Copy address and Copy decompiled function.

Press `G` or click the field at the top to jump to an address or function by name, or find an import to inspect its references. An address between instructions lands on the next one. `⌘[` and `⌘]` step back and forward through jumps.

Press `⌘K` for every command on the current screen, with its shortcut. Type to narrow the list.

### Annotate

Edits are persisted per binary SHA-256 under the user's local data directory and take effect immediately while background decompilation continues:

- `L` renames the function called by the cursor's instruction, or else the enclosing function, and re-decompiles affected callers. An empty name restores `FUN_<address>`.
- `;` opens an inline field on the cursor's instruction for its end-of-line comment. `enter` saves, `esc` cancels, and an empty field removes it.
- `⌘D` toggles a bookmark on the cursor's instruction.

## Take screenshots

On macOS, this renders the real app to PNG files without opening a window, in light and dark:

```sh
REVE_SHOTS=/tmp REVE_BINARY=path/to/elf cargo test -p reve-desktop screenshots -- --ignored
```

Use it to check a change to the interface, and add a shot to `apps/desktop/src/screenshots.rs` for a new screen.

## Compare with Ghidra

rêve's analysis should find what Ghidra finds. With Ghidra 12.2 unzipped in `.tools/ghidra/`, this compares the two on one ELF, function by function:

```sh
python3 scripts/parity/compare.py path/to/elf
```

It reports the function set, names, calling conventions, functions that never return and bodies, and exits with 1 when they differ. Ghidra's side is cached, so only the first run on a file is slow.

Two scripts use ten pinned binaries, from Debian and from Ghidra's own release: C, C++, Go and Rust, stripped and static. They download what is missing into `.tools/corpus/`, and only read those files.

```sh
python3 scripts/parity/corpus.py            # the comparison, one line per binary
python3 scripts/parity/benchmark.py         # how long each side takes
```

Both take names, such as `corpus.py sshd rg`, to use fewer.

## Run the website

The website uses [Bun](https://bun.sh):

```sh
bun install
cd apps/website && bun run dev
```

Nx sits on top of Cargo and Bun. `bunx nx affected -t lint test build` checks only the projects a change touches. Cargo commands work without it.

## What comes next

[ROADMAP.md](ROADMAP.md) lists what to build next, in order, and what makes each item done.
