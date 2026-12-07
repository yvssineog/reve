<p align="center">
  <img src="brand/reve.svg" width="96" alt="">
</p>

<h1 align="center">rêve</h1>

<p align="center"><b>R</b>everse <b>E</b>ngineering <b>V</b>isual <b>E</b>nvironment</p>

<p align="center">Open-source reverse engineering application.</p>

<p align="center">
  <img src="brand/screenshot.webp" alt="rêve with main open in the Symbol Tree, Listing, Decompile and Functions panes">
</p>

- `apps/engine/model/`: shared engine models.
- `apps/engine/ghidra-adapter/`: runs headless Ghidra and decodes its export into those models.
- `apps/desktop/`: GPUI application.
- `apps/website/`: the showcase site at reve.elazdi.com (Astro, shadcn/ui on Base UI).
- `brand/`: the logo and product shots the app and the website share.

Initial target: Linux ELF x86-64. Windows PE support may follow.

## Development tools

The parser uses **Ghidra 12.2** and **Eclipse Temurin JDK 25 (64-bit)**. 

From the repository root, run it with Python 3.9 or newer (macOS's built-in `python3` works):

```sh
python3 scripts/bootstrap.py
```

It downloads the Ghidra release and the latest Temurin 25 update for the current operating system and architecture, verifies their SHA-256 checksums, and extracts them under `.tools/`. It then builds Ghidra's native decompiler where the release ships none (Apple Silicon) and builds and installs the rêve Ghidra extension. Re-run it after changing `engine.proto`. Edits to `Export.java` apply on the next analysis.

The headless launcher is installed at:

- Windows: `.tools/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat`
- Linux/macOS: `.tools/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless`

The bundled JDK is under `.tools/java/temurin-25/`. The parser can use these paths directly; no system-wide Java installation is required.

## Run the UI

Run `cargo run -p reve-desktop` to start the GPUI application. Opening a binary analyzes it with the bundled Ghidra, so run `scripts/bootstrap.py` first.

Press `I` on the empty screen to pick a binary. Once Ghidra finishes, the cursor is where Ghidra's Listing would open: on the first of Ghidra's starting symbols the binary has, `main` first, else on its first executable code. The workspace shows:

- Listing: every function's instructions with address, bytes, mnemonic, operands and end-of-line comment. An instruction that loads a string shows Ghidra's line for it in the comment column, like `= "Error: "`, several side by side in Ghidra's order. Ghidra hides them while the instruction has a comment, and so does rêve: saving a comment takes them away, and removing it brings them back. A call or jump to a function names it after its namespaces, the way Ghidra's Listing writes `ghidra::Sleigh::reset`. Names shorten long template arguments to `<>` as Ghidra's Listing does, so `std::vector<>::~vector` reads as it does there. A call or jump to an imported function, through a thunk like its PLT entry, reads in the import hue, and so does that thunk's label, as Ghidra draws them. Arrows or `j`/`k` step one instruction, page keys a page, `ctrl-d`/`ctrl-u` half a screen, and `enter` or a double click follows the instruction's call or jump, or else the one instruction it refers to. A bar in the gutter marks a bookmark. Each function's label ends with Ghidra's `XREF[n]:` and up to 20 of the places that refer to it, each after the function it's in unless that's this one. Pressing one goes there. Above the label sit Ghidra's plate comment for the function, when it has one, and its signature as Ghidra's Listing writes it.
- Decompile: the cursor's function as Ghidra's C, colored by Ghidra's syntax classes. The lines the cursor's instruction became are marked and scrolled into view, and pressing a line moves the cursor to its instruction.
- Symbol Tree: Ghidra's Imports, then Functions, in the order Ghidra's Symbol Tree gives them. Imports holds each library Ghidra knows and, in each, its namespaces and imports, nested and ordered as Ghidra lists them, and any PLT entry renamed from its default name, which Ghidra files there too. Pressing that entry puts the Listing on it. It starts closed, as Ghidra's does. An import wears the import glyph in the import hue and, on the right, the name Ghidra imported it by when analysis has renamed it. Pressing an import lists the references to it in References, as Ghidra lists them at its PLT entry, where its calls and jumps go. The Listing stays where it is. Functions holds every function grouped by namespace, each namespace a folder inside its parent's, folders before functions and each by name. Unnamed `FUN_<address>` ones stay muted.
- Functions: every function in address order with its address, decompiled signature and size.
- References, in a tab between Functions and Bookmarks: press `X` or `⌘⇧F` to list Ghidra's references to where the cursor's instruction points. An instruction that points nowhere lists the references to itself, or to its function when nothing refers to it. Each row has the location the reference is made from, its function, the instruction there and Ghidra's Ref Type.
- Bookmarks, in a tab beside References: every bookmarked instruction with its function and comment.

Pressing a function in Symbol Tree or Functions, a reference in References, or a bookmark in Bookmarks, takes every pane to it.

Press `G` or click the field at the top to go to an address or a function by name, or to find an import by name, which lists its references as pressing it in the Symbol Tree does. An address between instructions lands on the next one. `⌘[` and `⌘]` walk back and forward through jumps: following a call or a reference, picking a function, or going somewhere with Go To. Stepping through instructions doesn't count as a jump.

Press `⌘K` for every command on the current screen, with its shortcut. Type to narrow the list.

### Annotate

Ghidra makes every edit and saves it in the binary's Ghidra project, so edits are still there the next time the binary opens. After the analysis, the footer says "Starting Ghidra for edits…" for a few seconds. Edits wait until it's gone.

- `L` renames the function the cursor's instruction calls, or else the function the cursor is in. Ghidra then decompiles every function that shows the name again, and the footer counts them. An empty name gives back Ghidra's `FUN_<address>` name. If Ghidra refuses a name, the dialog says why.
- `;` opens a field on the cursor's instruction for its end-of-line comment. `enter` saves it, `esc` leaves it as it was, and an empty field removes it.
- `⌘D` bookmarks the cursor's instruction, or removes its bookmark.

## Run the website

The website uses [Bun](https://bun.sh):

```sh
bun install
cd apps/website && bun run dev
```

Nx sits on top of Cargo and Bun. `bunx nx affected -t lint test build` checks only the projects a change touches. Cargo commands work without it.
