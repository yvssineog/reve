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

It downloads the Ghidra release and the latest Temurin 25 update for the current operating system and architecture, verifies their SHA-256 checksums, and extracts them under `.tools/`. It then builds Ghidra's native decompiler where the release ships none (Apple Silicon) and builds and installs the rêve Ghidra extension. It also compiles a fixed `CachingPool` from the release's source into `Ghidra/patch`, so each analyzer's decompiler workers start their decompiler processes in parallel instead of one at a time. This changes when decompilers start, not what the analyzers do. Re-run it after changing `engine.proto`. Edits to `Export.java` apply on the next analysis.

The headless launcher is installed at:

- Windows: `.tools/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless.bat`
- Linux/macOS: `.tools/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless`

The bundled JDK is under `.tools/java/temurin-25/`. The parser can use these paths directly; no system-wide Java installation is required.

## Run the UI

Run `cargo run -p reve-desktop` to start the GPUI application. Opening a binary analyzes it with the bundled Ghidra, so run `scripts/bootstrap.py` first.

Press `I` on the empty screen to pick a binary. The workspace opens once Ghidra has analyzed it, with the cursor where Ghidra's Listing would open: on the first of Ghidra's starting symbols the binary has, `main` first, else on its first executable code. Ghidra then decompiles every function and sends each one's C as it finishes, starting with the cursor's function and the functions in view. A binary opened before comes with its C. The workspace shows:

- Listing: instructions with address, bytes, mnemonic, operands, EOL comments, and automatic string previews (`= "…"`, hidden while a manual comment is set). Function headers show plate comments, signatures, simplified template names, and clickable `XREF[n]:` lists; calls resolve qualified names and highlight imports. Navigate with arrows or `j`/`k`, page keys, `ctrl-d`/`ctrl-u`, and `enter` or double-click to follow references. A gutter bar marks bookmarks.
- Decompile: the cursor's function as Ghidra's C, colored by Ghidra's syntax classes. The lines the cursor's instruction became are marked and scrolled into view, and pressing a line moves the cursor to its instruction. A function Ghidra hasn't decompiled yet reads "Decompiling…" until its C arrives.
- Symbol Tree: Ghidra's Imports (grouped by library and namespace, showing original names and opening References on click) and Functions (grouped by namespace, with unnamed `FUN_<address>` muted).
- Functions: every function in address order with its address, its signature once decompiled, and its size.
- References, in a tab between Functions and Bookmarks: press `X` or `⌘⇧F` to list Ghidra's references to the cursor's target, instruction, or function, with source location, function, instruction, and Ref Type.
- Bookmarks, in a tab beside References: every bookmarked instruction with its function and comment.

Pressing a function in Symbol Tree or Functions, a reference in References, or a bookmark in Bookmarks, takes every pane to it.

Press `G` or click the field at the top to go to an address or a function by name, or to find an import by name, which lists its references as pressing it in the Symbol Tree does. An address between instructions lands on the next one. `⌘[` and `⌘]` walk back and forward through jumps: following a call or a reference, picking a function, or going somewhere with Go To. Stepping through instructions doesn't count as a jump.

Press `⌘K` for every command on the current screen, with its shortcut. Type to narrow the list.

### Annotate

Ghidra makes every edit and saves it in the binary's Ghidra project, so edits are still there the next time the binary opens. Edits work while Ghidra is still sending C. The first edit after a reopen can take a few seconds while Ghidra starts. One window at a time edits a binary. Another window showing it refuses edits until the first one closes the binary.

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
