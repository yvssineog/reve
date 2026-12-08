# Ghidra adapter

This directory contains the Rust protobuf adapter crate and the Ghidra extension
that exports analysis results. Both sides generate their message types from the
schema at `proto/engine.proto`.

## Build the Ghidra extension

Run from the repository root:

```sh
python scripts/bootstrap.py
```

The script installs the pinned Ghidra and Temurin JDK under `.tools/` and runs
the extension's `installExtension` Gradle task with them. Gradle generates Java
sources from `proto/engine.proto`, compiles them into the extension JAR, and packages `protobuf-java` beside that JAR so Ghidra's extension
classloader can load it.

The installable archive is written to:

```text
apps/engine/ghidra-adapter/extension/dist/
```

`installExtension` also unpacks the extension into the project-local Ghidra
installation at `.tools/ghidra/ghidra_12.2_PUBLIC/Ghidra/Extensions/`. This
makes the generated Java classes, protobuf runtime, and `Export.java` available
to headless Ghidra without opening the GUI. Re-run `scripts/bootstrap.py` after
changing `build.gradle` or `engine.proto`. The Rust adapter passes this
directory's `ghidra_scripts/` as `-scriptPath`, so Ghidra runs the repo's
`Export.java` ahead of the installed copy and script edits need no reinstall.
The script also configures Ghidra to
use the project-local JDK at `.tools/java/temurin-25`; the Rust parser also sets
that JDK for each headless process, so no global `JAVA_HOME` change is needed.

## Export an analyzed program

Run the headless analyzer on an ELF from the repository root. Ghidra imports
and analyzes the file in a throwaway project, then runs `Export.java` and writes
one binary Protocol Buffers `Program` message to the requested output path.
Ghidra rejects project paths with hidden components, so the project goes in a
fresh temporary directory:

```sh
.tools/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless "$(mktemp -d)" ReveExport \
  -import /path/to/input.elf \
  -postScript Export.java /absolute/path/to/result.pb
```

In PowerShell, the equivalent command is:

```powershell
$projects = New-Item -ItemType Directory (Join-Path ([IO.Path]::GetTempPath()) (New-Guid))
& ".tools\ghidra\ghidra_12.2_PUBLIC\support\analyzeHeadless.bat" $projects ReveExport `
  -import "C:\path\to\input.elf" `
  -postScript Export.java "C:\path\to\result.pb"
```

The output contains program metadata, Ghidra-recognized functions, and each
function's instructions with addresses, rendered operands, and original
instruction bytes.

## Run the parse example

The `parse` example runs the complete local flow: it opens the binary with
Ghidra, decodes the program Ghidra sends, and prints a short summary of the
shared Rust `Program`. Run `python scripts/bootstrap.py` once first; it
installs the extension into the local Ghidra distribution for headless use.

```sh
cargo run -p reve-ghidra-adapter --example parse -- /path/to/input.elf
```

`GHIDRA_HEADLESS` overrides the launcher, which defaults to the project-local
one under `.tools/ghidra/`. `REVE_GHIDRA_PROJECTS` overrides where projects go,
which defaults to `rêve/projects` in the user's data directory
(`~/Library/Application Support/rêve/projects/` on macOS). On Linux it
defaults to `~/rêve/projects/`, since Ghidra refuses project paths through
hidden directories like `~/.local/share`.

That directory holds one Ghidra project per binary, under `binaries/` and named
after the SHA-256 of the binary's bytes:

```text
binaries/<sha256>/
  reve.lock
  kept
  a-<pid>-<time>-<n>/
    ReveAnalysis.gpr
    ReveAnalysis.rep/
    session.log
```

A binary's first open imports and analyzes it in a new `a-*` attempt
directory. Once Ghidra sends the program, `kept` names that directory and an
edit generation that starts at 0. The project never moves after that, and every
later open uses the one `kept` names. Other `a-*` directories are left by
imports that stopped early, and the next import removes them. Projects that
older builds put directly under the projects directory aren't used.

`reve.lock` is the binary's lease. One rêve window at a time holds it, and only
that window runs Ghidra on the binary, writes `kept`, or writes the binary's
saved exports. The operating system releases the lock when the process exits,
so a crash leaves nothing to clean up.

Each program Ghidra sends is also saved in the user's cache directory
(`~/Library/Caches/rêve/analyses/` on macOS), once it has every decompilation,
alongside an append-only `.edits` journal.
A binary opened before loads from there and replays its `.edits` journal
without waiting for Ghidra. The base `.pb` key hashes the binary's bytes,
`Export.java`, `DecompilerPool.java`, `Serve.java`, `engine.proto`, the
installed extension jar, the Ghidra version, and the attempt `kept` names; the
journal tracks the edit generation so edits append a tiny record instead of
rewriting the full `.pb`. Changing the scripts or schema, reinstalling the
extension, or upgrading Ghidra makes the next open export the kept project
again with `-process`, without analyzing it again. Delete the cache directory
to force a fresh export, and the binary's directory under `binaries/` to force
a fresh analysis.

## Open and edit a program

`GhidraAdapter::open` returns the program and a `GhidraSession` that makes
edits in Ghidra. One Ghidra serves each open binary:

- On a binary's first open, Ghidra imports and analyzes it, runs `Serve.java`,
  sends the program without its decompilations, and stays up as the session.
  Edits are ready as soon as the program is. The decompilations follow, as
  [Stream the decompilations](#stream-the-decompilations) describes.
- On a cached reopen, the program comes from the saved export without waiting
  for Ghidra. The adapter starts Ghidra on the kept project at once, and the
  first edit waits for it to connect. If Ghidra can't start, the program still
  opens and the first edit says why.
- While another window holds the binary, open shows its saved export and the
  session refuses edits. Each edit tries the lease again, so this window takes
  over once the other one closes the binary, unless that window edited it in
  the meantime.

Each `edit` renames a function, sets an end-of-line comment, or adds or removes
a Note bookmark. Ghidra makes the edit in its own transaction, saves the
project, decompiles again every function whose C shows a new name, and answers
with what changed, or with its reason for refusing the edit. Before sending an
edit, the adapter moves the generation in `kept` on by one, so the generation
counts an edit even when Ghidra's answer is lost. Once Ghidra answers, the
adapter appends the edit's `Changes` to the `.edits` journal so reopening
replays it without Ghidra or rewriting the base `.pb`. A lost
connection ends the session. Ghidra is killed, and every later edit is refused. Dropping or closing
the session kills Ghidra, waits for it to exit, and only then releases the
lease. `analyze` opens without starting Ghidra on a cached reopen, then closes
the session.

Ghidra's output goes to `session.log` in the project's attempt directory. Each
launch replaces the previous log.

rêve listens on a loopback port that `Serve.java` connects back to. Before
anything else, the script sends a random token only the adapter knows, so no
other local program can drive Ghidra. The token reaches Ghidra in an
environment variable, since any local user can read a process's arguments.

`cargo test -p reve-ghidra-adapter -- --ignored` opens a real binary with the
Ghidra that `scripts/bootstrap.py` installs. It steers the stream of
decompilations to a late function, renames a function mid-stream, checks the
saved export once the stream ends, then opens the binary again from the saved
export and edits it more. It uses temporary project and cache directories and
takes about a minute.

## Stream the decompilations

A program that comes straight from Ghidra has every function and instruction
but no decompilation. `Serve.java` sends it as soon as the analysis is saved.
It then decompiles on as many worker threads as Ghidra's own parallel
decompiler uses, and sends each function's decompilation as it finishes.
`GhidraSession::decompilations` hands out the receiving end once:

```rust
let Opened { mut program, mut session } = adapter.open(&path, &cancellation)?;
if let Some(mut stream) = session.decompilations() {
    stream.steer().focus(&[cursor, visible]);
    for batch in &mut stream {
        program.fill(batch);
    }
    assert!(matches!(stream.outcome(), Some(Outcome::Whole)));
}
```

- `Decompilations` is an iterator of batches. `next` waits for a decompilation
  and returns every one that arrived since the last call. It is separate from
  the session, so one thread can wait on it while another makes an edit.
- `Steer::focus` names the functions to decompile next, in order. The rest
  follow from the lowest entry up. The latest call wins. A focus asked for
  while an edit is out is sent once Ghidra has answered.
- `outcome` says how the stream ended once `next` has returned `None`:
  `Outcome::Whole`, or `Outcome::Lost` with the reason when Ghidra stopped
  first.
- A program loaded from its saved export is whole already and has no stream.
  Nor does a program whose entry offsets repeat or fall out of order, as an
  overlay's can. `Serve.java` sends it whole, as `Export.java` does, since rêve
  finds a streamed decompilation's function by its offset alone.

One rule keeps a streamed decompilation from undoing an edit. A streamed
decompilation fills only a function that has none, and an edit's changes
replace. `reve_model::Program::fill` and `Program::apply` follow the rule for
the caller, and the session follows it for the program it saves. So an edit
works mid-stream. A rename decompiles again every function that shows the
name, including those the stream hasn't reached. The stream's own
decompilation of such a function is replaced if it came first and dropped if
it comes later.

The saved export is written once, when the program has every decompilation and
no edit is out. A stream that ends with functions still missing is lost and
saves nothing, so the next open exports the kept project again. That happens
when the session closes mid-stream, when Ghidra is lost, or when `Done` comes
early. `analyze` waits for the whole stream, until the same deadline as the
analysis. It fails with a timeout when the deadline comes first. When the
stream is lost, it fails with what `Serve.java` sent wrong, or else with
Ghidra's exit status and the end of its log.

After the program, the connection carries length-delimited envelopes from
`engine.proto`:

| Message | Direction | Carries |
| --- | --- | --- |
| `ToGhidra` | rêve to Ghidra | an `Edit`, or a `Focus` with function entries |
| `FromGhidra` | Ghidra to rêve | the `Changes` that answer an edit, a `Decompiled` function, or `Done` |

`Done` follows the last decompilation of an export. A Ghidra started to edit a
saved program streams nothing and sends no `Done`.

## Test the exporter

`developer_scripts/` isn't packaged into the extension. Run these commands from
`extension/`, with a JDK on your `PATH`.

`DecompilerPoolTest` needs no Ghidra, and CI runs it:

```sh
javac -d /tmp/decompiler-pool ghidra_scripts/DecompilerPool.java developer_scripts/DecompilerPoolTest.java
java -cp /tmp/decompiler-pool DecompilerPoolTest
```

`ExportFaultTest` makes one decompilation throw, then checks that the export
keeps every other function and all instructions. It needs real Ghidra, so CI
doesn't run it. Ghidra compiles each script directory on its own, so the test
needs a directory that also holds the scripts it extends:

```sh
scripts=$(mktemp -d)
cp ghidra_scripts/Export.java ghidra_scripts/DecompilerPool.java developer_scripts/ExportFaultTest.java "$scripts"
"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" "$(mktemp -d)" Test -import <binary> \
  -scriptPath "$scripts" -postScript ExportFaultTest.java "$(mktemp -d)/out.pb"
```

It passes when the log prints `EXPORT_FAULT_OK`.

`ProtoClasspathCheck` checks that Ghidra can load the generated types and the
protobuf runtime from the installed extension:

```sh
"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" "$(mktemp -d)" Test -import <binary> \
  -noanalysis -scriptPath developer_scripts -postScript ProtoClasspathCheck.java
```

It passes when the log prints `PROTO_CLASSPATH_OK`.

Generated Java files, downloaded dependencies, Gradle caches, and the packaged
extension are build artifacts; do not edit or commit them. The Rust adapter
will decode the `.pb` file and convert it into the shared `reve_model::Program`
types.
