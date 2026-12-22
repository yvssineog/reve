#!/usr/bin/env python3
"""Compare rêve's analysis of an ELF with Ghidra's, function by function.

usage: python3 scripts/parity/compare.py <elf> [--show N] [--ghidra DIR]

Ghidra's side is cached in .tools/parity by the ELF's SHA-256, so only the first run is slow.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = Path(__file__).resolve().parent
FUNCTION = re.compile(r'fn (\w+) size=\d+ name="(.*?)" namespace=.*? signature=(?:Some\("(.*?)"\)|None) plate=')


def ghidra_functions(elf, ghidra):
    script = (SCRIPTS / "ReveParity.java").read_bytes()
    key = hashlib.sha256(elf.read_bytes() + script).hexdigest()
    cached = ROOT / ".tools/parity" / f"{key}.tsv"
    if not cached.is_file():
        headless = ghidra / "support/analyzeHeadless"
        if not headless.is_file():
            sys.exit(f"No Ghidra at {ghidra}. Unzip .tools/downloads/ghidra_*.zip there or pass --ghidra.")
        cached.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory() as project:
            out = Path(project) / "functions.tsv"
            command = [headless, project, "parity", "-import", elf, "-scriptPath", SCRIPTS,
                       "-postScript", "ReveParity.java", out, "-deleteProject"]
            run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if not out.is_file():
                sys.exit(f"Ghidra failed:\n{run.stdout[-2000:]}")
            cached.write_bytes(out.read_bytes())
    functions = {}
    for line in cached.read_text().splitlines():
        entry, size, convention, name = line.split("\t")
        functions[int(entry, 16)] = {"name": name, "convention": convention, "body": int(size)}
    return functions


def reve_functions(elf):
    command = ["cargo", "run", "-q", "-p", "reve-analysis", "--example", "dump", "--", elf]
    dump = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True).stdout
    functions, claims, function = {}, {}, None
    for line in dump.splitlines():
        if line.startswith("fn "):
            entry, name, signature = FUNCTION.match(line).groups()
            convention = re.search(r"__\w+call", signature or "")
            function = {"name": name, "convention": convention.group() if convention else "unknown", "body": 0}
            functions[int(entry, 16)] = function
        elif line.startswith("  ") and function is not None and "[" in line:
            address = line.split()[0]
            claims[address] = claims.get(address, 0) + 1
            function["body"] += line[line.index("[") : line.index("]")].count(",") + 1
        elif line.startswith("ref "):
            break
    return functions, sum(count > 1 for count in claims.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("elf", type=Path)
    parser.add_argument("--show", type=int, default=5, help="differences to list per field")
    parser.add_argument("--ghidra", type=Path, default=next(iter(sorted(ROOT.glob(".tools/ghidra/ghidra_*"))), ROOT))
    args = parser.parse_args()
    elf = args.elf.resolve()
    ghidra, (reve, shared) = ghidra_functions(elf, args.ghidra), reve_functions(elf)

    both = sorted(ghidra.keys() & reve.keys())
    missing, extra = sorted(ghidra.keys() - reve.keys()), sorted(reve.keys() - ghidra.keys())
    print(f"functions   {len(both)} shared, {len(missing)} only in Ghidra, {len(extra)} only in rêve")
    for label, entries, side in (("only Ghidra", missing, ghidra), ("only rêve", extra, reve)):
        for entry in entries[: args.show]:
            print(f"  {label} {entry:08x} {side[entry]['name']}")
    differs = bool(missing or extra or shared)
    for field in ("name", "convention", "body"):
        wrong = [entry for entry in both if ghidra[entry][field] != reve[entry][field]]
        differs |= bool(wrong)
        print(f"{field:<11} {len(both) - len(wrong)} of {len(both)} match")
        for entry in wrong[: args.show]:
            print(f"  {entry:08x} {reve[entry]['name']}: Ghidra {ghidra[entry][field]}, rêve {reve[entry][field]}")
    print(f"overlap     {shared} instructions belong to more than one function")
    return differs


if __name__ == "__main__":
    sys.exit(main())
