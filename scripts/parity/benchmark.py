#!/usr/bin/env python3
"""Time rêve and headless Ghidra on the same binaries, and print a Markdown table.

usage: python3 scripts/parity/benchmark.py [name ...]

Names are those in corpus.py. Ghidra's time covers starting, importing and analyzing, without
decompiling. rêve's covers loading and analyzing, then decompiling every function. Each is the best
of three runs for rêve and one run for Ghidra. Quit other programs first: this measures wall time.
"""
import json
import platform
import subprocess
import sys
import tempfile
import time

from compare import GHIDRA, ROOT
from corpus import BUNDLED, PACKAGES, corpus_file

RUNS = 3


def reve(elf):
    command = ["cargo", "run", "-q", "--release", "-p", "reve-decompiler", "--example", "decompile", "--", elf]
    runs = [json.loads(subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True).stdout)
            for _ in range(RUNS)]
    return min(runs, key=lambda run: run["decompiled"])


def ghidra(elf):
    with tempfile.TemporaryDirectory() as project:
        command = [GHIDRA / "support/analyzeHeadless", project, "benchmark", "-import", elf, "-deleteProject"]
        started = time.monotonic()
        run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        seconds = time.monotonic() - started
    return seconds if run.returncode == 0 and "Analysis succeeded" in run.stdout else None


def main():
    names = sys.argv[1:] or [*PACKAGES, *BUNDLED]
    if unknown := set(names) - PACKAGES.keys() - BUNDLED.keys():
        sys.exit(f"unknown: {', '.join(sorted(unknown))}")
    print(f"{platform.platform()}, {platform.machine()}\n")
    print("| Binary | Functions | Failed | rêve analyzes | rêve decompiles all | Ghidra analyzes |")
    print("| --- | --: | --: | --: | --: | --: |")
    for name in names:
        elf = corpus_file(name)
        ours, theirs = reve(elf), ghidra(elf)
        shown = f"{theirs:.0f} s" if theirs else "failed"
        print(f"| {name} | {ours['functions']:,} | {ours['failed']} | {ours['analyzed']:.1f} s "
              f"| {ours['decompiled']:.1f} s | {shown} |", flush=True)


if __name__ == "__main__":
    main()
