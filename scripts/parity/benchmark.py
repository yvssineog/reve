#!/usr/bin/env python3
"""Time rêve and headless Ghidra on the same binaries, and print a Markdown table.

usage: python3 scripts/parity/benchmark.py [name ...]

Names are those in corpus.py. Both times are wall time from starting the program to its exit. Ghidra
imports and analyzes. rêve loads, analyzes and also decompiles every function. The two take turns, and
each time is the best of three runs. Quit other programs first.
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
CARGO = ["cargo", "build", "-q", "--release", "-p", "reve-decompiler", "--example", "decompile",
         "--message-format=json"]


def build():
    lines = subprocess.run(CARGO, cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True).stdout.splitlines()
    return next(found for line in lines if (found := json.loads(line).get("executable")))


def timed(command, **options):
    started = time.monotonic()
    run = subprocess.run(command, stdout=subprocess.PIPE, text=True, **options)
    return time.monotonic() - started, run


def reve(example, elf):
    seconds, run = timed([example, elf], stderr=subprocess.DEVNULL, check=True)
    return seconds, json.loads(run.stdout)


def ghidra(elf):
    with tempfile.TemporaryDirectory() as project:
        seconds, run = timed([GHIDRA / "support/analyzeHeadless", project, "benchmark", "-import", elf,
                              "-deleteProject"], stderr=subprocess.STDOUT)
    return seconds if run.returncode == 0 and "Analysis succeeded" in run.stdout else None


def main():
    names = sys.argv[1:] or [*PACKAGES, *BUNDLED]
    if unknown := set(names) - PACKAGES.keys() - BUNDLED.keys():
        sys.exit(f"unknown: {', '.join(sorted(unknown))}")
    example, ours, theirs, counts = build(), {}, {}, {}
    for turn in range(RUNS):
        for name in names:
            elf = corpus_file(name)
            seconds, counts[name] = reve(example, elf)
            ours[name] = min(seconds, ours.get(name, seconds))
            if turn == 0 or theirs[name]:
                seconds = ghidra(elf)
                theirs[name] = seconds and min(seconds, theirs.get(name, seconds))
            print(turn + 1, name, ours[name], theirs[name], file=sys.stderr, flush=True)

    print(f"{platform.platform()}, {platform.machine()}\n")
    print("| Binary | Functions | Failed | rêve analyzes and decompiles | Ghidra analyzes | Ratio |")
    print("| --- | --: | --: | --: | --: | --: |")
    for name in names:
        shown = f"{theirs[name]:.1f} s | {theirs[name] / ours[name]:.1f}" if theirs[name] else "failed | "
        print(f"| {name} | {counts[name]['functions']:,} | {counts[name]['failed']} "
              f"| {ours[name]:.1f} s | {shown} |")


if __name__ == "__main__":
    main()
