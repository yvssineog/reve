#!/usr/bin/env python3
"""Measure one hillclimb attempt with the frozen bench_analysis.py, then gate its exports.

    python3 scripts/hillclimb_attempt.py ID [decompile=3 sleigh=1 demangler_gnu_v2_41=1] [KEY=VALUE ...]

Arguments that name a benchmark binary set its run count; any other KEY=VALUE goes into the
environment (GHIDRA_HEADLESS, GHIDRA_HEADLESS_JAVA_OPTIONS, GHIDRA_HEADLESS_MAXMEM). REVE_GHIDRA_DIR
picks the Ghidra install whose native binaries are the benchmark inputs; it defaults to .tools. Runs land in
~/.cache/reve-hillclimb/attempt-ID/. Every export goes through export_parity against the baseline
exports; an export byte-identical to a baseline one is deleted after it passes, others are kept.
Prints medians against baseline/summary.jsonl. `--report ID` reprints them without running.

Paired mode: an `A.KEY=VALUE` or `B.KEY=VALUE` argument sets KEY for the reference (A) or the
candidate (B) config only, and a binary's count becomes a number of pairs, run interleaved
ABAB... so machine load hits both configs alike. Runs land in runs-A/ and runs-B/ and both are
gated. The report gives, per binary, the median of the per-pair differences B - A with a
sign-test interval for the median (its exact coverage printed), and the mean with a 95% t
interval, for wall, CPU, the analysis phase and export decompilation.
"""
import gzip
import json
import os
import shutil
import math
import statistics
import subprocess
import sys
from pathlib import Path

HILL = Path.home() / ".cache/reve-hillclimb"
ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "scripts/bench_analysis.py"
GHIDRA = Path(os.environ.get("REVE_GHIDRA_DIR") or ROOT / ".tools/ghidra/ghidra_12.2_PUBLIC")
BINARIES = {
    "decompile": GHIDRA / "Ghidra/Features/Decompiler/os/linux_x86_64/decompile",
    "sleigh": GHIDRA / "Ghidra/Features/Decompiler/os/linux_x86_64/sleigh",
    "demangler_gnu_v2_41": GHIDRA / "GPL/DemanglerGnu/os/linux_x86_64/demangler_gnu_v2_41",
}
ANALYZERS = ("Call Convention ID", "Demangler GNU", "GCC Exception Handlers",
             "x86 Constant Reference Analyzer", "Stack", "Decompiler Switch Analysis - One Time")


def records(path):
    return [json.loads(l) for l in path.read_text().splitlines() if l and '"summary"' not in l] if path.exists() else []


def baseline():
    out = {}
    for line in (HILL / "baseline/summary.jsonl").read_text().splitlines():
        r = json.loads(line)
        if "summary" in r:
            out[r["summary"]] = {k: v["median"] for k, v in r["fields"].items()}
    return out


def parity_executable():
    """Build export_parity and return the path cargo reports, wherever its target directory is."""
    build = subprocess.run(["cargo", "build", "-q", "-p", "reve-ghidra-adapter", "--example", "export_parity",
                            "--message-format=json"], cwd=ROOT, capture_output=True, text=True, check=True)
    for line in build.stdout.splitlines():
        message = json.loads(line)
        if message.get("reason") == "compiler-artifact" and message["target"]["name"] == "export_parity":
            return message["executable"]
    raise SystemExit("cargo built no export_parity executable")


def gate(binary, directory, runs="runs"):
    """export_parity on each kept export of BINARY in directory/runs; returns (passed, failed) counts."""
    executable = parity_executable()
    sha = lambda p: subprocess.run(["shasum", "-a", "256", p], capture_output=True, text=True).stdout.split()[0]
    references, seen = [], set()
    for pb in sorted((HILL / "baseline/runs").glob(f"{binary}-*.pb")):
        digest = sha(pb)
        if digest not in seen:
            seen.add(digest)
            references.append(str(pb))
    passed = failed = 0
    done = (directory / "gate.txt").read_text() if (directory / "gate.txt").exists() else ""
    with open(directory / "gate.txt", "a") as log:
        for pb in sorted((directory / runs).glob(f"{binary}-*.pb")):
            if f"== {pb.name} " in done:
                continue
            result = subprocess.run(["nice", "-n", "10", executable, pb, *references], capture_output=True, text=True)
            lines = result.stdout.splitlines()
            log.write(f"== {pb.name} exit={result.returncode}\n" + "\n".join(lines[:8] + lines[-1:]) + "\n")
            if result.returncode == 0:
                passed += 1
                if sha(pb) in seen:
                    pb.unlink()
            else:
                failed += 1
    return passed, failed


def report(directory):
    base = baseline()
    for path in sorted(directory.glob("*.jsonl")):
        runs = records(path)
        if not runs:
            continue
        binary = runs[0]["binary"]
        med = lambda f: statistics.median(f(r) for r in runs)
        spread = lambda f: (max(map(f, runs)) - min(map(f, runs))) / med(f) * 100
        wall, cpu = med(lambda r: r["wall_s"]), med(lambda r: r["cpu_s"])
        b = base[binary]
        print(f"{binary}: {len(runs)} runs  wall {wall:.1f} s ({(wall / b['wall_s'] - 1) * 100:+.1f}%, spread {spread(lambda r: r['wall_s']):.0f}%)"
              f"  cpu {cpu:.1f} s ({(cpu / b['cpu_s'] - 1) * 100:+.1f}%, spread {spread(lambda r: r['cpu_s']):.0f}%)"
              f"  load1 {med(lambda r: r['load1']):.1f}  [baseline {b['wall_s']:.1f} / {b['cpu_s']:.1f}]")
        for phase in ("startup", "import", "analysis", "export"):
            w = med(lambda r: r["phases"][phase]["wall_s"])
            print(f"    {phase:9} {w:6.2f} s (baseline {b[f'phases.{phase}.wall_s']:6.2f})", end="")
            print(f"  decompile {med(lambda r: r['phases']['export']['decompile_s']):.2f} (baseline {b['phases.export.decompile_s']:.2f})" if phase == "export" else "")
        for name in ANALYZERS:
            values = [r["analyzers"].get(name) for r in runs if name in r["analyzers"]]
            if values:
                print(f"    {name:40} {statistics.median(values):6.2f} s (baseline {b.get('analyzers.' + name, 0):6.2f})")
    gate_log = directory / "gate.txt"
    if gate_log.exists():
        print("gate:", " ".join(l for l in gate_log.read_text().splitlines() if l.startswith("==")))


PAIRED = {"wall": lambda r: r["wall_s"], "cpu": lambda r: r["cpu_s"],
          "analysis": lambda r: r["phases"]["analysis"]["wall_s"],
          "decompile": lambda r: r["phases"]["export"]["decompile_s"]}
T95 = {1: 12.71, 2: 4.30, 3: 3.18, 4: 2.78, 5: 2.57, 6: 2.45, 7: 2.36, 8: 2.31, 9: 2.26, 10: 2.23}


def sign_interval(differences):
    """Sign-test interval for the median: [d(k), d(n+1-k)] for the largest k covering at least
    90%, else k=1 (n < 5 can't reach 90%). Returns (low, high, exact coverage)."""
    d, n = sorted(differences), len(differences)
    coverage = lambda k: 1 - 2 * sum(math.comb(n, i) for i in range(k)) / 2**n
    k = max([k for k in range(1, n // 2 + 1) if coverage(k) >= 0.90], default=1)
    return d[k - 1], d[n - k], coverage(k)


def paired_report(directory):
    for path in sorted(directory.glob("B-*.jsonl")):
        a_runs, b_runs = records(directory / f"A-{path.name[2:]}"), records(path)
        pairs = list(zip(a_runs, b_runs))
        if not pairs:
            continue
        print(f"{b_runs[0]['binary']}: {len(pairs)} pairs, load1 {statistics.median(r['load1'] for r in a_runs + b_runs):.1f}")
        for name, field in PAIRED.items():
            d = [field(b) - field(a) for a, b in pairs]
            ref = statistics.median(field(a) for a, _ in pairs)
            low, high, cover = sign_interval(d)
            mean = statistics.mean(d)
            half = T95.get(len(d) - 1, 2.0) * statistics.stdev(d) / math.sqrt(len(d)) if len(d) > 1 else float("nan")
            pct = lambda x: f"{x / ref * 100:+.1f}%"
            print(f"    {name:9} A {ref:7.2f} s  median d {statistics.median(d):+6.2f} s ({pct(statistics.median(d))})"
                  f" [{low:+.2f}, {high:+.2f}] {cover * 100:.0f}%  mean {mean:+.2f} ± {half:.2f} (95% t)"
                  f"  d: {' '.join(f'{x:+.1f}' for x in d)}")
    gate_log = directory / "gate.txt"
    if gate_log.exists():
        print("gate:", " ".join(l for l in gate_log.read_text().splitlines() if l.startswith("==")))


def run_paired(directory, counts, env):
    configs = {side: {k: v for k, v in env.items() if k[:2] not in ("A.", "B.")} for side in "AB"}
    for key, value in env.items():
        if key[:2] in ("A.", "B."):
            configs[key[0]][key[2:]] = value
    for binary, pairs in counts.items():
        for index in range(pairs):
            for side in "AB":
                with open(directory / f"{side}-{binary}.jsonl", "a") as out, open(directory / f"{side}-{binary}.stderr", "a") as err:
                    status = subprocess.run(["nice", "-n", "10", sys.executable, BENCH, BINARIES[binary], "--runs", "1",
                                             "--keep", directory / f"runs-{side}"], env=configs[side], stdout=out, stderr=err).returncode
                if status:
                    print(f"{binary} {side} pair {index + 1}: bench failed (exit {status}), see {directory}/{side}-{binary}.stderr")
        for side in "AB":
            passed, failed = gate(binary, directory, f"runs-{side}")
            print(f"{binary} {side}: gate {passed} passed, {failed} FAILED")
    for log in list((directory / "runs-A").glob("*.log")) + list((directory / "runs-B").glob("*.log")):
        with open(log, "rb") as src, gzip.open(f"{log}.gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
        log.unlink()
    paired_report(directory)


def main():
    if sys.argv[1] == "--report":
        directory = HILL / f"attempt-{sys.argv[2]}"
        paired_report(directory) if any(directory.glob("B-*.jsonl")) else report(directory)
        return
    ident, counts, env = sys.argv[1], {}, dict(os.environ)
    for arg in sys.argv[2:]:
        key, value = arg.split("=", 1)
        if key in BINARIES:
            counts[key] = int(value)
        else:
            env[key] = value
    counts = counts or {"decompile": 3, "sleigh": 1, "demangler_gnu_v2_41": 1}
    directory = HILL / f"attempt-{ident}"
    (directory / "runs").mkdir(parents=True, exist_ok=True)
    with open(directory / "env.txt", "a") as note:
        note.write(" ".join(a for a in sys.argv[2:]) + "\n")
    if any(k[:2] in ("A.", "B.") for k in env):
        run_paired(directory, counts, env)
        return
    for binary, runs in counts.items():
        with open(directory / f"{binary}.jsonl", "a") as out, open(directory / f"{binary}.stderr", "a") as err:
            status = subprocess.run(["nice", "-n", "10", sys.executable, BENCH, BINARIES[binary], "--runs", str(runs),
                                     "--keep", directory / "runs"], env=env, stdout=out, stderr=err).returncode
        if status:
            print(f"{binary}: bench failed (exit {status}), see {directory}/{binary}.stderr")
        passed, failed = gate(binary, directory)
        print(f"{binary}: gate {passed} passed, {failed} FAILED")
    for log in (directory / "runs").glob("*.log"):
        with open(log, "rb") as src, gzip.open(f"{log}.gz", "wb") as dst:
            shutil.copyfileobj(src, dst)
        log.unlink()
    report(directory)


if __name__ == "__main__":
    main()
