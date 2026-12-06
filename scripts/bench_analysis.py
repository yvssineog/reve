#!/usr/bin/env python3
"""Time rêve's Ghidra analysis of a binary: one JSON line per run, then a summary line.

Each run does what GhidraAdapter::analyze does for a binary with no saved project or
export (apps/engine/ghidra-adapter/src/headless.rs): analyzeHeadless on a fresh project,
-import, then the -postScript Export.java. Export.java runs through BenchExport, a
subclass that only prints how long decompilation took, so the export is Export.java's.

    python3 scripts/bench_analysis.py BINARY [--runs N] [--keep DIR] >> runs.jsonl
    python3 scripts/bench_analysis.py --summary runs.jsonl

--keep DIR saves each run's timestamped log, export and CPU timeline. Extra JVM flags
(a JFR recording, say) go in GHIDRA_HEADLESS_JAVA_OPTIONS, which analyzeHeadless reads.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = ROOT / "apps/engine/ghidra-adapter/ghidra-extension/ghidra_scripts"
HEADLESS = Path(os.environ.get("GHIDRA_HEADLESS") or ROOT / ".tools/ghidra/ghidra_12.2_PUBLIC/support/analyzeHeadless")
JAVA_HOME = ROOT / ".tools/java/temurin-25"
SAMPLE_SECONDS = 0.5

BENCH_EXPORT = """\
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import java.util.Iterator;
import java.util.Map;
import reve.engine.v1.Engine;

public class BenchExport extends Export {
	@Override
	protected Map<Address, Engine.Decompilation> decompile(Program program, Iterator<Function> functions)
			throws Exception {
		long start = System.nanoTime();
		try {
			return super.decompile(program, functions);
		} finally {
			println("BENCH_DECOMPILE_SECONDS: " + (System.nanoTime() - start) / 1e9);
		}
	}
}
"""

# A phase runs from the first log line holding its marker to the next phase's marker.
PHASES = [
    ("startup", None),
    ("import", "IMPORTING: "),
    ("analysis", "ANALYZING all memory and code"),
    # BenchExport by name: a -preScript also logs "Execute script: ".
    ("export", "Execute script: BenchExport.java"),
    ("save_exit", "EXPORT_OK: "),
]
ANALYZER_TIME = re.compile(r"^ {4}(\S.*?)\s+(\d+\.\d{3}) secs$")
DECOMPILE_TIME = re.compile(r"BENCH_DECOMPILE_SECONDS: ([\d.]+)")
FUNCTIONS = re.compile(r"EXPORT_OK: .* \((\d+) functions\)")


def bench_scripts():
    """Export.java beside BenchExport.java: Ghidra compiles each script directory on its own."""
    directory = Path(tempfile.gettempdir()) / f"reve-bench-scripts-{hashlib.sha256(bytes(ROOT)).hexdigest()[:12]}"
    directory.mkdir(exist_ok=True)
    sources = {p.name: p.read_bytes() for p in SCRIPTS.glob("*.java")}
    sources["BenchExport.java"] = BENCH_EXPORT.encode()
    for name, source in sources.items():
        target = directory / name
        # Rewrite only on change, with a fresh mtime, so Ghidra's compiled-bundle cache stays exact.
        if not target.exists() or target.read_bytes() != source:
            target.write_bytes(source)
    return directory


def cpu_seconds(text):
    return sum(float(part) * 60**power for power, part in enumerate(reversed(text.split(":"))))


def sample_cpu(group, stop, timeline):
    """Every SAMPLE_SECONDS, the CPU the process group's Java and native processes used."""
    last = {}
    while not stop.wait(SAMPLE_SECONDS):
        listing = subprocess.run(["ps", "-A", "-o", "pgid=,pid=,time=,comm="], capture_output=True, text=True).stdout
        now = time.monotonic()
        java = native = 0.0
        for line in listing.splitlines():
            pgid, pid, cpu, command = line.split(None, 3)
            if int(pgid) != group:
                continue
            # An exited process reads 0:00.00 until it is reaped.
            seconds = max(cpu_seconds(cpu), last.get(pid, 0.0))
            delta, last[pid] = seconds - last.get(pid, 0.0), seconds
            if command.endswith("java"):
                java += delta
            else:
                native += delta
        timeline.append((now, java, native))


def run_once(binary, keep):
    job = Path(tempfile.mkdtemp(prefix="reve-bench-"))
    export = job / "result.pb"
    command = [HEADLESS, job, "ReveAnalysis", "-import", binary.resolve(),
               "-scriptPath", bench_scripts(), "-postScript", "BenchExport.java", export]
    environment = dict(os.environ, JAVA_HOME=str(JAVA_HOME), PATH=f"{JAVA_HOME}/bin:{os.environ['PATH']}")
    load, epoch = os.getloadavg()[0], time.time()
    started = time.monotonic()
    try:
        process = subprocess.Popen(list(map(str, command)), env=environment, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, start_new_session=True)
        stop, timeline = threading.Event(), []
        sampler = threading.Thread(target=sample_cpu, args=(process.pid, stop, timeline))
        sampler.start()
        marks, log = {"startup": 0.0}, []
        for line in process.stdout:
            at = time.monotonic() - started
            log.append((at, line))
            for phase, marker in PHASES[1:]:
                if marker in line and phase not in marks:
                    marks[phase] = at
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        wall = time.monotonic() - started
        stop.set()
        sampler.join()
        text = "".join(line for _, line in log)
        if process.returncode != 0 or len(marks) != len(PHASES) or not export.is_file():
            sys.stderr.write(text[-6000:])
            raise SystemExit(f"Ghidra failed on {binary} (exit {process.returncode}, phases {sorted(marks)})")

        bounds = [marks[name] for name, _ in PHASES] + [wall]
        phases = {}
        for index, (name, _) in enumerate(PHASES):
            begin, end = bounds[index], bounds[index + 1]
            samples = [(j, n) for t, j, n in timeline if begin <= t - started - SAMPLE_SECONDS / 2 < end]
            java, native = sum(j for j, _ in samples), sum(n for _, n in samples)
            phases[name] = {"wall_s": round(end - begin, 3), "java_cpu_s": round(java, 2),
                            "native_cpu_s": round(native, 2), "cores": round((java + native) / (end - begin), 2)}
        phases["export"]["decompile_s"] = round(float(DECOMPILE_TIME.search(text).group(1)), 3)
        data = export.read_bytes()
        record = {
            "binary": binary.name,
            "id": f"{binary.name}-{int(time.time())}",
            "load1": round(load, 2),
            "started": round(epoch, 3),
            "wall_s": round(wall, 3),
            "cpu_s": round(usage.ru_utime + usage.ru_stime, 2),
            "phases": phases,
            "analyzers": {m.group(1): float(m.group(2)) for m in map(ANALYZER_TIME.match, text.splitlines()) if m},
            "functions": int(FUNCTIONS.search(text).group(1)),
            "export_bytes": len(data),
            "export_sha256": hashlib.sha256(data).hexdigest(),
        }
        if keep:
            keep.mkdir(parents=True, exist_ok=True)
            (keep / f"{record['id']}.log").write_text("".join(f"{at:9.3f} {line}" for at, line in log))
            shutil.copyfile(export, keep / f"{record['id']}.pb")
            (keep / f"{record['id']}.timeline.json").write_text(
                json.dumps([(round(t - started, 3), round(j, 2), round(n, 2)) for t, j, n in timeline]))
        return record
    finally:
        shutil.rmtree(job, ignore_errors=True)


def numbers(record, prefix=""):
    for key, value in record.items():
        if isinstance(value, dict):
            yield from numbers(value, f"{prefix}{key}.")
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            yield prefix + key, value


def summarize(records):
    """Per binary: median, min and max of every numeric field, and the distinct export digests."""
    runs = defaultdict(list)
    for record in records:
        if "summary" not in record:
            runs[record["binary"]].append(record)
    for binary, group in runs.items():
        fields = defaultdict(list)
        for record in group:
            for key, value in numbers(record):
                fields[key].append(value)
        yield {"summary": binary, "runs": len(group),
               "export_sha256": sorted({r["export_sha256"] for r in group}),
               "fields": {k: {"median": statistics.median(v), "min": min(v), "max": max(v)} for k, v in fields.items()}}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", nargs="?", type=Path)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--keep", type=Path, help="save each run's log, export and CPU timeline here")
    parser.add_argument("--summary", nargs="+", type=Path, metavar="RUNS_JSONL")
    args = parser.parse_args()
    if args.summary:
        records = [json.loads(line) for path in args.summary for line in path.read_text().splitlines() if line]
        for summary in summarize(records):
            print(json.dumps(summary))
        return
    if not args.binary:
        parser.error("give a BINARY to analyze or --summary RUNS_JSONL")
    records = []
    for index in range(args.runs):
        record = run_once(args.binary, args.keep)
        records.append(record)
        print(json.dumps(record), flush=True)
        print(f"{args.binary.name} run {index + 1}/{args.runs}: {record['wall_s']:.1f} s wall, "
              f"{record['cpu_s']:.1f} s CPU", file=sys.stderr)
    for summary in summarize(records):
        print(json.dumps(summary))


if __name__ == "__main__":
    main()
