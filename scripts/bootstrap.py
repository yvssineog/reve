#!/usr/bin/env python3
"""Fetch the Apache-2.0 SLEIGH C++ decompiler sources, x86 processor specs, and their licence into .tools/sleigh."""

import hashlib
import shutil
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"
DEST = TOOLS / "sleigh"
# engine/decompiler/build.rs watches this file to rebuild the worker after an install.
STAMP = DEST / "archive.sha256"

ARCHIVE_NAME = "ghidra_12.2_PUBLIC_20261016.zip"
ARCHIVE_URL = f"https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/{ARCHIVE_NAME}"
ARCHIVE_SHA256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"

KEEP_PREFIXES = (
    "Ghidra/Features/Decompiler/src/decompile/cpp/",
    "Ghidra/Processors/x86/data/languages/",
)
# Shipped beside the specs in the app bundle; this archive has no NOTICE file.
KEEP_FILES = ("LICENSE",)
MARKERS = (
    "LICENSE",
    "Ghidra/Features/Decompiler/src/decompile/cpp/sleigh_arch.cc",
    "Ghidra/Processors/x86/data/languages/x86-64.sla",
)


def is_installed() -> bool:
    if not STAMP.is_file() or STAMP.read_text().strip() != ARCHIVE_SHA256:
        return False
    return all((DEST / marker).is_file() for marker in MARKERS)


def download_archive() -> Path:
    path = TOOLS / "downloads" / ARCHIVE_NAME
    if path.exists():
        return path

    print(f"Downloading {ARCHIVE_NAME}")
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_name(ARCHIVE_NAME + ".part")
    urllib.request.urlretrieve(
        ARCHIVE_URL,
        part,
        lambda n, size, _: print(f"\r  {n * size >> 20} MiB", end=""),
    )
    print()

    digest = hashlib.sha256()
    with part.open("rb") as file:
        for chunk in iter(lambda: file.read(1 << 20), b""):
            digest.update(chunk)
    if digest.hexdigest() != ARCHIVE_SHA256:
        part.unlink()
        sys.exit(f"SHA-256 mismatch for {ARCHIVE_NAME}")
    part.replace(path)
    return path


def extract_sleigh(archive: Path) -> None:
    print(f"Installing {DEST.relative_to(ROOT)}")
    TOOLS.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=TOOLS) as scratch:
        staging = Path(scratch) / "sleigh"
        staging.mkdir()
        with zipfile.ZipFile(archive) as zipped:
            for info in zipped.infolist():
                if info.is_dir():
                    continue
                _, _, rel = info.filename.partition("/")
                if rel not in KEEP_FILES and not rel.startswith(KEEP_PREFIXES):
                    continue
                target = staging / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                with zipped.open(info) as src, target.open("wb") as dst:
                    shutil.copyfileobj(src, dst)
        (staging / STAMP.name).write_text(ARCHIVE_SHA256 + "\n")
        if DEST.exists():
            shutil.rmtree(DEST)
        staging.rename(DEST)


def main() -> None:
    if not is_installed():
        extract_sleigh(download_archive())
    print(f"Ready: {DEST.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
