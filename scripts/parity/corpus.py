#!/usr/bin/env python3
"""Compare rêve with Ghidra on real binaries: C, C++, Go and Rust, stripped and static.

usage: python3 scripts/parity/corpus.py [name ...]

Debian packages are pinned by hash and kept in .tools/corpus. The files are only read, never run.
"""
import hashlib
import io
import sys
import tarfile
import urllib.request

from compare import FIELDS, GHIDRA, ROOT, compare

LIB = "usr/lib/x86_64-linux-gnu"
# name: (SHA-1 that names the package on snapshot.debian.org, SHA-256 of the package, file in it)
PACKAGES = {
    "sshd": ("285796817a5bbd0a69465876cf7dec2f367d9f27",
             "b4a02524fd2be375624d917ee8102a16567e9e8dd786b41c35e22360cdd37f9d", "usr/sbin/sshd"),
    "nginx": ("c43b500e023372f4b7079a2f2d5ca6ba538b389e",
              "222f1f296cb91a67323fdca0e37c4f34a7be78d14de043f15b2f76acdd8750a9", "usr/sbin/nginx"),
    "libssl": ("774ae73b31deffbc5c60605819dd72fff63499a3",
               "ffefb9af363e0e4592251b2533eb06453c8e470f7772e40263c4b2129251a6d5", f"{LIB}/libssl.so.3"),
    "libcrypto": ("774ae73b31deffbc5c60605819dd72fff63499a3",
                  "ffefb9af363e0e4592251b2533eb06453c8e470f7772e40263c4b2129251a6d5", f"{LIB}/libcrypto.so.3"),
    "sqlite": ("5dcd8c2e2a17ccf50d216e49d5c66d24b370858c",
               "0a459adaffd901109f7811ab65f58e7a957b4907d05539cf3d1184efdcde0468", f"{LIB}/libsqlite3.so.0.8.6"),
    "busybox": ("3827ed7fbd1b3928d5cb45bbe390c27862193e70",
                "598a3fd92bdafc34cd81196b2952ad36e910e47a4ecf162f8ce5e8e262598e53", "usr/bin/busybox"),
    "age": ("be5f50996b48f2795e719036212442b22427bb96",
            "a87ab5ba69a99bc6d8c95935ae467fa877daef50d11d9dabe0520ae01411f85c", "usr/bin/age"),
    "rg": ("e50e70fd7e8db869582c250fdb9bfa7cc46fbe5c",
           "7e0c32510c264c31335fe3b9ae37ab76dcd22f7d1627a0a08518a5bf28b17ac2", "usr/bin/rg"),
}
# Ghidra ships these for Linux: C++ and C with symbols.
BUNDLED = {
    "sleigh": "Ghidra/Features/Decompiler/os/linux_x86_64/sleigh",
    "decompile": "Ghidra/Features/Decompiler/os/linux_x86_64/decompile",
}


def package_file(package, path):
    """Return one file of a .deb: an `ar` archive that holds a data.tar."""
    at = len(b"!<arch>\n")
    while at < len(package):
        name, size = package[at : at + 16].strip(), int(package[at + 48 : at + 58])
        if name.startswith(b"data.tar"):
            with tarfile.open(fileobj=io.BytesIO(package[at + 60 : at + 60 + size])) as files:
                return files.extractfile(f"./{path}").read()
        at += 60 + size + size % 2
    sys.exit(f"no data.tar in the package that holds {path}")


def corpus_file(name):
    if name in BUNDLED:
        return GHIDRA / BUNDLED[name]
    sha1, sha256, path = PACKAGES[name]
    elf = ROOT / ".tools/corpus" / name
    if not elf.is_file():
        with urllib.request.urlopen(f"https://snapshot.debian.org/file/{sha1}", timeout=60) as response:
            package = response.read()
        if hashlib.sha256(package).hexdigest() != sha256:
            sys.exit(f"the package for {name} does not match its SHA-256")
        elf.parent.mkdir(parents=True, exist_ok=True)
        elf.write_bytes(package_file(package, path))
    return elf


def main():
    names = sys.argv[1:] or [*PACKAGES, *BUNDLED]
    if unknown := set(names) - PACKAGES.keys() - BUNDLED.keys():
        sys.exit(f"unknown: {', '.join(sorted(unknown))}")
    print(f"{'binary':<10}{'Ghidra':>8}{'missing':>9}{'extra':>7}" + "".join(f"{field:>12}" for field in FIELDS))
    for name in names:
        result = compare(corpus_file(name))
        shared = len(result.both)
        rates = "".join(f"{100 * (shared - len(result.wrong[field])) / max(shared, 1):>11.1f}%" for field in FIELDS)
        print(f"{name:<10}{shared + len(result.missing):>8}{len(result.missing):>9}{len(result.extra):>7}{rates}",
              flush=True)


if __name__ == "__main__":
    main()
