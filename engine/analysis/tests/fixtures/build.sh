#!/bin/sh
# Rebuilds the ELF fixtures from sample.c and debug.c with Ubuntu 24.04's gcc (needs Docker).
set -eu
cd "$(dirname "$0")"
docker run --rm --platform linux/amd64 -v "$PWD":/fixtures -w /fixtures ubuntu:24.04 sh -eu -c '
  apt-get -qq update >/dev/null
  apt-get -qq install -y gcc libc6-dev >/dev/null
  gcc -O2 -fno-pie -no-pie -fcf-protection=none -o sample-nopie sample.c
  gcc -O2 -fpie -pie -fcf-protection=full -o sample-pie sample.c
  gcc -O2 -fpie -pie -fcf-protection=full -Wl,-z,pack-relative-relocs -o sample-pie-relr sample.c
  strip -s -o sample-pie-stripped sample-pie
  gcc -g -O2 -fpie -pie -fcf-protection=full -o sample-debug debug.c
  strip -s --keep-section=".debug_*" sample-debug
'
