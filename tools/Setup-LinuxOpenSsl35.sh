#!/usr/bin/env bash
# Copyright 2026 Edzel Buhisan
# SPDX-License-Identifier: Apache-2.0
# Install the OpenSSL 3.5.x runtime libraries into the current user's home directory on a Linux host
# (for example WSL2 Ubuntu 24.04), so that .NET's post-quantum backends become available.
#
# Why this exists
# ---------------
# .NET 10 exposes System.Security.Cryptography.SlhDsa (FIPS 205), MLKem (FIPS 203) and MLDsa (FIPS 204)
# on every host, but on Linux the implementations come from OpenSSL through SlhDsaOpenSsl and friends:
#   * SLH-DSA needs OpenSSL 3.5 or later
#   * ML-KEM and ML-DSA need OpenSSL 3.5 or later
# Ubuntu 24.04 ships OpenSSL 3.0.13, so all three report IsSupported = false and the AQS validation
# suite skips every provider-dependent group, including the whole AQS-CS-20 handshake.
#
# What it does, and does not do
# -----------------------------
#  * Downloads the prebuilt libssl3t64 package from the Ubuntu archive and extracts it with dpkg-deb.
#  * Copies only libcrypto.so.3 and libssl.so.3 into $HOME/opt/openssl35/lib.
#  * Needs NO root and NO compiler. It never runs apt, never writes outside $HOME, and leaves the
#    system OpenSSL at /usr/bin/openssl completely untouched.
#  * Nothing picks these libraries up unless LD_LIBRARY_PATH points at them, so no other program on
#    the machine is affected.
#
# Usage (from PowerShell):
#   wsl.exe -- bash /mnt/<drive>/<path>/aqs/tools/Setup-LinuxOpenSsl35.sh
# Then run the suite with the libraries ahead of the system ones:
#   wsl.exe -- bash -c 'LD_LIBRARY_PATH=$HOME/opt/openssl35/lib bash /mnt/.../tools/Run-LinuxValidation.sh'
#
# A note on versions: the Ubuntu archive currently publishes 3.5.3. Any 3.5.x satisfies .NET's
# requirement. Getting one exact upstream patch release instead would mean building OpenSSL from
# source, which needs build-essential and therefore root on a host that has no compiler.
set -euo pipefail

dest="$HOME/opt/openssl35"
suite="${SUITE:-questing}"          # the Ubuntu series whose openssl is 3.5.x
work="$(mktemp -d /tmp/openssl35.XXXXXX)"
trap 'rm -rf "$work"' EXIT

command -v curl    >/dev/null || { echo "curl is required" >&2; exit 2; }
command -v dpkg-deb >/dev/null || { echo "dpkg-deb is required" >&2; exit 2; }

echo "== locating libssl3t64 in the $suite package index =="
index="http://archive.ubuntu.com/ubuntu/dists/$suite/main/binary-amd64/Packages.gz"
filename="$(curl -fsSL --max-time 240 "$index" | zcat \
            | awk '/^Package: libssl3t64$/{f=1} f&&/^Filename: /&&!d{print $2; d=1}')"
[[ -n "$filename" ]] || { echo "could not find libssl3t64 in $suite" >&2; exit 1; }
echo "   $filename"

echo "== downloading =="
curl -fsSL --max-time 240 -o "$work/libssl.deb" "http://archive.ubuntu.com/ubuntu/$filename"
dpkg-deb -x "$work/libssl.deb" "$work/x"

lib="$(find "$work/x" -name 'libcrypto.so.3' -print -quit)"
[[ -n "$lib" ]] || { echo "libcrypto.so.3 not present in the package" >&2; exit 1; }
libdir="$(dirname "$lib")"

# Refuse to install a library this host's glibc cannot load, rather than leaving a broken path behind.
host_glibc="$(ldd --version | head -1 | grep -oE '[0-9]+\.[0-9]+$')"
needed="$(strings "$lib" | grep -oE 'GLIBC_2\.[0-9]+' | sort -uV | tail -1 | cut -d_ -f2)"
echo "== glibc: host $host_glibc, library needs up to $needed =="
if [[ "$(printf '%s\n%s\n' "$needed" "$host_glibc" | sort -V | tail -1)" != "$host_glibc" ]]; then
  echo "refusing to install: the library needs glibc $needed but this host has $host_glibc" >&2
  exit 1
fi

mkdir -p "$dest/lib"
cp -a "$libdir"/libcrypto.so* "$libdir"/libssl.so* "$dest/lib/"
[[ -d "$libdir/ossl-modules" ]] && cp -a "$libdir/ossl-modules" "$dest/lib/"

echo "== installed =="
ls -l "$dest/lib"
strings "$dest/lib/libcrypto.so.3" | grep -m1 -E '^OpenSSL 3\.'
echo "system openssl, unchanged: $(/usr/bin/openssl version)"
echo
echo "Use it with:  export LD_LIBRARY_PATH=$dest/lib:\$LD_LIBRARY_PATH"
