#!/usr/bin/env bash
# Copyright 2026 Edzel Buhisan
# SPDX-License-Identifier: Apache-2.0
# Run the AQS validation executable on Linux (for example WSL2 Ubuntu) against a temporary copy of
# the sources, so Windows bin/obj folders in the shared checkout are not overwritten.
# Usage (from PowerShell):
#   wsl.exe -d Ubuntu-24.04 -- bash /mnt/<drive>/<path>/aqs/tools/Run-LinuxValidation.sh
# Optional: DOTNET=/path/to/dotnet (default: dotnet on PATH, then ~/.dotnet/dotnet).
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd -- "$script_dir/.." && pwd)"
dotnet_bin="${DOTNET:-$(command -v dotnet || echo "$HOME/.dotnet/dotnet")}"
[[ -x "$dotnet_bin" ]] || { echo "dotnet not found; set DOTNET=" >&2; exit 2; }

work="$(mktemp -d /tmp/aqs-linux.XXXXXX)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src" "$work/tests"
cp -r "$root/src/System.Aqs.Cipher" "$work/src/"
cp -r "$root/tests/System.Aqs.Cipher.Tests" "$work/tests/"
find "$work" -type d \( -name bin -o -name obj \) -prune -exec rm -rf {} +

# If Setup-LinuxOpenSsl35.sh has been run, prefer that OpenSSL: Ubuntu 24.04's 3.0.13 provides no
# ML-KEM, ML-DSA or SLH-DSA, so without it every provider-dependent group skips.
if [[ -d "$HOME/opt/openssl35/lib" ]]; then
  export LD_LIBRARY_PATH="$HOME/opt/openssl35/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
  echo "openssl override: $HOME/opt/openssl35/lib"
fi

echo "host: $(uname -srm)"
echo "openssl: $(openssl version 2>/dev/null || echo unavailable)"
echo "dotnet sdk: $("$dotnet_bin" --version)"
cd "$work"
"$dotnet_bin" run --project tests/System.Aqs.Cipher.Tests/System.Aqs.Cipher.Tests.csproj -c Release
