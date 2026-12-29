#!/usr/bin/env bash
# Copyright 2026 Edzel Buhisan
# SPDX-License-Identifier: Apache-2.0
# Download the Microsoft Cryptographic Provider Development Kit (CPDK) on WSL/Linux.
#
#   https://www.microsoft.com/en-us/download/details.aspx?id=30688
#
# The CPDK is the SDK for writing CNG providers. It matters here because a platform
# SLH-DSA backend for System.Security.Cryptography.SlhDsa on Windows would have to come
# through CNG, and SlhDsaCng reports unsupported on current Windows 11 builds.
#
# What this does NOT do:
#   * It does not run the installer. cpdksetup.exe is a Windows executable and cannot run
#     under WSL; download here, install on the Windows side.
#   * It does not use sudo, install packages, or write anything outside the target directory.
#
# Usage:
#   bash tools/Get-CpdkDownload.sh [target-dir] [--force]
#
# Default target: $HOME/downloads/cpdk  (its own directory, because downloaded files are
# untrusted input and should not land next to scripts or source).

set -euo pipefail

DETAILS_URL="https://www.microsoft.com/en-us/download/details.aspx?id=30688"
# Resolved from the details page on 2026-12-25. Used only if scraping the page fails.
PINNED_URL="https://download.microsoft.com/download/1/7/6/176909b0-50f2-4df3-b29b-830a17ea7e38/CPDK_RELEASE_UPDATE/cpdksetup.exe"
UA="Mozilla/5.0 (compatible; cpdk-fetch/1.0)"

TARGET_DIR="${HOME}/downloads/cpdk"
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) TARGET_DIR="$arg" ;;
  esac
done

command -v curl >/dev/null || { echo "curl is required and was not found." >&2; exit 1; }

echo "== Cryptographic Provider Development Kit =="
echo "details page : ${DETAILS_URL}"
echo "target dir   : ${TARGET_DIR}"
echo

mkdir -p "${TARGET_DIR}"

# ---------------------------------------------------------------------------
# 1. Resolve the real file URL from the landing page.
#    details.aspx is an HTML page, not a file. The direct link lives in its markup.
# ---------------------------------------------------------------------------
echo "-- resolving download URL from the details page"
page="$(mktemp)"
trap 'rm -f "${page}"' EXIT

if curl -sSL --max-time 60 -A "${UA}" "${DETAILS_URL}" -o "${page}"; then
  FILE_URL="$(grep -oE 'https://download\.microsoft\.com/[^"'"'"' <)]+' "${page}" | sort -u | head -1 || true)"
else
  FILE_URL=""
fi

if [[ -z "${FILE_URL}" ]]; then
  echo "   could not scrape the page; falling back to the pinned URL"
  FILE_URL="${PINNED_URL}"
elif [[ "${FILE_URL}" != "${PINNED_URL}" ]]; then
  echo "   NOTE: the page now offers a different URL than the pinned one."
  echo "         page   : ${FILE_URL}"
  echo "         pinned : ${PINNED_URL}"
fi

FILE_NAME="$(basename "${FILE_URL%%\?*}")"
DEST="${TARGET_DIR}/${FILE_NAME}"
echo "   url  : ${FILE_URL}"
echo "   file : ${FILE_NAME}"
echo

if [[ -e "${DEST}" && "${FORCE}" -ne 1 ]]; then
  echo "${DEST} already exists. Pass --force to re-download."
  echo "sha256: $(sha256sum "${DEST}" | cut -d' ' -f1)"
  exit 0
fi

# ---------------------------------------------------------------------------
# 2. Download to a temporary name, so a failed transfer never leaves a file that
#    looks complete.
# ---------------------------------------------------------------------------
echo "-- downloading"
TMP_DEST="${DEST}.part"
rm -f "${TMP_DEST}"
curl -fL --retry 3 --retry-delay 2 --max-time 900 \
     -A "${UA}" \
     --progress-bar \
     -o "${TMP_DEST}" \
     "${FILE_URL}"

# ---------------------------------------------------------------------------
# 3. Verify it is actually the payload and not an error page served with HTTP 200.
# ---------------------------------------------------------------------------
size="$(stat -c %s "${TMP_DEST}")"
kind="$(head -c 2 "${TMP_DEST}" | od -An -c | tr -d ' \n')"

if [[ "${size}" -lt 100000 ]]; then
  echo "refusing: ${size} bytes is too small to be the CPDK installer." >&2
  head -c 300 "${TMP_DEST}" >&2; echo >&2
  rm -f "${TMP_DEST}"
  exit 1
fi

if [[ "${kind}" != "MZ" ]]; then
  echo "refusing: the file does not start with the 'MZ' signature of a Windows executable." >&2
  echo "got the first bytes: ${kind}" >&2
  head -c 300 "${TMP_DEST}" >&2; echo >&2
  rm -f "${TMP_DEST}"
  exit 1
fi

mv -f "${TMP_DEST}" "${DEST}"

echo
echo "-- done"
echo "path   : ${DEST}"
echo "bytes  : ${size}"
echo "sha256 : $(sha256sum "${DEST}" | cut -d' ' -f1)"
echo
echo "This is a Windows installer and cannot be run under WSL."
echo "Reach it from Windows at:"
echo "  \\\\wsl.localhost\\$(. /etc/os-release 2>/dev/null && echo "${NAME%% *}" || echo Ubuntu)$(printf '%s' "${DEST}" | tr '/' '\\')"
echo "or copy it out first:"
echo "  cp '${DEST}' /mnt/c/Users/<you>/Downloads/"
