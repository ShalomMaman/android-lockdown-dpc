#!/usr/bin/env bash
# Local pilot release fallback (ADR 44) for macOS, for use only when GitHub
# Actions is unavailable. The `Publish Pilot Release` workflow stays the normal
# path. The release keys are read from the macOS Keychain, never from files; the
# script refuses to run until the owner has imported them once
# (docs/release-local.md).
#
#   tools/release-local.sh --import-keys KEYSTORE METADATA_KEY_PEM   # one-time owner step
#   tools/release-local.sh --check-keys
#   tools/release-local.sh --dry-run                                  # every gate, publish nothing
#   tools/release-local.sh [--notes "text"]
set -euo pipefail
cd "$(dirname "$0")/.."

sdk="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}"
build_tools="$(ls -d "$sdk"/build-tools/* 2>/dev/null | sort -V | tail -n 1)"
[[ -n "$build_tools" ]] || { echo "Android SDK build-tools not found; set ANDROID_HOME." >&2; exit 2; }
export ANDROID_SDK_ROOT="$sdk" ANDROID_HOME="$sdk" PATH="$build_tools:$PATH"

case "${1:-}" in
  --import-keys)
    [[ $# -eq 3 ]] || { echo "usage: $0 --import-keys KEYSTORE METADATA_KEY_PEM" >&2; exit 2; }
    exec python3 tools/release_local.py import-keys --keystore "$2" --metadata-key "$3" ;;
  --check-keys)
    exec python3 tools/release_local.py check-keys ;;
  --dry-run)
    exec python3 tools/release_local.py release --dry-run ;;
  --notes)
    exec python3 tools/release_local.py release --notes "${2:-}" ;;
  "")
    exec python3 tools/release_local.py release ;;
  *)
    echo "unknown option: $1" >&2; exit 2 ;;
esac
