#!/usr/bin/env bash
# apk-install-check.sh - one command, one verdict, before any APK goes to a phone.
#   ./apk-install-check.sh path/to/app.apk
#   ./apk-install-check.sh app.apk --device-sdk 34 --device-abi arm64-v8a
# Exit 0 = would install on both targets, 1 = would not, 2 = unreadable file.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "${here}/apk_check.py" "$@"
