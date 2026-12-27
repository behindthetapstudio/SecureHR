#!/usr/bin/env bash
# Runs SecureHR on your laptop with no Azure account: the API on :5601 (local token issuer, SQLite,
# file-based keys) and the web app on :5600 with a "pick a test person" sign-in.
#   ./scripts/dev.sh          start both
#   ./scripts/dev.sh reset    delete .data (database, keys, files) and start fresh
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" == "reset" ]]; then rm -rf .data; echo "Cleared .data"; fi
dotnet build SecureHR.slnx -v q -nologo
dotnet run --project src/SecureHR.Api --no-build --launch-profile SecureHR.Api &
API=$!
trap 'kill $API 2>/dev/null' EXIT
dotnet run --project src/SecureHR.Web --no-build --launch-profile SecureHR.Web
