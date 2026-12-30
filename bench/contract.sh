#!/usr/bin/env bash
# Records scenarios from the official Coolify: bench/contract.sh [name]. Without a name, all of them.
set -euo pipefail
cd "$(dirname "$0")/.."
CONTRACT_RECORD="${CONTRACT_RECORD:-http://127.0.0.1:18000}" go test ./internal/contract -count=1 -run "TestContract/${1:+^$1\$}"
