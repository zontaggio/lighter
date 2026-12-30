#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ ${SLOT:-} =~ ^[1-9]$ ]] || exit 2
out=$(mktemp)
trap 'rm -f "$out"' EXIT
gzip -dc internal/service/templates.json.gz | docker exec -i "coolify-baseline${SLOT}-coolify-1" php -r "$(tail -n +2 bench/templates.php)" > "$out"
TEMPLATE_RECORD="$out" go test ./internal/service -run '^TestTemplates$' -count=1
