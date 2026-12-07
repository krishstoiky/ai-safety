#!/usr/bin/env bash
# Regenerate the demo directives from the policy engine, using the sibling
# demos' real signal files. Run from this directory:  ./make_directives.sh
#
#   directives/elevated.json    Day 1: conditional pass, drift stable   → Elevated
#   directives/suspended.json   Day 2: SEV1 drift breach                → Suspended (kill switch)
#   directives/restricted.json  Day 3: board reinstatement              → Restricted (rollback version only)
set -euo pipefail
cd "$(dirname "$0")/demo"
PE=../../../policy-engine
(cd "$PE" && cargo build --release --quiet)
B="$PE/target/release/safety-policy"
D="$PE/examples/demo"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p directives

set +e
"$B" decide --policy policy.toml --drift-report "$D/drift-2026-11-10.json" --audit-log "$TMP/audit.jsonl" \
  --as-of 2026-11-10T02:00:00Z --directive directives/elevated.json >/dev/null
"$B" decide --policy policy.toml --drift-report "$D/drift-2026-11-11.json" --audit-log "$TMP/audit.jsonl" \
  --as-of 2026-11-11T02:00:00Z --directive directives/suspended.json >/dev/null
"$B" decide --policy policy.toml --drift-report "$D/drift-2026-11-12.json" --audit-log "$TMP/audit.jsonl" \
  --as-of 2026-11-12T02:00:00Z >/dev/null
"$B" decide --policy policy.toml --approvals approvals.toml --drift-report "$D/drift-2026-11-12.json" \
  --audit-log "$TMP/audit.jsonl" --as-of 2026-11-12T08:00:00Z --directive directives/restricted.json >/dev/null
set -e
"$B" verify --audit-log "$TMP/audit.jsonl"
for f in directives/*.json; do
  printf '%s: ' "$f"; python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); c=d["controls"]; print(c["posture"], "valid until", d["valid_until"], "tools", c["tools"]["mode"])' "$f"
done
