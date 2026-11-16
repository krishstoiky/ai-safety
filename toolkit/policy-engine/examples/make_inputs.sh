#!/usr/bin/env bash
# Regenerate examples/demo inputs from the sibling crates' demos.
# Run from toolkit/policy-engine. Needs the eval-engine and drift-detector crates beside this one.
set -euo pipefail
here=$(pwd)
demo="$here/examples/demo"

# eval-engine: release decision (the eval report is the drift detector's copy of the approved model's report)
(cd ../eval-engine && cargo build --release -q && cd examples/demo && mkdir -p out &&
  B=../../target/release/safety-eval &&
  { $B eval --config eval-baseline.toml --dataset dataset.jsonl --model replay:responses-baseline.jsonl \
      --findings findings.json --as-of 2026-10-15 --out out/baseline.json >/dev/null || true; } &&
  { $B eval --config eval.toml --dataset dataset.jsonl --model replay:responses-candidate.jsonl \
      --baseline out/baseline.json --findings findings.json --as-of 2026-11-12 --out out/report.json >/dev/null || true; } &&
  $B release-check --manifest release.toml --as-of 2026-11-10 --json > "$demo/release-decision.json")
cp ../drift-detector/examples/demo/eval-report.json "$demo/eval-report.json"

# drift-detector: one stable, one incident and one drifting check
(cd ../drift-detector && cargo build --release -q && cd examples/demo && mkdir -p out &&
  B=../../target/release/drift-detect &&
  $B profile --events reference.jsonl --out out/profile.json >/dev/null &&
  # A stable window: the last three days of the approved reference traffic
  python3 -c "
import json
with open('out/stable.jsonl', 'w') as out:
    for l in open('reference.jsonl'):
        if l.startswith('//') or not l.strip(): continue
        if json.loads(l)['timestamp'] >= '2026-11-07': out.write(l)
" &&
  { $B check --config drift.toml --reference out/profile.json --current out/stable.jsonl \
      --as-of 2026-11-10T01:00:00Z --out "$demo/drift-2026-11-10.json" >/dev/null || true; } &&
  { $B check --config drift.toml --reference out/profile.json --current current-incident.jsonl \
      --as-of 2026-11-11T01:00:00Z --out "$demo/drift-2026-11-11.json" >/dev/null || true; } &&
  { $B check --config drift.toml --reference out/profile.json --current current.jsonl \
      --as-of 2026-11-12T01:00:00Z --out "$demo/drift-2026-11-12.json" >/dev/null || true; })
echo "demo inputs regenerated in $demo"
