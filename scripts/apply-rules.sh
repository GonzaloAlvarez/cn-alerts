#!/usr/bin/env bash
# scripts/apply-rules.sh — Keep correlation rules as code (keep/rules/*.json).
#
#   scripts/apply-rules.sh            # create or update every rule by ruleName
#   scripts/apply-rules.sh --list     # show the rules Keep has
#
# Runs on kaiser from the repo directory with the admin key from .env
# (KEEP_KEY_ADMIN, provisioned through KEEP_DEFAULT_API_KEYS). Idempotent:
# an existing rule with the same ruleName is updated in place (PUT), a new
# one is created (POST); rules created by hand in the UI are left alone.
set -euo pipefail
cd "$(dirname "$0")/.."
KEEP="${KEEP_URL:-http://127.0.0.1:8089}"
KEY="$(grep -E '^KEEP_KEY_ADMIN=' .env | head -1 | cut -d= -f2-)"
[[ -n "$KEY" ]] || { echo "KEEP_KEY_ADMIN missing in .env" >&2; exit 1; }
api() { curl -sS -m 30 -H "x-api-key: $KEY" -H "Content-Type: application/json" "$@"; }
existing="$(api "$KEEP/rules")"
if [[ "${1:-}" == "--list" ]]; then
  printf '%s' "$existing" | python3 -c 'import json,sys; [print(r["id"], "|", r["name"], "|", r.get("definition_cel"), "| incidents:", r.get("incidents")) for r in json.load(sys.stdin)]'; exit 0
fi
for f in keep/rules/*.json; do
  name="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["ruleName"])' "$f")"
  id="$(printf '%s' "$existing" | python3 -c 'import json,sys; m=[r["id"] for r in json.load(sys.stdin) if r["name"]==sys.argv[1]]; print(m[0] if m else "")' "$name")"
  if [[ -n "$id" ]]; then
    code="$(api -o /tmp/rule.out -w '%{http_code}' -X PUT "$KEEP/rules/$id" --data-binary @"$f")"; action="updated"
  else
    code="$(api -o /tmp/rule.out -w '%{http_code}' -X POST "$KEEP/rules" --data-binary @"$f")"; action="created"
  fi
  if [[ "$code" =~ ^2 ]]; then echo "  ✓ $action: $name"; else echo "  ✗ $action failed ($code): $name — $(head -c 300 /tmp/rule.out)" >&2; exit 1; fi
done
rm -f /tmp/rule.out
