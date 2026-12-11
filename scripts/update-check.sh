#!/usr/bin/env bash
# scripts/update-check.sh — the notification path for the pinned images.
# Compares the tags pinned in docker-compose.yml with the latest GitHub
# releases of keephq/keep and HolmesGPT/holmesgpt and writes
# textfile/releases.prom, which the relay appends to its /metrics (scraped by
# the VPS plane → CnAlertsReleaseAvailable, info, humans-only). Daily via the
# resiliency.yml cron entry; safe to run by hand.
set -euo pipefail
cd "$(dirname "$0")/.."
out=textfile/releases.prom; mkdir -p textfile
tmp="$(mktemp)"; trap 'rm -f "$tmp"' EXIT
latest() { curl -fsS -m 20 "https://api.github.com/repos/$1/releases/latest" | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"].lstrip("v"))' 2>/dev/null || echo unknown; }
pinned() { grep -oE "$1:[0-9]+\.[0-9]+\.[0-9]+" docker-compose.yml | head -1 | cut -d: -f2; }
{
  echo "# HELP cn_alerts_release_available 1 when upstream published a release newer than the pinned tag (0 = current, -1 = check failed)"
  echo "# TYPE cn_alerts_release_available gauge"
  for spec in "keep=keephq/keep=keep-api" "holmes=HolmesGPT/holmesgpt=devel/holmes"; do
    IFS='=' read -r name repo img <<<"$spec"
    cur="$(pinned "$img")"; lat="$(latest "$repo")"
    if [[ "$lat" == unknown || -z "$cur" ]]; then v=-1; elif [[ "$lat" == "$cur" ]]; then v=0; else v=1; fi
    echo "cn_alerts_release_available{component=\"$name\",current=\"${cur:-?}\",latest=\"$lat\"} $v"
  done
  echo "# HELP cn_alerts_release_check_timestamp_seconds When the release check last ran"
  echo "# TYPE cn_alerts_release_check_timestamp_seconds gauge"
  echo "cn_alerts_release_check_timestamp_seconds $(date +%s)"
} > "$tmp"
mv "$tmp" "$out"; chmod 644 "$out"
cat "$out"
