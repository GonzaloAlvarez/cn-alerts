#!/usr/bin/env bash
# scripts/smoke.sh — end-to-end checks for cn-alerts, run ON kaiser from the
# repo directory (uses the loopback publishes and the .env keys).
#
#   scripts/smoke.sh [all|health|reach|holmes|webhook|raw|storm N|ssh <host>]
#
#   health   Keep API/UI, HolmesGPT, relay answer on loopback
#   reach    from inside the netns: .lan resolves, both planes' Prometheus/Loki
#            answer, the ACL negative (an unrelated VPS port) is refused
#   holmes   one /api/chat round trip through the router row (no tools)
#   webhook  synthetic Alertmanager payload → Keep /v2 → workflow → relay →
#            Holmes → enrichment fields on the alert; then the resolved form
#   raw      the same payload straight to the relay (/alertmanager), the
#            Keep-less insurance path
#   storm N  N synthetic alerts in one burst → one grouped run
#   ssh HOST `probe` through the relay (/exec) → the host's triage-cmd
set -euo pipefail
cd "$(dirname "$0")/.."
[[ -f .env ]] || { echo ".env missing" >&2; exit 1; }
env_get() { grep -E "^${1}=" .env | head -1 | cut -d= -f2-; }
KEEP=http://127.0.0.1:8089; RELAY=http://127.0.0.1:8090; HOLMES=http://127.0.0.1:5050
KAM="$(env_get KEEP_KEY_AM_KAISER)"; KREAD="$(env_get KEEP_KEY_TRIAGE_READ)"; SECRET="$(env_get TRIAGE_SECRET)"; HKEY="$(env_get HOLMES_API_KEY)"; MODEL="$(env_get TRIAGE_MODEL)"
ok()   { printf '  \033[1;32m✓\033[0m %s\n' "$*"; }
bad()  { printf '  \033[1;31m✗\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
FAIL=0

payload() { # name severity host plane status fingerprint
  python3 - "$@" <<'PY'
import json, sys, datetime
name, sev, host, plane, status, fp = sys.argv[1:7]
now = datetime.datetime.now(datetime.timezone.utc).isoformat()
alert = {"status": status, "labels": {"alertname": name, "severity": sev, "host": host, "plane": plane, "stack": "cn-alerts", "job": "smoke", "instance": "smoke:0"},
         "annotations": {"summary": f"synthetic {name} on {host}", "description": "cn-alerts smoke test. Check: nothing is actually broken; confirm with host_uptime and say so."},
         "startsAt": now, "endsAt": "0001-01-01T00:00:00Z" if status == "firing" else now, "generatorURL": "http://smoke/graph", "fingerprint": fp}
print(json.dumps({"version": "4", "groupKey": "smoke", "status": status, "receiver": "keep", "groupLabels": {"alertname": name},
                  "commonLabels": alert["labels"], "commonAnnotations": alert["annotations"], "externalURL": "http://smoke", "alerts": [alert]}))
PY
}

t_health() {
  echo "== health"
  curl -fsS -m 5 "$KEEP/healthcheck" >/dev/null && ok "Keep API /healthcheck" || bad "Keep API"
  curl -fsS -m 5 "http://127.0.0.1:3005/api/health" >/dev/null && ok "Keep UI (LAN publish)" || bad "Keep UI"
  # The loopback publish is a DNAT to the bridge address; traefik-lab and the
  # Consul check dial the tailnet address, which a UI bound to its hostname refuses.
  TSIP="$(docker exec cn-alerts-ts-alerts-1 tailscale ip --4 2>/dev/null | head -1)"
  docker exec cn-alerts-ts-alerts-1 wget -q -T 5 -O /dev/null "http://${TSIP}:3000/signin" && ok "Keep UI on the tailnet address ($TSIP:3000)" || bad "Keep UI refuses the tailnet address ${TSIP}:3000 (HOSTNAME=0.0.0.0 on keep-frontend?)"
  UNHEALTHY="$(docker ps --filter label=com.docker.compose.project=cn-alerts --filter health=unhealthy --format '{{.Names}}' | tr '\n' ' ')"
  [[ -z "$UNHEALTHY" ]] && ok "no unhealthy container" || bad "unhealthy: $UNHEALTHY(the reconciler recreates these every ten minutes)"
  curl -fsS -m 5 "$HOLMES/healthz" >/dev/null && ok "HolmesGPT /healthz" || bad "HolmesGPT"
  curl -fsS -m 5 "$RELAY/healthz" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("  relay: queue=%s model=%s write_enabled=%s" % (d["queue"], d["model"], d["write_enabled"]))' && ok "relay /healthz" || bad "relay"
  curl -fsS -m 5 -H "x-api-key: $KREAD" "$KEEP/metrics" | grep -q '^# ' && ok "Keep /metrics (noc key)" || bad "Keep /metrics"
  curl -fsS -m 5 "$RELAY/metrics" | grep -q triage_queue_depth && ok "relay /metrics" || bad "relay /metrics"
}

t_reach() {
  echo "== reachability from inside the netns (holmes container)"
  X=(docker compose -p cn-alerts exec -T holmes sh -c)
  "${X[@]}" 'getent hosts prometheus.kaiser.lan' | grep -q 10.1.1.140 && ok ".lan resolves (TS_ACCEPT_DNS=false)" || bad ".lan does not resolve in the netns"
  "${X[@]}" 'curl -fsS -m 8 https://prometheus.kaiser.lan/-/ready' >/dev/null && ok "kaiser Prometheus over step-ca" || bad "kaiser Prometheus"
  "${X[@]}" 'curl -fsS -m 8 https://loki.kaiser.lan/loki/api/v1/labels' >/dev/null && ok "kaiser Loki (labels API)" || bad "kaiser Loki"
  "${X[@]}" 'curl -fsS -m 8 http://100.64.0.1:9090/-/ready' >/dev/null && ok "VPS Prometheus (tag:triage ACL)" || bad "VPS Prometheus 100.64.0.1:9090 (ACL?)"
  "${X[@]}" 'curl -fsS -m 8 http://100.64.0.1:3100/loki/api/v1/labels' >/dev/null && ok "VPS Loki (tag:svc ACL, labels API)" || bad "VPS Loki"
  if "${X[@]}" 'curl -sS -m 4 http://100.64.0.1:8888/ -o /dev/null' 2>/dev/null; then bad "ACL negative: 100.64.0.1:8888 answered"; else ok "ACL negative: unrelated VPS port refused"; fi
  "${X[@]}" 'curl -fsS -m 8 https://auth.lab.gn.al/-/health/live/' >/dev/null && ok "Authentik issuer over step-ca" || bad "auth.lab.gn.al"
  "${X[@]}" "curl -fsS -m 8 $(env_get ROUTER_URL)/health/liveliness" >/dev/null && ok "llmrouter" || bad "llmrouter"
}

t_holmes() {
  echo "== HolmesGPT chat through $MODEL (no tools)"
  R="$(curl -sS -m 300 -H "X-API-Key: $HKEY" -H 'Content-Type: application/json' "$HOLMES/api/chat" \
        -d "{\"ask\":\"Reply with exactly the word PONG and nothing else.\",\"model\":\"$MODEL\"}" || true)"
  echo "$R" | grep -qi pong && ok "model answered" || bad "no answer: ${R:0:300}"
}

t_ssh() {
  echo "== restricted SSH via relay → $1"
  R="$(curl -sS -m 30 -H "X-Triage-Secret: $SECRET" -H 'Content-Type: application/json' "$RELAY/exec" -d "{\"host\":\"$1\",\"verb\":\"probe\"}" || true)"
  echo "$R" | grep -q '"exit": *0' && ok "probe → $(echo "$R" | python3 -c 'import json,sys; print(json.load(sys.stdin)["stdout"].strip())')" || bad "probe failed: ${R:0:300}"
  R="$(curl -sS -m 30 -H "X-Triage-Secret: $SECRET" -H 'Content-Type: application/json' "$RELAY/exec" -d "{\"host\":\"$1\",\"verb\":\"recreate\",\"args\":[\"cn-x\",\"y\"]}" || true)"
  echo "$R" | grep -q "not a read verb" && ok "write verb refused by the relay" || bad "write verb not refused: ${R:0:200}"
}

wait_enrich() { # fingerprint seconds
  local fp="$1" n=0 max="${2:-900}"
  while :; do
    S="$(curl -sS -m 10 -H "x-api-key: $KREAD" "$KEEP/alerts/$fp" 2>/dev/null | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("triage_status","-"), "|", (d.get("triage_summary") or d.get("triage_reason") or "")[:140])' 2>/dev/null || echo "- |")"
    case "$S" in done*|none*|skipped*|grouped*|error*|abandoned*|collapsed*) echo "  triage: $S"; return 0;; esac
    n=$((n+10)); [[ $n -ge $max ]] && { echo "  timeout; last: $S"; return 1; }
    sleep 10
  done
}

t_webhook() {
  echo "== synthetic alert → Keep /v2 → workflow → relay → Holmes"
  FP="smoke-$(date +%s)"
  payload TriageSmoke warning kaiser kaiser firing "$FP" | curl -fsS -m 20 -u "api_key:$KAM" -H 'Content-Type: application/json' "$KEEP/alerts/event/prometheus" -d @- >/dev/null && ok "accepted by Keep" || { bad "Keep refused the webhook"; return; }
  sleep 8
  curl -fsS -m 10 -H "x-api-key: $KREAD" "$KEEP/alerts/$FP" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["name"]=="TriageSmoke"; print("  keep sees:", d["name"], d["status"], "plane=", d.get("plane"))' && ok "alert visible with plane" || bad "alert not visible in Keep"
  wait_enrich "$FP" 1200 && ok "relay/holmes wrote the enrichment" || bad "no triage enrichment"
  payload TriageSmoke warning kaiser kaiser resolved "$FP" | curl -fsS -m 20 -u "api_key:$KAM" -H 'Content-Type: application/json' "$KEEP/alerts/event/prometheus" -d @- >/dev/null && ok "resolved form accepted" || bad "resolve refused"
}

t_raw() {
  echo "== raw Alertmanager payload → relay /alertmanager (Keep-less path)"
  FP="raw-$(date +%s)"
  R="$(payload TriageSmoke warning kaiser kaiser firing "$FP" | curl -sS -m 20 -H "X-Triage-Secret: $SECRET" -H 'Content-Type: application/json' "$RELAY/alertmanager" -d @-)"
  echo "$R" | grep -Eq 'queued|duplicate|none' && ok "relay accepted: $R" || bad "relay: $R"
}

t_storm() {
  N="${1:-20}"; echo "== storm: $N synthetic alerts"
  T="$(date +%s)"
  for i in $(seq 1 "$N"); do payload "StormSmoke$i" warning kaiser kaiser firing "storm-$T-$i" | curl -fsS -m 20 -u "api_key:$KAM" -H 'Content-Type: application/json' "$KEEP/alerts/event/prometheus" -d @- >/dev/null; done
  ok "posted $N alerts"
  wait_enrich "storm-$T-1" 1500 || true
  curl -fsS -m 5 "$RELAY/metrics" | grep -E 'triage_runs_total|triage_skipped_total|triage_queue_depth'
  for i in $(seq 1 "$N"); do payload "StormSmoke$i" warning kaiser kaiser resolved "storm-$T-$i" | curl -fsS -m 20 -u "api_key:$KAM" -H 'Content-Type: application/json' "$KEEP/alerts/event/prometheus" -d @- >/dev/null; done
  ok "resolved all $N"
}

case "${1:-all}" in
  all) t_health; t_reach; t_holmes; t_webhook ;;
  health) t_health ;; reach) t_reach ;; holmes) t_holmes ;; webhook) t_webhook ;; raw) t_raw ;;
  storm) t_storm "${2:-20}" ;; ssh) t_ssh "${2:?host}" ;;
  *) sed -n '/^#!/d; /^[^#]/q; s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
echo; [[ $FAIL -eq 0 ]] && echo "ALL OK" || { echo "$FAIL check(s) failed"; exit 1; }
