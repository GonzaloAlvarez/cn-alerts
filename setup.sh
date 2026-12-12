#!/usr/bin/env bash
# cn-alerts — idempotent bring-up on kaiser.
#
# The .env is Kauket-managed (kaiser.cn_alerts_env) and the agent's SSH key is
# kaiser.cn_alerts_key_triage; nothing is minted here. This script validates
# .env, fetches the step-ca root, renders the Keep workflows / provider list
# and the HolmesGPT config from their templates, builds the relay image,
# brings the stack up, recreates the services whose rendered single-file
# mounts changed, and runs the health checks.
#
#   kauket get kaiser.cn_alerts_env          # installs .env (0600)
#   kauket get kaiser.cn_alerts_key_triage   # installs keys/triage (0600)
#   ./setup.sh
set -euo pipefail
cd "$(dirname "$0")"

case "${1:-}" in
  -h|--help) sed -n '/^#!/d; /^[^#]/q; s/^# \{0,1\}//p' "$0"; exit 0 ;;
  "") ;;
  *) echo "unknown argument: $1 (try --help)" >&2; exit 2 ;;
esac

log()  { printf '\n\033[1;36m[setup]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }
env_get() { grep -E "^${1}=" .env 2>/dev/null | head -1 | cut -d= -f2- || true; }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1 || true; }

[[ -f .env ]] || die ".env not found. Run: kauket get kaiser.cn_alerts_env"
for key in ALERTS_AUTHKEY HEADSCALE_DOMAIN INFRA_VPS_TAILNET_IP LAB_DOMAIN TAILNET_DOMAIN \
           KEEP_DB_PASSWORD NEXTAUTH_SECRET KEEP_OIDC_CLIENT_ID KEEP_OIDC_CLIENT_SECRET \
           KEEP_KEY_AM_KAISER KEEP_KEY_AM_VPS KEEP_KEY_AM_CLUSTER KEEP_KEY_TRIAGE KEEP_KEY_TRIAGE_READ KEEP_KEY_METRICS KEEP_KEY_ADMIN \
           HOLMES_API_KEY TRIAGE_SECRET TRIAGE_MODEL ROUTER_URL PROM_URL_KAISER PROM_URL_VPS LOKI_URL_KAISER LOKI_URL_VPS \
           SMTP_HOST SMTP_PORT SMTP_FROM SMTP_USERNAME SMTP_PASSWORD ALERT_EMAIL; do
  [[ -n "$(env_get "$key")" ]] || die ".env: $key is empty"
done
command -v envsubst >/dev/null || die "envsubst missing (apt install gettext-base)"
command -v python3 >/dev/null || die "python3 missing"

# ── directories (the relay runs as uid 1000 and writes data/triage) ──────────
mkdir -p certs data/keep-state data/triage backups textfile keys keep/rendered/workflows holmes/rendered
chmod 700 keys data/triage

# ── step-ca root CA (sidecar SSL_CERT_DIR, Node/Python bundles) ─────────────
PKI_IP_VAL="$(env_get PKI_IP)"; PKI_IP_VAL="${PKI_IP_VAL:-pki.lan}"
if [[ ! -f certs/root_ca.crt ]]; then
  log "fetching step-ca root CA from http://${PKI_IP_VAL}/cert/ca.crt"
  curl -sSf "http://${PKI_IP_VAL}/cert/ca.crt" -o certs/root_ca.crt || die "could not fetch root CA from ${PKI_IP_VAL}"
fi

# ── SSH material for the relay ──────────────────────────────────────────────
install -m 0644 host/known_hosts keys/known_hosts
if [[ ! -f keys/triage ]]; then
  warn "keys/triage missing — run: kauket get kaiser.cn_alerts_key_triage (host tools fail until then)"
else
  chmod 600 keys/triage
fi

# ── render Keep workflows + provider list ───────────────────────────────────
log "rendering Keep workflows and providers"
RELAY_URL="http://127.0.0.1:8090"; KEEP_PUBLIC_URL="https://alerts.$(env_get LAB_DOMAIN)"
TRIAGE_SECRET="$(env_get TRIAGE_SECRET)"; SMTP_FROM="$(env_get SMTP_FROM)"; ALERT_EMAIL="$(env_get ALERT_EMAIL)"
export RELAY_URL KEEP_PUBLIC_URL TRIAGE_SECRET SMTP_FROM ALERT_EMAIL
for t in keep/workflows/*.yml.tmpl; do
  out="keep/rendered/workflows/$(basename "${t%.tmpl}")"
  envsubst '${RELAY_URL} ${TRIAGE_SECRET} ${SMTP_FROM} ${ALERT_EMAIL} ${KEEP_PUBLIC_URL}' < "$t" > "$out.new"
  mv "$out.new" "$out"; chmod 600 "$out"
done
chmod 700 keep/rendered keep/rendered/workflows
# Keep's provisioned providers (KEEP_PROVIDERS JSON) — the shared Mailgun SMTP
SMTP_HOST="$(env_get SMTP_HOST)" SMTP_PORT="$(env_get SMTP_PORT)" SMTP_USERNAME="$(env_get SMTP_USERNAME)" SMTP_PASSWORD="$(env_get SMTP_PASSWORD)" \
python3 - > keep/rendered/providers.env.new <<'PY'
import json, os
providers = {"smtp_homelab": {"type": "smtp", "authentication": {
    "smtp_server": os.environ["SMTP_HOST"], "smtp_port": int(os.environ["SMTP_PORT"]),
    "encryption": "TLS", "smtp_username": os.environ["SMTP_USERNAME"], "smtp_password": os.environ["SMTP_PASSWORD"]}}}
print("KEEP_PROVIDERS='" + json.dumps(providers).replace("'", "'\\''") + "'")
PY
mv keep/rendered/providers.env.new keep/rendered/providers.env; chmod 600 keep/rendered/providers.env

# ── render HolmesGPT config ─────────────────────────────────────────────────
log "rendering HolmesGPT config"
TRIAGE_MODEL="$(env_get TRIAGE_MODEL)"; ROUTER_URL="$(env_get ROUTER_URL)"; PROM_URL_KAISER="$(env_get PROM_URL_KAISER)"; PROM_URL_VPS="$(env_get PROM_URL_VPS)"
export TRIAGE_MODEL ROUTER_URL PROM_URL_KAISER PROM_URL_VPS
before_cfg="$(sha holmes/rendered/config.yaml)$(sha holmes/rendered/model_list.yaml)"
envsubst '${TRIAGE_MODEL} ${ROUTER_URL} ${PROM_URL_KAISER} ${PROM_URL_VPS}' < holmes/config.yaml.tmpl > holmes/rendered/config.yaml
envsubst '${TRIAGE_MODEL} ${ROUTER_URL}' < holmes/model_list.yaml.tmpl > holmes/rendered/model_list.yaml
after_cfg="$(sha holmes/rendered/config.yaml)$(sha holmes/rendered/model_list.yaml)"

# ── bring the stack up ──────────────────────────────────────────────────────
log "docker compose up -d --build --remove-orphans"
docker compose up -d --build --remove-orphans
if [[ "$before_cfg" != "$after_cfg" ]]; then
  log "HolmesGPT config changed — recreating holmes (single-file mounts keep the old inode)"
  docker compose up -d --force-recreate --no-deps holmes
fi
# Keep re-provisions /workflows on every start: restart the backend when they changed
if [[ -n "$(find keep/rendered/workflows -newer data/.workflows-applied 2>/dev/null)" || ! -f data/.workflows-applied ]]; then
  log "workflows changed — restarting keep-backend so it re-provisions them"
  docker compose restart keep-backend >/dev/null
  touch data/.workflows-applied
fi

# ── health ──────────────────────────────────────────────────────────────────
check() { # name url [tries]
  local n=0 tries="${3:-30}"
  until curl -fsS -m 5 "$2" >/dev/null 2>&1; do n=$((n+1)); [[ $n -ge $tries ]] && { warn "$1 not healthy yet ($2)"; return 1; }; sleep 5; done
  echo "  ✓ $1"
}
log "health"
check "Keep API" http://127.0.0.1:8089/healthcheck 60 || true
check "HolmesGPT" http://127.0.0.1:5050/healthz 30 || true
check "triage relay" http://127.0.0.1:8090/healthz 12 || true
check "Keep UI" http://127.0.0.1:3005/api/health 30 || true

LAB="$(env_get LAB_DOMAIN)"
cat <<MSG


===============================================================
cn-alerts stack is up.

  Console  :  https://alerts.${LAB}        (Authentik OIDC; infra-admins = admin, observability = noc)
  API      :  https://alerts.${LAB}/v2     (webhooks: /v2/alerts/event/prometheus, basic auth api_key:<key>)
  Local    :  Keep 127.0.0.1:8089  Holmes 127.0.0.1:5050  relay 127.0.0.1:8090  UI 127.0.0.1:3005
  Checks   :  scripts/smoke.sh      (synthetic alert → Keep → relay → Holmes → enrichment)

  Policy   :  triage/policy.yml     (who gets investigated; write verbs stay off until phase 3)
  Resiliency: run \`amun docker\` on kaiser after the first bring-up (boot unit + reconcile + release check).
===============================================================
MSG
