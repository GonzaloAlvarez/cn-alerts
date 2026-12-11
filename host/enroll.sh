#!/usr/bin/env bash
# host/enroll.sh — enrol a host for cn-alerts' triage agent (restricted SSH verbs).
#
#   host/enroll.sh [-i <admin-identity>] [-k <triage-private-key>] [--phase3|--no-phase3] <user@host>
#
# Run from the operator Mac with an identity that already has SSH + sudo on
# the target (default ~/.ssh/gonzalo_main_private_key.pem). Idempotent:
#   1. installs host/triage-cmd as root (/usr/local/sbin), mode 0755;
#   2. appends the restricted `triage@kaiser` line to the user's
#      ~/.ssh/authorized_keys unless it is already there;
#   3. with -k, self-tests: `probe` must print ok, `id` must be denied and a
#      write verb must be denied unless phase 3 is enabled;
#   4. --phase3 creates /etc/triage-cmd/write-enabled (write verbs allowed on
#      this host); --no-phase3 removes it.
# Touches neither sshd_config nor sudoers. First real run: rpid11.lan.
set -euo pipefail
cd "$(dirname "$0")/.."

IDENT="${HOME}/.ssh/gonzalo_main_private_key.pem"
TKEY=""
PHASE3=""
while (( $# )); do
  case "$1" in
    -i) IDENT="$2"; shift 2 ;;
    -k) TKEY="$2"; shift 2 ;;
    --phase3) PHASE3=on; shift ;;
    --no-phase3) PHASE3=off; shift ;;
    -h|--help) sed -n '/^#!/d; /^[^#]/q; s/^# \{0,1\}//p' "$0"; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) break ;;
  esac
done
[[ $# -eq 1 ]] || { echo "usage: host/enroll.sh [-i identity] [-k triage-key] [--phase3|--no-phase3] <user@host>" >&2; exit 2; }
TARGET="$1"
PUB="$(cat host/triage.pub)"
[[ "$PUB" == ssh-ed25519* ]] || { echo "host/triage.pub missing or malformed" >&2; exit 1; }

SSH=(ssh -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new -i "$IDENT")
log() { printf '\033[1;36m[enroll]\033[0m %s\n' "$*"; }

log "$TARGET: detecting OS"
OS="$("${SSH[@]}" -n "$TARGET" 'uname -s')"
[[ "$OS" == Linux ]] || { echo "unsupported OS: $OS (triage verbs are Linux/Docker only)" >&2; exit 1; }
DEST=/usr/local/sbin/triage-cmd

log "$TARGET: installing $DEST"
"${SSH[@]}" "$TARGET" "cat > /tmp/triage-cmd.$$" < host/triage-cmd
"${SSH[@]}" -n "$TARGET" "sudo -n install -o root -g root -m 0755 /tmp/triage-cmd.$$ $DEST && rm -f /tmp/triage-cmd.$$"

log "$TARGET: ensuring authorized_keys line"
LINE="restrict,command=\"$DEST\" $PUB"
"${SSH[@]}" -n "$TARGET" "umask 077; mkdir -p ~/.ssh; touch ~/.ssh/authorized_keys; chmod 700 ~/.ssh; chmod 600 ~/.ssh/authorized_keys; \
  if grep -qF 'triage@kaiser' ~/.ssh/authorized_keys; then echo '  already present'; \
  else printf '%s\n' '$LINE' >> ~/.ssh/authorized_keys && echo '  added'; fi"

if [[ "$PHASE3" == on ]]; then
  log "$TARGET: enabling write verbs (/etc/triage-cmd/write-enabled)"
  "${SSH[@]}" -n "$TARGET" "sudo -n mkdir -p /etc/triage-cmd && sudo -n touch /etc/triage-cmd/write-enabled && echo '  write verbs ENABLED'"
elif [[ "$PHASE3" == off ]]; then
  log "$TARGET: disabling write verbs"
  "${SSH[@]}" -n "$TARGET" "sudo -n rm -f /etc/triage-cmd/write-enabled && echo '  write verbs disabled'"
fi

if [[ -n "$TKEY" ]]; then
  log "$TARGET: self-test with $TKEY"
  T=(ssh -n -o BatchMode=yes -o ConnectTimeout=8 -o StrictHostKeyChecking=accept-new -o IdentitiesOnly=yes -i "$TKEY" "$TARGET")
  OUT="$("${T[@]}" probe 2>&1 || true)"
  if [[ "$OUT" == "ok" ]]; then echo "  probe → ok"; else echo "  probe FAILED: $OUT" >&2; exit 1; fi
  if "${T[@]}" id >/dev/null 2>&1; then echo "  id was NOT denied — forced command not in effect" >&2; exit 1; else echo "  id → denied (good)"; fi
  "${T[@]}" uptime | head -1 | sed 's/^/  uptime → /'
  W="$("${T[@]}" reset-failed docker-compose@nonexistent 2>&1 || true)"
  if [[ "$W" == *"write verbs are disabled"* ]]; then echo "  write verb → denied (phase 2)";
  elif [[ "$PHASE3" == on || "$W" != *denied* ]]; then echo "  write verb → allowed (phase 3 on this host)"; else echo "  write verb → $W"; fi
else
  log "no -k given; test from kaiser with: curl -sS -H 'X-Triage-Secret: …' -d '{\"host\":\"<name>\",\"verb\":\"probe\"}' http://127.0.0.1:8090/exec"
fi
log "$TARGET enrolled"
