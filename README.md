# cn-alerts — alert console (Keep) and alert-triage agent (HolmesGPT) on kaiser

One place to see and manage every alert from the homelab's three monitoring planes, and an agent that investigates new alerts with Qwen4 on minerva and, in a later phase, fixes the known classes after a person approves.

```
Prometheus (kaiser | VPS | cluster) ─► Alertmanager (×3; protocol adapter, invisible after phase 1b)
   └─webhook─► Keep  https://alerts.lab.gn.al          (dedup, correlation, maintenance, OIDC UI, e-mail)
                 └─ workflow triage-agent ─► triage relay (127.0.0.1:8090, same netns)
                        └─► HolmesGPT /api/chat  model qwen4-minerva via cn-llmrouter
                               tools: Prometheus ×2, Loki ×2, Keep, restricted SSH verbs, skills
                        ◄── JSON verdict ─► Keep enrichment (triage_*) + e-mail
```

**Why Alertmanager stays:** Prometheus only speaks the Alertmanager protocol and Keep has no such endpoint; Alertmanager turns the stream into firing/resolved events with stable fingerprints, which is what Keep's Prometheus intake expects. After phase 1b it e-mails nothing except "Keep is unreachable".

**Fate note:** the console, the agent and the LAN Alertmanager all live on kaiser (operator decision, 2026-12-11). When kaiser is down the VPS plane still e-mails (`KeepDown`, every kaiser sidecar's probes), and the relay catches up when kaiser returns.

## Services

| Service | Image (pinned, Watchtower `enable=false`) | Netns | Port on kaiser |
|---|---|---|---|
| `ts-alerts` | tailscale (node `alerts`, tags `svc`+`triage`, **`TS_ACCEPT_DNS=false`**, `dns: 10.0.0.250, 10.0.0.1`) | owner | 127.0.0.1: 3005 UI · 8089 API · 5050 Holmes · 8090 relay |
| `keep-backend` / `keep-frontend` | `keep-api` / `keep-ui` 0.55.0 | yes | 8080 / 3000 inside |
| `keep-db` | postgres:17-alpine, pinned `172.30.12.10` | bridge | — |
| `holmes` | HolmesGPT 0.49.0 server (`/api/chat`) | yes | 5050 |
| `triage` | local build `./triage` (relay; holds the SSH key) | yes | 8090 |
| `consul-register` | registers `alerts` (3000) and `alerts-api` (8080, `PathPrefix(/v2)` + stripprefix) | yes | — |
| `promtail` → VPS Loki, `pg-dump` (12 h), `backup` (offen, Sun 06:00 → S3 `alerts/` + WebDAV `/alerts/`), `ca-bundle` (one-shot), `ts-alerts-watchdog` | | | |

Project subnet `172.30.12.0/24` (pins below `.128`). Memory budget ~2 GB.

**Reachability.** Inside the netns `.lan` resolves through Technitium (MagicDNS is off), so Holmes reads `https://prometheus.kaiser.lan`, `https://loki.kaiser.lan` (step-ca root in the bundle) and the VPS plane by tailnet IP (`100.64.0.1:9090` needs the `tag:triage` ACL rule, `:3100` comes with `tag:svc`). Keep reaches Authentik at `auth.lab.gn.al` (LAN copy, step-ca) and the router at `llmrouter.lab.gn.al`.

## First install (phase 0 + 1)

Operator steps are marked **(op)**; everything else is `git pull && ./setup.sh`.

1. **(op)** Headscale ACL: `tagOwners["tag:triage"]` + `{ src: ["tag:triage"], dst: ["tag:infra:9090"] }` in `cn-root-docker/headscale/acl.hujson`, `docker compose restart headscale` on the VPS. Mint the key: `headscale preauthkeys create --user 2 --tags tag:svc,tag:triage --expiration 1h`.
2. **(op)** Authentik: `cn-authentik/setup-alerts-oidc.sh` (slug `alerts`, redirect `https://alerts.lab.gn.al/api/auth/callback/oidc`, groups `observability` + `infra-admins`, `groups` claim). Put the client pair in the `.env`.
3. **(op)** Secrets: fill `.env` from `.env.example` (API keys: `openssl rand -hex 24` each), `kauket add kaiser.cn_alerts_env ./alerts.env --dest /home/gonzalo/cn-alerts/.env --mode 0600`; the triage key `kauket add kaiser.cn_alerts_key_triage ~/.ssh/cn-alerts/triage --dest /home/gonzalo/cn-alerts/keys/triage --mode 0600` (public half is `host/triage.pub`).
4. **(op)** DNS + ingress: `cn-dnsdhcpd/dns/records.tsv` (`alerts.lab.gn.al → 10.1.1.140`, `./seed-dns.sh`), `cn-home` `LAN_HOSTS` + the three routers in `traefik-lan/dynamic.yml.tmpl` (`./deploy`, recreate `traefik-lan`).
5. On kaiser: `git clone … ~/cn-alerts && cd ~/cn-alerts && kauket get kaiser.cn_alerts_env && kauket get kaiser.cn_alerts_key_triage && ./setup.sh`, then `amun docker` (boot unit, reconcile cron, release check).
6. Wire the Alertmanagers (see *Intake contract*), kaiser first, then the VPS. Watch `scripts/smoke.sh`. Then `scripts/apply-rules.sh` creates the correlation rules (`keep/rules/*.json`: raidnas across planes, host down per host; an "alert storm" rule was tried and removed — Keep 0.55 created a STORM incident from a single alert, and the relay already collapses storms into one investigation) with the `admin-ops` key — custom roles and API keys cannot be created in the OSS UI under OIDC, so operator automation keys come from `KEEP_DEFAULT_API_KEYS`.
7. Enrol hosts for the agent's read verbs: `host/enroll.sh -k ~/.ssh/cn-alerts/triage gonzalo@<host>` for kaiser, neptune, vulcan, pki, passwords, cerberus, infra, homeiot, printer (`rpid11.lan` first as the testbed).

## Deploy

| Change | Command (on kaiser, `~/cn-alerts`) |
|---|---|
| Any template, policy or skill change | `git pull && ./setup.sh` (re-renders; recreates `holmes` when its config changed; restarts `keep-backend` when workflows changed) |
| Relay code | `git pull && docker compose up -d --build --no-deps triage` |
| `triage/policy.yml` only | `git pull && docker compose restart triage` (read at start) |
| Compose/env change | `kauket get kaiser.cn_alerts_env` (if the secret changed) then `./setup.sh` |

Never `docker compose down -v` (Postgres volume) without a fresh dump in `./backups`.

## Health checks first

```sh
scripts/smoke.sh health        # Keep API/UI, Holmes, relay, both /metrics
scripts/smoke.sh reach         # from inside the netns: .lan, both planes, ACL negative, issuer, router
scripts/smoke.sh holmes        # one chat round trip through qwen4-minerva
scripts/smoke.sh webhook       # synthetic alert end to end (expect triage_status=done within ~10 min)
scripts/smoke.sh ssh neptune   # probe through the relay; a write verb must be refused
scripts/smoke.sh storm 20      # one grouped run for a burst
scripts/smoke.sh raw           # the Keep-less insurance path (relay /alertmanager)
curl -sS -H "X-Triage-Secret: $S" 127.0.0.1:8090/state | python3 -m json.tool   # queue, deferred, runs, watchdog
```

Relay transcripts: `data/triage/runs/<run>.json` (also `GET /runs/<id>`); audit: `data/triage/audit.jsonl`.

## Intake contract (what each plane sends)

Alertmanager → `POST https://alerts.lab.gn.al/v2/alerts/event/prometheus`, basic auth `api_key:<plane key>`, `send_resolved: true`. Each plane's Prometheus carries `external_labels: {plane: kaiser|vps|cluster}` and an always-firing `Watchdog` rule (`vector(1)`, `agent: none`): the relay mails when a plane's Watchdog stops arriving (25 min; the keep route re-posts every 10 min).

Phase 1 (parallel): the existing e-mail route first with `continue: true`, then the `keep` route. Phase 1b (cutover): default receiver `keep`, `group_by: [alertname, host]`, `group_wait 15s / group_interval 1m / repeat_interval 1h`, and e-mail **only** for `KeepWebhookFailing|KeepDown`. The kaiser Alertmanager needs the step-ca root (`tls_config.ca_file`); the VPS one reaches the name through MagicDNS → traefik-lab (LE); the cluster's needs the CA as a secret (later phase).

Keep API keys (`KEEP_DEFAULT_API_KEYS`): `am-kaiser`, `am-vps`, `am-cluster` (webhook role, one per plane so a plane can be revoked alone), `triage` (webhook: enrich), `triage-read` (noc: list/metrics), `metrics` (noc: the VPS scrape of `/v2/metrics`).

## Triage policy

`triage/policy.yml` is the one place that decides what the agent may look at:

- **humans_only** regexes — never investigated: the SMS archive (`^Sms`), agent/tailnet token and certificate expiry, GitLab update/token notices, printer consumables, Pi power, SMART/sector errors, every disk-space alert, `Watchdog`, and this stack's own alerts.
- **defaults** — critical/warning → investigate, info → none; the cluster plane → none until it is wired.
- **label override** — a rule label `agent: none|investigate|remediate` wins when present (opt-in per rule; no bulk edit of 103 rules, no mass re-fire).
- **cooldown** 6 h per fingerprint (2 h for probe alerts), **max 6 runs/hour**, **storm collapse** ≥5 distinct alerts in 10 min → one incident run, **correlate** (raidnas from both planes → one run per 30 min).
- **minerva only**: before each run a one-token completion goes through the router row; if minerva is off the alert is `triage_status=skipped` and re-checked every 15 min for up to 12 h while it keeps firing. No other model is ever used.

Enrichment fields written on the Keep alert: `triage_status` (queued|running|done|skipped|none|grouped:<run>|collapsed|error|abandoned), `triage_summary`, `triage_cause`, `triage_evidence`, `triage_action` (suggested, never executed), `triage_needs_human`, `triage_confidence`, `triage_model`, `triage_run`, `triage_tool_calls`, `triage_duration_s`, `triage_reason`, `triage_at`. Show them in the Feed with the column picker (gear icon above the alert table): tick `triage_status` and `triage_summary`.

## What the agent can do (and cannot)

HolmesGPT gets: the built-in Prometheus toolset for both planes, `loki_logs` and `keep_alerts` through `/tools/hl`, the **read** verbs below through the relay (`/exec`), and the runbook skills in `holmes/skills/` (probe failed, target down, NFS placeholder, empty resolver, sidecar drift, boot unit, power-outage sweep, certificate renewal). Its bash toolset is off. It never holds the SSH key.

| Verb (host/triage-cmd) | Phase | What it runs |
|---|---|---|
| `probe`, `uptime`, `top`, `df` | 2 | `echo ok`, `uptime`, `top -bn1`, `df -hP` |
| `ps`, `inspect <c>`, `logs <c> [n]`, `compose-ps <stack>` | 2 | docker ps/inspect/logs (+ empty-resolver marker), `docker compose -p … ps` |
| `units`, `unit-status <u>`, `journal <u> [n]` | 2 | systemd boot units, status, journal (sudo) |
| `nfs-check`, `resolv-check`, `netns-check <stack>` | 2 | host NFS mount + `stat -f` inside consumers; empty-resolver sweep + Exited(255); sidecar namespace drift |
| `recreate <stack> <svc…>`, `restart-unit docker-compose@<s>`, `restart-mount <u>`, `reset-failed <u>`, `start-unit docker-compose@<s>` | **3** | refused unless `/etc/triage-cmd/write-enabled` exists on that host (`enroll.sh --phase3`) **and** `TRIAGE_WRITE_ENABLED=true` on the relay **and** `policy.yml` `remediation:` allows the verb for that alert class |

Every call is logged in the host journal (`triage-cmd`) and in `data/triage/audit.jsonl`. Phase 3 flow: Holmes proposes (`/proposals`, 2 h TTL) → e-mail + `remediation_status=proposed` on the alert → the operator runs the Keep manual workflow `triage-approve` (OIDC, admin) → relay executes the verb → `remediation_status=executed|failed`, result mailed.

## State, backup, restore

Durable state: Postgres `keep` (alerts, enrichments, workflows, rules, maintenance windows, users), `data/keep-state` (Keep's FILE secret manager), `data/triage` (SQLite queue/cooldowns/runs, transcripts, audit). Retained in Kauket: `kaiser.cn_alerts_env`, `kaiser.cn_alerts_key_triage`.

`pg-dump` every 12 h → `./backups` (14 d / 8 w / 6 m); offen Sunday 06:00 tars `backups/`, `data/keep-state`, `data/triage` → S3 `cloudnet-lab-storage/alerts/` + WebDAV `/alerts/`, 56 days. Prove a run by hand: `docker exec cn-alerts-backup-1 /usr/bin/backup`.

Restore: `kauket get` both secrets; `./setup.sh` once (empty Keep boots); `docker compose stop keep-backend keep-frontend triage`; `docker compose exec -T keep-db pg_restore -U keep -d keep -c < backups/last/keep-….dump` (or copy the file in first); untar `keep-state` and `triage` into `data/`; `docker compose up -d`; `scripts/smoke.sh`. API keys come back from `.env`, so the Alertmanagers keep posting even into an empty database.

## Pins and update policy

| Image | Pin | Unpin / bump condition |
|---|---|---|
| `keep-api`, `keep-ui` | 0.55.0 | Bump both together after a fresh dump; Keep migrates on boot. Move to Watchtower `monitor-only` after two clean manual bumps. |
| `holmes` | 0.49.0 | Server API churn between minors; bump deliberately, then `scripts/smoke.sh holmes webhook`. |
| `postgres` | 17 major | Never floats; major bump = dump + restore. |
| `triage` | local build | Rebuilt by `setup.sh`. |

`scripts/update-check.sh` (daily cron from `resiliency.yml`) writes `textfile/releases.prom`, exposed on the relay's `/metrics` → VPS alert `CnAlertsReleaseAvailable` (info, humans-only).

## Verification (definition of done, per phase)

- **Phase 1:** alerts from both planes visible in Keep with `plane`; a resolved alert clears; old and new mails both arrive; OIDC admin (`infra-admins`) and NOC (`observability`) work, a user in neither group is refused; LAN leaf is step-ca, tailnet leaf is LE; `alerts.kaiser.lan` 301s; `/v2/healthcheck` (backend) **and** `/signin` (UI) green on both blackbox jobs, and both Consul checks passing (`/v1/health/service/alerts?passing` on the VPS — the catalogue lists a service whose check is critical, because the loop re-registers it every minute); backup object in S3 + WebDAV and a restore rehearsal; `amun-docker/verify --host kaiser.lan`; `systemctl restart docker-compose@cn-alerts` comes back; `scripts/smoke.sh reach` passes including the ACL negative. Verify `only_on_change: [status]` fires on a brand-new critical alert (synthetic) before trusting `notify-critical`; verify `notify-digest`'s `if` expression against a run with and without open warnings.
- **Phase 1b (after two weeks):** one Keep mail on firing and one on resolve for a synthetic critical alert, none from Alertmanager; stopping `keep-backend` 12 min → `KeepWebhookFailing` mail from each plane, Keep catches up after restart; stopping kaiser's Prometheus → the relay's "plane kaiser is silent" mail; `alertmanager.*` names and bookmarks gone.
- **Phase 2:** a real alert gets `triage_*` fields and a mail within 15 min; `agent: none`/humans-only alerts never run (audit log); `smoke.sh storm 20` → one grouped run; a dead model row → `skipped` then retried; `enroll.sh -k` self-test clean on every host; `up{job="triage"}==1`, `up{job="keep"}==1`, Loki lines. Two-week quality review of 10 real verdicts before phase 3.
- **Phase 3:** drill with a disposable container on kaiser (stop it → probe alert → proposal → approve → `recreate` → resolved); an expired/forged token refused; a verb outside the class allowlist refused by relay and host.

## Troubleshooting

- `TRAEFIK DEFAULT CERT` on `alerts.lab.gn.al` → step-ca HTTP-01 failed: the name must be in Technitium **and** a pfSense override (cn-home `LAN_HOSTS`).
- The console is a 404 on the tailnet while the LAN copy and `/v2/healthcheck` work, and `keep-frontend` is always `health: starting` or a few minutes old → the UI is listening on the bridge address only. Next.js binds `$HOSTNAME`, which Docker sets to the sidecar's hostname; `HOSTNAME=0.0.0.0` on `keep-frontend` is what makes it answer the tailnet address (traefik-lab, the Consul check) and loopback (its healthcheck). Check with `docker exec cn-alerts-ts-alerts-1 netstat -tln | grep 3000` (must show `0.0.0.0:3000`) and `scripts/smoke.sh health`. This was the state from the first deploy until 2026-12-14: the reconciler recreated the container 448 times and reported success, and no probe looked at the UI.
- Login works but Keep says 403 → the user has no `infra-admins`/`observability` group (Keep has no default role by design).
- Login loops back to the sign-in page and the backend logs `Invalid token: Invalid issuer` → the backend's `KEEP_OIDC_ISSUER` must keep its **doubled** trailing slash (Keep strips one; Authentik's `iss` ends with a slash) and `KEEP_OIDC_JWKS_URL` must be set; the frontend uses the plain issuer. Stale browser cookies from the loop clear themselves on the next successful sign-in.
- `triage_status=skipped … minerva unreachable` → normal when minerva sleeps; the relay retries (`/state` → `deferred`). The router row `qwen4-minerva` never falls back by decision.
- Alertmanager logs `401` on the webhook → the plane's key in `KEEP_DEFAULT_API_KEYS` and `KEEP_WEBHOOK_KEY` on that plane differ.
- A workflow does not fire → `keep-backend` logs at start list the provisioned workflows; `docker compose restart keep-backend` re-provisions `/workflows`.
- Holmes tools time out → `host_*` calls go through the relay's SSH (8 s connect, 90 s run); check `data/triage/audit.jsonl` and that the host is enrolled (`scripts/smoke.sh ssh <host>`).
- Watchdog drift / dependents unreachable after a `ts-alerts` restart → the watchdog recreates them within ~30 s; `docker logs cn-alerts-ts-alerts-watchdog-1`.
- `apk add` loops in `ca-bundle` at boot → no WAN yet; it retries for 5 minutes, then the dependents stay `Created` — `docker compose up -d` once the network is there (the reconciler cannot start a `Created` container).

## Repository layout

`docker-compose.yml`, `setup.sh`, `resiliency.yml`, `.env.example` · `keep/workflows/*.yml.tmpl` (triage-agent, notify-critical, notify-digest) · `holmes/` (`config.yaml.tmpl`, `model_list.yaml.tmpl`, `toolsets/homelab.yaml`, `bin/hl`, `skills/*/SKILL.md`) · `triage/` (`app.py`, `policy.yml`, `prompts/`, `schema.json`, `Dockerfile`, `tests/`) · `host/` (`triage-cmd`, `enroll.sh`, `triage.pub`, `known_hosts`) · `keep/rules/*.json` (correlation rules as code) · `scripts/` (`smoke.sh`, `update-check.sh`, `apply-rules.sh`) · `promtail/promtail.yml`.
