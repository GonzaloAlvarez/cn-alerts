#!/usr/bin/env python3
"""triage — the cn-alerts relay between Keep, HolmesGPT and the homelab hosts.

Keep's `triage-agent` workflow POSTs every Prometheus alert event here (and
any Alertmanager can post its raw webhook to /alertmanager). The relay:

  * is idempotent on (fingerprint, status, startsAt);
  * applies policy.yml (humans-only exceptions, defaults, a rule-label override);
  * queues firing alerts and investigates ONE at a time (minerva has one
    llama-server slot), with a per-fingerprint cooldown, an hourly cap and
    storm collapse (N alerts in M minutes → one incident run);
  * uses exactly one model; when minerva is unreachable the alert is marked
    `skipped` and re-checked while it keeps firing (no fallback, by decision);
  * calls HolmesGPT /api/chat with a strict JSON verdict schema;
  * writes the verdict back as Keep enrichment fields and e-mails it;
  * is the only holder of the `triage` SSH key: Holmes' host tools call /exec,
    which runs an allow-listed read verb on an enrolled host;
  * tracks the per-plane Watchdog alert and mails when a plane goes silent;
  * phase 3: stores remediation proposals and executes an approved write verb.
"""
from __future__ import annotations

import ast
import hmac
import json
import logging
import os
import re
import smtplib
import sqlite3
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

log = logging.getLogger("triage")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

# ── configuration ───────────────────────────────────────────────────────────
def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)

def _envf(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except ValueError:
        return default

CFG = {
    "keep_url": _env("KEEP_URL", "http://127.0.0.1:8080").rstrip("/"),
    "keep_public_url": _env("KEEP_PUBLIC_URL", "https://alerts.lab.gn.al").rstrip("/"),
    "keep_key_write": _env("KEEP_KEY_TRIAGE"),
    "keep_key_read": _env("KEEP_KEY_TRIAGE_READ"),
    "holmes_url": _env("HOLMES_URL", "http://127.0.0.1:5050").rstrip("/"),
    "holmes_key": _env("HOLMES_API_KEY"),
    "model": _env("TRIAGE_MODEL", "qwen4-minerva"),
    "router_url": _env("ROUTER_URL", "https://llmrouter.lab.gn.al").rstrip("/"),
    "secret": _env("TRIAGE_SECRET"),
    "cooldown_h": _envf("TRIAGE_COOLDOWN_HOURS", 6),
    "max_per_hour": int(_envf("TRIAGE_MAX_RUNS_PER_HOUR", 6)),
    "storm_n": int(_envf("TRIAGE_STORM_N", 5)),
    "storm_window_min": _envf("TRIAGE_STORM_WINDOW_MIN", 10),
    "run_timeout_min": _envf("TRIAGE_RUN_TIMEOUT_MIN", 20),
    "defer_recheck_min": _envf("TRIAGE_DEFER_RECHECK_MIN", 15),
    "defer_max_h": _envf("TRIAGE_DEFER_MAX_HOURS", 12),
    "watchdog_stale_min": _envf("TRIAGE_WATCHDOG_STALE_MIN", 25),
    "write_enabled": _env("TRIAGE_WRITE_ENABLED", "false").lower() == "true",
    "smtp_host": _env("SMTP_HOST"), "smtp_port": int(_envf("SMTP_PORT", 587)),
    "smtp_from": _env("SMTP_FROM"), "smtp_user": _env("SMTP_USERNAME"),
    "smtp_pass": _env("SMTP_PASSWORD"), "alert_email": _env("ALERT_EMAIL"),
    "state_dir": Path(_env("TRIAGE_STATE_DIR", "/data")),
    "policy_path": Path(_env("TRIAGE_POLICY", "/app/policy.yml")),
    "prompts_dir": Path(_env("TRIAGE_PROMPTS", "/app/prompts")),
    "schema_path": Path(_env("TRIAGE_SCHEMA", "/app/schema.json")),
    "ssh_key": _env("TRIAGE_SSH_KEY", "/keys/triage"),
    "known_hosts": _env("TRIAGE_KNOWN_HOSTS", "/keys/known_hosts"),
    "textfile_dir": Path(_env("TEXTFILE_DIR", "/textfile")),
    "worker": _env("TRIAGE_WORKER", "true").lower() == "true",
}
WORD = re.compile(r"^[A-Za-z0-9@._:/,=+-]{1,200}$")

# ── metrics ─────────────────────────────────────────────────────────────────
M_RUNS = Counter("triage_runs_total", "Investigations by result", ["result"])
M_SKIPPED = Counter("triage_skipped_total", "Alerts not investigated, by reason", ["reason"])
M_EVENTS = Counter("triage_events_total", "Alert events received", ["source", "status"])
M_EXEC = Counter("triage_exec_total", "SSH verb executions", ["host", "verb", "result"])
M_QUEUE = Gauge("triage_queue_depth", "Alerts waiting for an investigation")
M_DEFERRED = Gauge("triage_deferred", "Alerts waiting for minerva")
M_LAST_OK = Gauge("triage_last_success_timestamp_seconds", "Last successful investigation")
M_MINERVA = Gauge("triage_minerva_up", "Last minerva preflight result")
M_HOLMES = Gauge("triage_holmes_up", "Last HolmesGPT health result")
M_KEEP = Gauge("triage_keep_up", "Last Keep API result")
M_WD = Gauge("triage_watchdog_age_seconds", "Seconds since a plane's Watchdog alert was last received", ["plane"])
M_DUR = Histogram("triage_run_seconds", "Investigation duration", buckets=(30, 60, 120, 300, 600, 900, 1200))
M_PROPOSALS = Gauge("triage_proposals_pending", "Remediation proposals awaiting approval")


def now() -> float:
    return time.time()

def iso(ts: float | None = None) -> str:
    return datetime.fromtimestamp(ts or now(), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── policy ──────────────────────────────────────────────────────────────────
class Policy:
    def __init__(self, path: Path):
        self.raw = yaml.safe_load(path.read_text()) if path.exists() else {}
        d = self.raw.get("defaults", {})
        self.by_sev = {k: str(v) for k, v in d.get("by_severity", {}).items()}
        self.by_plane = {k: str(v) for k, v in d.get("by_plane", {}).items()}
        self.label = self.raw.get("label_override", "agent")
        self.humans = [re.compile(p) for p in self.raw.get("humans_only", [])]
        cd = self.raw.get("cooldown", {})
        self.cooldown_default_h = float(cd.get("default_hours", 6))
        self.cooldown_by_name = {k: float(v) for k, v in cd.get("by_alertname", {}).items()}
        self.correlate = self.raw.get("correlate", [])
        self.hosts = dict(self.raw.get("hosts", {}))
        self.aliases = dict(self.raw.get("host_aliases", {}))
        self.planes = list(self.raw.get("planes", ["kaiser", "vps"]))
        v = self.raw.get("verbs", {})
        self.read_verbs = set(v.get("read", []))
        self.write_verbs = set(v.get("write", []))
        self.remediation = {re.compile(k): list(vv) for k, vv in (self.raw.get("remediation") or {}).items()}

    def decide(self, alert: dict) -> tuple[str, str]:
        name = alert.get("name") or ""
        label = (alert.get(self.label) or "").strip().lower()
        if label in ("none", "investigate", "remediate"):
            return label, f"rule label {self.label}={label}"
        for rx in self.humans:
            if rx.search(name):
                return "none", f"humans_only:{rx.pattern}"
        plane = (alert.get("plane") or "").lower()
        if plane in self.by_plane:
            return self.by_plane[plane], f"plane default ({plane})"
        sev = (alert.get("severity") or "").lower()
        return self.by_sev.get(sev, "investigate"), f"severity default ({sev or 'unset'})"

    def cooldown_hours(self, name: str) -> float:
        return self.cooldown_by_name.get(name, self.cooldown_default_h)

    def correlate_key(self, name: str) -> tuple[str, float] | None:
        for g in self.correlate:
            if name in g.get("names", []):
                return g["key"], float(g.get("window_min", 30)) * 60
        return None

    def ssh_target(self, host: str) -> tuple[str, str] | None:
        h = (host or "").split(".")[0].lower()
        h = self.aliases.get(h, h)
        if h in self.hosts:
            return h, self.hosts[h]
        return None

    def allowed_write_verbs(self, name: str) -> set[str]:
        out: set[str] = set()
        for rx, verbs in self.remediation.items():
            if rx.search(name or ""):
                out.update(verbs)
        return out & self.write_verbs


# ── state (SQLite) ──────────────────────────────────────────────────────────
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (fingerprint TEXT, status TEXT, starts_at TEXT, seen_at REAL, PRIMARY KEY (fingerprint, status, starts_at));
CREATE TABLE IF NOT EXISTS queue (fingerprint TEXT PRIMARY KEY, payload TEXT, enqueued_at REAL, attempts INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS deferred (fingerprint TEXT PRIMARY KEY, payload TEXT, first_at REAL, next_check_at REAL);
CREATE TABLE IF NOT EXISTS cooldown (fingerprint TEXT PRIMARY KEY, until_ts REAL);
CREATE TABLE IF NOT EXISTS arrivals (fingerprint TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS runs (id TEXT PRIMARY KEY, kind TEXT, fingerprint TEXT, started_at REAL, finished_at REAL, status TEXT, model TEXT, verdict TEXT, alerts TEXT);
CREATE TABLE IF NOT EXISTS watchdog (plane TEXT PRIMARY KEY, last_seen REAL, notified INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS proposals (token TEXT PRIMARY KEY, run_id TEXT, fingerprint TEXT, name TEXT, host TEXT, verb TEXT, args TEXT, reason TEXT, created_at REAL, expires_at REAL, status TEXT, result TEXT);
"""

class State:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def q(self, sql: str, *args: Any) -> list[tuple]:
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    # events / idempotency
    def seen(self, fp: str, status: str, starts_at: str) -> bool:
        with self.lock:
            cur = self.db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?)", (fp, status, starts_at, now()))
            return cur.rowcount == 0

    # queue
    def enqueue(self, alert: dict, front: bool = False) -> bool:
        with self.lock:
            cur = self.db.execute("INSERT OR IGNORE INTO queue VALUES (?,?,?,0)",
                                  (alert["fingerprint"], json.dumps(alert), 0.0 if front else now()))
            self.db.execute("INSERT INTO arrivals VALUES (?,?)", (alert["fingerprint"], now()))
            M_QUEUE.set(self.queue_depth())
            return cur.rowcount == 1

    def dequeue(self, fp: str) -> None:
        self.q("DELETE FROM queue WHERE fingerprint=?", fp)
        M_QUEUE.set(self.queue_depth())

    def queue_depth(self) -> int:
        return self.q("SELECT COUNT(*) FROM queue")[0][0]

    def next_queued(self) -> dict | None:
        rows = self.q("SELECT payload, attempts FROM queue ORDER BY enqueued_at LIMIT 1")
        if not rows:
            return None
        a = json.loads(rows[0][0]); a["_attempts"] = rows[0][1]
        return a

    def all_queued(self) -> list[dict]:
        return [json.loads(r[0]) for r in self.q("SELECT payload FROM queue ORDER BY enqueued_at")]

    def bump_attempts(self, fp: str) -> None:
        self.q("UPDATE queue SET attempts=attempts+1, enqueued_at=? WHERE fingerprint=?", now(), fp)

    def storm_count(self, window_s: float) -> int:
        return self.q("SELECT COUNT(DISTINCT fingerprint) FROM arrivals WHERE ts>?", now() - window_s)[0][0]

    # deferred (minerva unreachable)
    def defer(self, alert: dict, recheck_s: float) -> None:
        with self.lock:
            self.db.execute("INSERT OR IGNORE INTO deferred VALUES (?,?,?,?)",
                            (alert["fingerprint"], json.dumps(alert), now(), now() + recheck_s))
            self.db.execute("UPDATE deferred SET next_check_at=? WHERE fingerprint=?", (now() + recheck_s, alert["fingerprint"]))
            M_DEFERRED.set(self.q("SELECT COUNT(*) FROM deferred")[0][0])

    def deferred_due(self) -> list[tuple[dict, float]]:
        return [(json.loads(p), f) for p, f in self.q("SELECT payload, first_at FROM deferred WHERE next_check_at<=?", now())]

    def undefer(self, fp: str) -> None:
        self.q("DELETE FROM deferred WHERE fingerprint=?", fp)
        M_DEFERRED.set(self.q("SELECT COUNT(*) FROM deferred")[0][0])

    def bump_deferred(self, fp: str, recheck_s: float) -> None:
        self.q("UPDATE deferred SET next_check_at=? WHERE fingerprint=?", now() + recheck_s, fp)

    # cooldown / cap / correlation
    def in_cooldown(self, fp: str) -> float | None:
        rows = self.q("SELECT until_ts FROM cooldown WHERE fingerprint=? AND until_ts>?", fp, now())
        return rows[0][0] if rows else None

    def set_cooldown(self, fp: str, hours: float) -> None:
        self.q("INSERT OR REPLACE INTO cooldown VALUES (?,?)", fp, now() + hours * 3600)

    def runs_last_hour(self) -> int:
        return self.q("SELECT COUNT(*) FROM runs WHERE started_at>? AND kind!='preflight'", now() - 3600)[0][0]

    def recent_run_for(self, names: list[str], window_s: float) -> str | None:
        rows = self.q("SELECT id, alerts FROM runs WHERE started_at>? AND status IN ('done','running') ORDER BY started_at DESC", now() - window_s)
        for rid, alerts in rows:
            try:
                if any(a.get("name") in names for a in json.loads(alerts or "[]")):
                    return rid
            except json.JSONDecodeError:
                continue
        return None

    # runs
    def run_start(self, kind: str, fp: str, alerts: list[dict], model: str) -> str:
        rid = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
        self.q("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?)", rid, kind, fp, now(), None, "running", model, None,
               json.dumps([{k: a.get(k) for k in ("fingerprint", "name", "host", "plane", "severity", "stack")} for a in alerts]))
        return rid

    def run_finish(self, rid: str, status: str, verdict: dict | None) -> None:
        self.q("UPDATE runs SET finished_at=?, status=?, verdict=? WHERE id=?", now(), status, json.dumps(verdict) if verdict else None, rid)

    def recover_running(self) -> list[str]:
        ids = [r[0] for r in self.q("SELECT id FROM runs WHERE status='running'")]
        self.q("UPDATE runs SET status='interrupted', finished_at=? WHERE status='running'", now())
        return ids

    # watchdog
    def watchdog_seen(self, plane: str, ts: float | None = None) -> None:
        ts = ts or now()
        self.q("INSERT INTO watchdog VALUES (?,?,0) ON CONFLICT(plane) DO UPDATE SET last_seen=MAX(watchdog.last_seen, excluded.last_seen)", plane, ts)

    def watchdog_rows(self) -> dict[str, tuple[float, int]]:
        return {p: (ls, n) for p, ls, n in self.q("SELECT plane, last_seen, notified FROM watchdog")}

    def watchdog_notified(self, plane: str, flag: int) -> None:
        self.q("UPDATE watchdog SET notified=? WHERE plane=?", flag, plane)

    # proposals
    def proposal_add(self, p: dict) -> None:
        self.q("INSERT INTO proposals VALUES (?,?,?,?,?,?,?,?,?,?,?,?)", p["token"], p.get("run_id"), p["fingerprint"], p["name"],
               p["host"], p["verb"], json.dumps(p["args"]), p["reason"], now(), p["expires_at"], "proposed", None)
        M_PROPOSALS.set(self.q("SELECT COUNT(*) FROM proposals WHERE status='proposed'")[0][0])

    def proposal_get(self, token: str) -> dict | None:
        rows = self.q("SELECT token, run_id, fingerprint, name, host, verb, args, reason, created_at, expires_at, status, result FROM proposals WHERE token=?", token)
        if not rows:
            return None
        k = ["token", "run_id", "fingerprint", "name", "host", "verb", "args", "reason", "created_at", "expires_at", "status", "result"]
        p = dict(zip(k, rows[0])); p["args"] = json.loads(p["args"] or "[]")
        return p

    def proposal_close(self, token: str, status: str, result: str) -> None:
        self.q("UPDATE proposals SET status=?, result=? WHERE token=?", status, result[:4000], token)
        M_PROPOSALS.set(self.q("SELECT COUNT(*) FROM proposals WHERE status='proposed'")[0][0])

    def prune(self) -> None:
        self.q("DELETE FROM arrivals WHERE ts<?", now() - 86400)
        self.q("DELETE FROM events WHERE seen_at<?", now() - 30 * 86400)
        self.q("DELETE FROM cooldown WHERE until_ts<?", now())


# ── external clients ────────────────────────────────────────────────────────
class Keep:
    def __init__(self, cfg: dict):
        self.base, self.wkey, self.rkey = cfg["keep_url"], cfg["keep_key_write"], cfg["keep_key_read"]

    def enrich(self, fp: str, fields: dict[str, Any]) -> bool:
        if not self.wkey:
            return False
        body = {"fingerprint": fp, "enrichments": {k: ("" if v is None else str(v))[:4000] for k, v in fields.items()}}
        try:
            r = httpx.post(f"{self.base}/alerts/enrich", json=body, headers={"x-api-key": self.wkey}, timeout=20)
            M_KEEP.set(1 if r.status_code < 500 else 0)
            if r.status_code >= 300:
                log.warning("keep enrich %s → %s %s", fp, r.status_code, r.text[:200])
            return r.status_code < 300
        except Exception as e:  # noqa: BLE001
            M_KEEP.set(0); log.warning("keep enrich failed: %s", e)
            return False

    def status(self, fp: str) -> str | None:
        """Current Keep status of an alert, or None when unknown (assume firing)."""
        if not self.rkey:
            return None
        try:
            r = httpx.get(f"{self.base}/alerts/{fp}", headers={"x-api-key": self.rkey}, timeout=15)
            M_KEEP.set(1 if r.status_code < 500 else 0)
            if r.status_code == 200:
                return str(r.json().get("status") or "").lower() or None
        except Exception as e:  # noqa: BLE001
            M_KEEP.set(0); log.warning("keep status failed: %s", e)
        return None

    def watchdog_times(self) -> dict[str, float]:
        """plane → epoch of the Watchdog alert's lastReceived. Alertmanager re-posts the
        heartbeat every repeat_interval; Keep dedups those events (no workflow run) but
        updates lastReceived, so polling is the reliable way to see a plane's pulse."""
        out: dict[str, float] = {}
        for a in self.firing("Watchdog"):
            if a.get("name") != "Watchdog" or not a.get("plane"):
                continue
            raw = str(a.get("lastReceived") or "")
            try:
                ts = datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
            out[str(a["plane"]).lower()] = max(out.get(str(a["plane"]).lower(), 0), ts)
        return out

    def firing(self, flt: str = "") -> list[dict]:
        if not self.rkey:
            return []
        try:
            r = httpx.get(f"{self.base}/alerts", params={"limit": 500}, headers={"x-api-key": self.rkey}, timeout=20)
            if r.status_code != 200:
                return []
            rows = r.json() if isinstance(r.json(), list) else r.json().get("results", [])
        except Exception as e:  # noqa: BLE001
            log.warning("keep list failed: %s", e); return []
        out = []
        for a in rows:
            if str(a.get("status", "")).lower() != "firing":
                continue
            if flt and flt.lower() not in (str(a.get("name", "")) + " " + str(a.get("host", ""))).lower():
                continue
            out.append({k: a.get(k) for k in ("name", "host", "plane", "severity", "startsAt", "lastReceived", "fingerprint", "triage_status", "triage_summary", "stack")})
        return out


class Holmes:
    def __init__(self, cfg: dict):
        self.base, self.key, self.model = cfg["holmes_url"], cfg["holmes_key"], cfg["model"]
        self.timeout = cfg["run_timeout_min"] * 60

    def healthy(self) -> bool:
        try:
            ok = httpx.get(f"{self.base}/healthz", timeout=5).status_code == 200
        except Exception:  # noqa: BLE001
            ok = False
        M_HOLMES.set(1 if ok else 0)
        return ok

    @staticmethod
    def build_body(ask: str, system: str, model: str) -> dict:
        # No `response_format`: LiteLLM refuses it together with tools
        # ("Cannot use response_format or json_schema with tools"), so the
        # verdict JSON is requested in the prompt and parsed by parse_verdict.
        return {"ask": ask, "model": model, "additional_system_prompt": system}

    def chat(self, ask: str, system: str, schema: dict | None = None) -> dict:
        headers = {"X-API-Key": self.key} if self.key else {}
        r = httpx.post(f"{self.base}/api/chat", json=self.build_body(ask, system, self.model), headers=headers, timeout=self.timeout)
        r.raise_for_status()
        return r.json()


def minerva_preflight(cfg: dict) -> tuple[bool, str]:
    """A one-token completion through the router row. The router fails fast when the box sleeps."""
    try:
        r = httpx.post(f"{cfg['router_url']}/v1/chat/completions",
                       json={"model": cfg["model"], "messages": [{"role": "user", "content": "ping"}], "max_tokens": 1},
                       headers={"Authorization": "Bearer open"}, timeout=30)
        ok = r.status_code == 200
        M_MINERVA.set(1 if ok else 0)
        return ok, "" if ok else f"router {r.status_code}: {r.text[:160]}"
    except Exception as e:  # noqa: BLE001
        M_MINERVA.set(0)
        return False, str(e)[:160]


def send_mail(cfg: dict, subject: str, body: str) -> bool:
    if not (cfg["smtp_host"] and cfg["alert_email"]):
        return False
    msg = EmailMessage()
    msg["From"] = cfg["smtp_from"] or cfg["smtp_user"]
    msg["To"] = cfg["alert_email"]
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        with smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=30) as s:
            s.starttls()
            if cfg["smtp_user"]:
                s.login(cfg["smtp_user"], cfg["smtp_pass"])
            s.send_message(msg)
        return True
    except Exception as e:  # noqa: BLE001
        log.warning("mail failed: %s", e)
        return False


def parse_verdict(resp: dict) -> dict:
    text = resp.get("analysis") if isinstance(resp, dict) else None
    if not isinstance(text, str):
        text = json.dumps(resp)[:2000]
    raw = text.strip()
    blocks = re.findall(r"```(?:json)?\s*(\{.*?\})\s*```", raw, flags=re.S)
    if blocks:
        raw = blocks[-1].strip()
    elif raw.startswith("```"):
        raw = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw, flags=re.S).strip()
    try:
        v = json.loads(raw)
        if isinstance(v, dict) and "summary" in v:
            v.setdefault("evidence", []); v.setdefault("suggested_action", None)
            v.setdefault("confidence", 0.0); v.setdefault("needs_human", True); v.setdefault("probable_cause", "unknown")
            return v
    except json.JSONDecodeError:
        pass
    return {"summary": text[:1500], "probable_cause": "unknown", "evidence": [], "suggested_action": None,
            "confidence": 0.0, "needs_human": True, "_unstructured": True}


# ── the relay ───────────────────────────────────────────────────────────────
class Relay:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.policy = Policy(cfg["policy_path"])
        self.state = State(cfg["state_dir"] / "triage.db")
        self.keep = Keep(cfg)
        self.holmes = Holmes(cfg)
        self.runs_dir = cfg["state_dir"] / "runs"; self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.audit = cfg["state_dir"] / "audit.jsonl"
        self.schema = json.loads(cfg["schema_path"].read_text()) if cfg["schema_path"].exists() else None
        self.system_prompt = self._prompt("system.md") + self._verdict_contract()
        self.started = now()
        for rid in self.state.recover_running():
            log.warning("run %s was interrupted by a restart", rid)
        M_QUEUE.set(self.state.queue_depth())

    def _verdict_contract(self) -> str:
        """The JSON verdict the model must end with, rendered from schema.json (tools and
        response_format cannot be combined on this LLM path, so the schema travels in the prompt)."""
        props = ((self.schema or {}).get("json_schema", {}).get("schema", {}).get("properties", {}))
        lines = [f'  "{k}": {v.get("type")} — {v.get("description", "")}' for k, v in props.items()]
        return ("\n\n## Output contract\nWhen you are done investigating, end your answer with ONE fenced ```json block containing exactly "
                "these keys (no prose after it):\n" + "\n".join(lines) +
                '\n`suggested_action` is either null or {"host","verb","args","why"} with a verb from the allowed write verbs. '
                "Do not invent evidence; copy it from tool outputs.\n")

    def _prompt(self, name: str) -> str:
        p = self.cfg["prompts_dir"] / name
        return p.read_text() if p.exists() else ""

    def log_audit(self, **rec: Any) -> None:
        rec["at"] = iso()
        with self.audit.open("a") as f:
            f.write(json.dumps(rec) + "\n")

    # ── intake ──────────────────────────────────────────────────────────
    @staticmethod
    def _as_dict(v: Any) -> dict:
        """Keep renders dict attributes with str(); accept that, JSON, or a real dict."""
        if isinstance(v, dict):
            return v
        if not isinstance(v, str) or not v.strip() or v.strip() in ("None", "null", "{}"):
            return {}
        for loader in (json.loads, ast.literal_eval):
            try:
                d = loader(v)
                return d if isinstance(d, dict) else {}
            except Exception:  # noqa: BLE001
                continue
        return {}

    @staticmethod
    def normalize_keep(b: dict) -> dict:
        g = lambda k: (b.get(k) if b.get(k) not in (None, "None", "null") else "") or ""  # noqa: E731
        labels = {str(k).lower(): str(v) for k, v in Relay._as_dict(b.get("labels")).items()}
        ann = {str(k).lower(): str(v) for k, v in Relay._as_dict(b.get("annotations")).items()}
        lab = lambda k: str(g(k) or labels.get(k, ""))  # noqa: E731 — top-level wins, labels fill the gaps
        return {"fingerprint": str(g("fingerprint")), "name": str(g("name") or labels.get("alertname", "")), "status": str(g("status")).lower(),
                "severity": str(g("severity") or labels.get("severity", "")).lower(), "plane": lab("plane").lower(), "host": lab("host"),
                "instance": lab("instance"), "stack": lab("stack"), "job": lab("job"), "agent": lab("agent"),
                "summary": str(g("summary") or ann.get("summary", "")), "description": str(g("description") or ann.get("description", "")),
                "startsAt": str(g("startsAt") or g("lastReceived")), "url": str(g("url")), "source": "keep"}

    @staticmethod
    def normalize_alertmanager(payload: dict) -> list[dict]:
        out = []
        common = payload.get("commonLabels", {}) or {}
        for a in payload.get("alerts", []) or []:
            lb = {**common, **(a.get("labels") or {})}
            an = a.get("annotations") or {}
            sev = str(lb.get("severity", "")).lower()
            out.append({"fingerprint": a.get("fingerprint") or "", "name": lb.get("alertname", ""), "status": str(a.get("status", "firing")).lower(),
                        "severity": sev, "plane": str(lb.get("plane", "")).lower(), "host": lb.get("host", ""), "instance": lb.get("instance", ""),
                        "stack": lb.get("stack", ""), "job": lb.get("job", ""), "agent": lb.get("agent", ""), "summary": an.get("summary", ""),
                        "description": an.get("description", ""), "startsAt": a.get("startsAt", ""), "url": a.get("generatorURL", ""),
                        "source": "alertmanager"})
        return out

    def ingest(self, alert: dict) -> dict:
        fp, status = alert.get("fingerprint"), alert.get("status")
        if not fp or not alert.get("name"):
            return {"result": "ignored", "reason": "missing fingerprint or name"}
        M_EVENTS.labels(alert["source"], status or "unknown").inc()
        if alert["name"] == "Watchdog":
            self.state.watchdog_seen(alert.get("plane") or "unknown")
            return {"result": "watchdog", "plane": alert.get("plane")}
        if self.state.seen(fp, status, alert.get("startsAt", "")):
            return {"result": "duplicate"}
        if status != "firing":
            self.state.dequeue(fp); self.state.undefer(fp)
            return {"result": "resolved", "action": "dropped from queue"}
        decision, reason = self.policy.decide(alert)
        if decision == "none":
            M_SKIPPED.labels("policy").inc()
            self.keep.enrich(fp, {"triage_status": "none", "triage_reason": reason, "triage_at": iso()})
            return {"result": "none", "reason": reason}
        alert["_decision"] = decision
        queued = self.state.enqueue(alert)
        self.keep.enrich(fp, {"triage_status": "queued", "triage_reason": reason, "triage_at": iso()})
        return {"result": "queued" if queued else "already-queued", "decision": decision, "reason": reason}

    # ── worker ──────────────────────────────────────────────────────────
    def worker_loop(self) -> None:
        log.info("worker started (model %s, storm %d/%.0fmin, cooldown %.0fh)", self.cfg["model"], self.cfg["storm_n"], self.cfg["storm_window_min"], self.cfg["cooldown_h"])
        last_maint = 0.0
        while True:
            try:
                if now() - last_maint > 60:
                    self.maintenance(); last_maint = now()
                item = self.state.next_queued()
                if not item:
                    time.sleep(5); continue
                self.process(item)
            except Exception as e:  # noqa: BLE001
                log.exception("worker error: %s", e)
                time.sleep(10)

    def maintenance(self) -> None:
        self.state.prune()
        self.holmes.healthy()
        # deferred alerts: back to the queue when minerva answers, dropped when resolved or too old
        for alert, first_at in self.state.deferred_due():
            fp = alert["fingerprint"]
            if now() - first_at > self.cfg["defer_max_h"] * 3600:
                self.state.undefer(fp); M_SKIPPED.labels("abandoned").inc()
                self.keep.enrich(fp, {"triage_status": "abandoned", "triage_reason": f"minerva unreachable for {self.cfg['defer_max_h']:.0f}h", "triage_at": iso()})
                continue
            if self.keep.status(fp) == "resolved":
                self.state.undefer(fp); continue
            ok, _ = minerva_preflight(self.cfg)
            if ok:
                self.state.undefer(fp); self.state.enqueue(alert, front=True)
                self.keep.enrich(fp, {"triage_status": "queued", "triage_reason": "minerva is back", "triage_at": iso()})
            else:
                self.state.bump_deferred(fp, self.cfg["defer_recheck_min"] * 60)
        # watchdog: a plane whose Watchdog alert stopped arriving is a dead plane (or a dead webhook path).
        # The pulse comes from Keep's lastReceived (dedup swallows the re-posted events).
        for plane, ts in self.keep.watchdog_times().items():
            self.state.watchdog_seen(plane, ts)
        rows = self.state.watchdog_rows()
        stale = self.cfg["watchdog_stale_min"] * 60
        for plane in self.policy.planes:
            last_seen, notified = rows.get(plane, (self.started, 0))
            age = now() - last_seen
            M_WD.labels(plane).set(age)
            if age > stale and not notified:
                if plane not in rows:
                    continue  # never seen since start: the plane is not wired yet
                send_mail(self.cfg, f"[triage] plane {plane} is silent", f"No Watchdog alert from the {plane} plane for {age/60:.0f} minutes (last {iso(last_seen)}).\nPrometheus, Alertmanager or its webhook to Keep is down on that plane.\n")
                self.state.watchdog_notified(plane, 1)
            elif age <= stale and notified:
                send_mail(self.cfg, f"[triage] plane {plane} is back", f"Watchdog alerts from the {plane} plane resumed at {iso()}.\n")
                self.state.watchdog_notified(plane, 0)

    def process(self, alert: dict) -> None:
        fp, name = alert["fingerprint"], alert["name"]
        # storm collapse
        window = self.cfg["storm_window_min"] * 60
        if self.state.storm_count(window) >= self.cfg["storm_n"]:
            group = self.state.all_queued()
            if len(group) >= 2:
                self.run(group, kind="incident"); return
        # one investigation per correlated group and window
        ck = self.policy.correlate_key(name)
        if ck:
            sibling = self.state.recent_run_for([n for g in self.policy.correlate if g["key"] == ck[0] for n in g["names"]], ck[1])
            if sibling:
                self.finish_skip(alert, "collapsed", f"covered by run {sibling}"); return
        if self.keep.status(fp) == "resolved":
            self.finish_skip(alert, "skipped", "resolved before the investigation started"); return
        until = self.state.in_cooldown(fp)
        if until:
            self.finish_skip(alert, "skipped", f"cooldown until {iso(until)}"); return
        if self.state.runs_last_hour() >= self.cfg["max_per_hour"]:
            log.info("hourly cap reached; %s waits", name); time.sleep(60); return
        ok, why = minerva_preflight(self.cfg)
        if not ok:
            self.state.dequeue(fp); self.state.defer(alert, self.cfg["defer_recheck_min"] * 60)
            M_SKIPPED.labels("minerva").inc()
            self.keep.enrich(fp, {"triage_status": "skipped", "triage_reason": f"minerva unreachable ({why}); retrying every {self.cfg['defer_recheck_min']:.0f} min", "triage_at": iso()})
            return
        self.run([alert], kind="alert")

    def finish_skip(self, alert: dict, status: str, reason: str) -> None:
        self.state.dequeue(alert["fingerprint"]); M_SKIPPED.labels(status).inc()
        self.keep.enrich(alert["fingerprint"], {"triage_status": status, "triage_reason": reason, "triage_at": iso()})

    def build_ask(self, alerts: list[dict], kind: str) -> str:
        if kind == "incident":
            rows = "\n".join(f"- {a.get('name')} — {a.get('host')}/{a.get('plane')} — {a.get('stack') or '-'} — {a.get('startsAt')}" for a in alerts)
            return self._prompt("incident.md").format(count=len(alerts), window_min=int(self.cfg["storm_window_min"]), alert_list=rows)
        a = alerts[0]
        tgt = self.policy.ssh_target(a.get("host") or "")
        fields = {k: a.get(k, "") for k in ("name", "status", "startsAt", "severity", "plane", "host", "stack", "job", "instance", "summary", "description")}
        fields["ssh_host"] = tgt[0] if tgt else "(no enrolled host matches the host label)"
        return self._prompt("investigate.md").format(**fields)

    def run(self, alerts: list[dict], kind: str) -> None:
        fps = [a["fingerprint"] for a in alerts]
        rid = self.state.run_start(kind, fps[0], alerts, self.cfg["model"])
        for fp in fps:
            self.state.dequeue(fp)
            self.keep.enrich(fp, {"triage_status": "running", "triage_run": rid, "triage_at": iso()})
        t0 = now()
        try:
            resp = self.holmes.chat(self.build_ask(alerts, kind), self.system_prompt, self.schema)
            verdict = parse_verdict(resp)
            status = "done"
        except Exception as e:  # noqa: BLE001
            resp, verdict, status = {"error": str(e)[:2000]}, None, "error"
            log.warning("run %s failed: %s", rid, e)
        dur = now() - t0
        M_DUR.observe(dur); M_RUNS.labels(status).inc()
        (self.runs_dir / f"{rid}.json").write_text(json.dumps({"id": rid, "kind": kind, "alerts": alerts, "model": self.cfg["model"], "duration_s": dur, "response": resp, "verdict": verdict}, indent=1, default=str))
        self.state.run_finish(rid, status, verdict)
        tool_calls = len(resp.get("tool_calls") or []) if isinstance(resp, dict) else 0
        run_url = f"{self.cfg['keep_public_url']}/triage/runs/{rid}"
        for a in alerts:
            fp = a["fingerprint"]
            self.state.set_cooldown(fp, self.policy.cooldown_hours(a["name"]))
            if status == "done":
                M_LAST_OK.set(now())
                act = verdict.get("suggested_action") or {}
                self.keep.enrich(fp, {
                    "triage_status": "done" if kind == "alert" else f"grouped:{rid}",
                    "triage_summary": verdict.get("summary", ""), "triage_cause": verdict.get("probable_cause", ""),
                    "triage_evidence": " | ".join(verdict.get("evidence") or [])[:1500],
                    "triage_action": (f"{act.get('host')} {act.get('verb')} {' '.join(act.get('args') or [])}: {act.get('why')}" if act else ""),
                    "triage_needs_human": str(bool(verdict.get("needs_human"))).lower(),
                    "triage_confidence": f"{float(verdict.get('confidence') or 0):.2f}",
                    "triage_model": self.cfg["model"], "triage_run": rid, "triage_tool_calls": str(tool_calls),
                    "triage_duration_s": f"{dur:.0f}", "triage_at": iso()})
            else:
                self.keep.enrich(fp, {"triage_status": "error", "triage_reason": str(resp.get("error", ""))[:500], "triage_run": rid, "triage_at": iso()})
        # notify
        head = alerts[0]
        if status == "done":
            subj = f"[triage] {head['name']} {head.get('host') or ''} ({head.get('plane') or '?'}): {verdict.get('probable_cause', '')[:70]}" if kind == "alert" else f"[triage] storm: {len(alerts)} alerts — {verdict.get('probable_cause', '')[:70]}"
            body = (f"{verdict.get('summary','')}\n\nProbable cause: {verdict.get('probable_cause','')}\nConfidence: {verdict.get('confidence')}  Needs human: {verdict.get('needs_human')}\n\nEvidence:\n"
                    + "\n".join(f"  - {e}" for e in verdict.get("evidence") or []) + "\n")
            if verdict.get("suggested_action"):
                a = verdict["suggested_action"]
                body += f"\nSuggested fix (not executed): {a.get('host')} {a.get('verb')} {' '.join(a.get('args') or [])}\n  why: {a.get('why')}\n"
            body += f"\nAlerts:\n" + "\n".join(f"  - {x['name']} {x.get('host','')} ({x.get('plane','')}) {self.cfg['keep_public_url']}/alerts/feed?fingerprint={x['fingerprint']}" for x in alerts)
            body += f"\n\nModel: {self.cfg['model']}  Tool calls: {tool_calls}  Duration: {dur:.0f}s\nTranscript: {run_url}\n"
        else:
            subj = f"[triage] FAILED {head['name']} {head.get('host') or ''}"
            body = f"The investigation failed: {resp.get('error')}\nTranscript: {run_url}\n"
        send_mail(self.cfg, subj, body)
        self.log_audit(kind="run", id=rid, status=status, alerts=[a["name"] for a in alerts], duration_s=round(dur), tool_calls=tool_calls)

    # ── SSH custody ─────────────────────────────────────────────────────
    def ssh(self, host: str, verb: str, args: list[str], timeout: int = 90) -> dict:
        tgt = self.policy.ssh_target(host)
        if not tgt:
            raise HTTPException(400, f"unknown host {host!r}")
        for w in [verb, *args]:
            if not WORD.match(w):
                raise HTTPException(400, f"bad argument {w!r}")
        if len(args) > 8:
            raise HTTPException(400, "too many arguments")
        cmd = ["ssh", "-i", self.cfg["ssh_key"], "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "IdentitiesOnly=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.cfg['known_hosts']}", "-n",
               f"gonzalo@{tgt[1]}", verb, *args]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            res = {"host": tgt[0], "verb": verb, "args": args, "exit": p.returncode, "stdout": p.stdout[-60000:], "stderr": p.stderr[-4000:]}
        except subprocess.TimeoutExpired:
            res = {"host": tgt[0], "verb": verb, "args": args, "exit": 124, "stdout": "", "stderr": f"timeout after {timeout}s"}
        M_EXEC.labels(tgt[0], verb, "ok" if res["exit"] == 0 else "error").inc()
        self.log_audit(kind="exec", host=tgt[0], verb=verb, args=args, exit=res["exit"])
        return res


# ── HTTP API ────────────────────────────────────────────────────────────────
relay = Relay(CFG)
app = FastAPI(title="cn-alerts triage relay", docs_url=None, redoc_url=None)


def check_secret(x_triage_secret: str | None, authorization: str | None) -> None:
    given = x_triage_secret or (authorization or "").removeprefix("Bearer ").strip()
    if not CFG["secret"] or not hmac.compare_digest(given, CFG["secret"]):
        raise HTTPException(401, "missing or wrong X-Triage-Secret")


@app.on_event("startup")
def _start_worker() -> None:
    if CFG["worker"]:
        threading.Thread(target=relay.worker_loop, name="worker", daemon=True).start()


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True, "queue": relay.state.queue_depth(), "model": CFG["model"], "write_enabled": CFG["write_enabled"]}


@app.get("/metrics")
def metrics() -> Response:
    extra = b""
    if CFG["textfile_dir"].is_dir():
        for p in sorted(CFG["textfile_dir"].glob("*.prom")):
            try:
                extra += p.read_bytes()
            except OSError:
                pass
    # Keep's own metrics (alerts/incidents/workflow executions) need a noc key;
    # proxying them here lets the VPS plane scrape one unauthenticated target.
    if CFG["keep_key_read"]:
        try:
            r = httpx.get(f"{CFG['keep_url']}/metrics", headers={"x-api-key": CFG["keep_key_read"]}, timeout=5)
            if r.status_code == 200:
                extra += b"\n" + r.content
        except Exception:  # noqa: BLE001
            pass
    return Response(generate_latest() + extra, media_type=CONTENT_TYPE_LATEST)


@app.post("/keep", status_code=202)
async def from_keep(req: Request, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    body = await req.json()
    return relay.ingest(Relay.normalize_keep(body))


@app.post("/alertmanager", status_code=202)
async def from_alertmanager(req: Request, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    body = await req.json()
    return {"results": [relay.ingest(a) for a in Relay.normalize_alertmanager(body)]}


@app.post("/keep/alerts")
async def keep_alerts(req: Request, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    body = await req.json()
    return {"alerts": relay.keep.firing(str(body.get("filter") or ""))}


@app.post("/exec")
async def exec_verb(req: Request, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    body = await req.json()
    verb = str(body.get("verb", ""))
    if verb not in relay.policy.read_verbs:
        raise HTTPException(403, f"verb {verb!r} is not a read verb")
    return relay.ssh(str(body.get("host", "")), verb, [str(a) for a in body.get("args") or []])


@app.get("/runs/{rid}")
def get_run(rid: str, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None), x_authentik_username: str | None = Header(None)) -> Response:
    if not x_authentik_username:
        check_secret(x_triage_secret, authorization)
    if not re.match(r"^[0-9TZ]+-[0-9a-f]{6}$", rid):
        raise HTTPException(400, "bad run id")
    p = relay.runs_dir / f"{rid}.json"
    if not p.exists():
        raise HTTPException(404, "no such run")
    return Response(p.read_bytes(), media_type="application/json")


@app.get("/state")
def get_state(x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    return {"queue": [{"name": a["name"], "host": a.get("host"), "plane": a.get("plane")} for a in relay.state.all_queued()],
            "deferred": relay.state.q("SELECT fingerprint, first_at, next_check_at FROM deferred"),
            "runs": relay.state.q("SELECT id, kind, status, started_at, finished_at FROM runs ORDER BY started_at DESC LIMIT 20"),
            "watchdog": relay.state.watchdog_rows(), "write_enabled": CFG["write_enabled"]}


# ── phase 3: proposals and approvals (refused while TRIAGE_WRITE_ENABLED=false) ──
@app.post("/proposals", status_code=201)
async def propose(req: Request, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    if not CFG["write_enabled"]:
        raise HTTPException(403, "remediation is disabled (TRIAGE_WRITE_ENABLED=false)")
    b = await req.json()
    name, verb, host = str(b.get("name", "")), str(b.get("verb", "")), str(b.get("host", ""))
    args = [str(a) for a in b.get("args") or []]
    allowed = relay.policy.allowed_write_verbs(name)
    if verb not in allowed:
        raise HTTPException(403, f"verb {verb!r} is not approved for {name!r} (allowed: {sorted(allowed)})")
    if not relay.policy.ssh_target(host):
        raise HTTPException(400, f"unknown host {host!r}")
    token = uuid.uuid4().hex
    relay.state.proposal_add({"token": token, "run_id": b.get("run_id"), "fingerprint": str(b.get("fingerprint", "")), "name": name,
                              "host": host, "verb": verb, "args": args, "reason": str(b.get("reason", ""))[:1000], "expires_at": now() + 2 * 3600})
    relay.keep.enrich(str(b.get("fingerprint", "")), {"remediation_status": "proposed", "remediation_proposal": f"{host} {verb} {' '.join(args)}: {b.get('reason','')}", "remediation_token": token})
    send_mail(CFG, f"[triage] fix proposed: {name} → {host} {verb}", f"{b.get('reason','')}\n\nApprove from the alert in Keep (workflow triage-approve) within 2 hours.\nToken: {token}\n")
    relay.log_audit(kind="proposal", token=token, name=name, host=host, verb=verb, args=args)
    return {"token": token}


@app.post("/approve/{token}")
def approve(token: str, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    if not CFG["write_enabled"]:
        raise HTTPException(403, "remediation is disabled")
    p = relay.state.proposal_get(token)
    if not p or p["status"] != "proposed":
        raise HTTPException(404, "no open proposal with that token")
    if now() > p["expires_at"]:
        relay.state.proposal_close(token, "expired", ""); raise HTTPException(410, "proposal expired")
    if relay.keep.status(p["fingerprint"]) == "resolved":
        relay.state.proposal_close(token, "stale", "alert resolved before approval"); raise HTTPException(409, "alert already resolved")
    if p["verb"] not in relay.policy.write_verbs:
        raise HTTPException(403, "not a write verb")
    res = relay.ssh(p["host"], p["verb"], p["args"], timeout=600)
    status = "executed" if res["exit"] == 0 else "failed"
    relay.state.proposal_close(token, status, res["stdout"][-2000:] + res["stderr"][-1000:])
    relay.keep.enrich(p["fingerprint"], {"remediation_status": status, "remediation_result": (res["stdout"] + res["stderr"])[-1500:], "remediation_at": iso()})
    send_mail(CFG, f"[triage] fix {status}: {p['name']} → {p['host']} {p['verb']}", (res["stdout"] + "\n" + res["stderr"])[-3000:])
    relay.log_audit(kind="approve", token=token, status=status, exit=res["exit"])
    return {"status": status, "exit": res["exit"]}


@app.post("/reject/{token}")
def reject(token: str, x_triage_secret: str | None = Header(None), authorization: str | None = Header(None)) -> dict:
    check_secret(x_triage_secret, authorization)
    p = relay.state.proposal_get(token)
    if not p or p["status"] != "proposed":
        raise HTTPException(404, "no open proposal with that token")
    relay.state.proposal_close(token, "rejected", "")
    relay.keep.enrich(p["fingerprint"], {"remediation_status": "rejected", "remediation_at": iso()})
    relay.log_audit(kind="reject", token=token)
    return {"status": "rejected"}
