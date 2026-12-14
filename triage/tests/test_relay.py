import json
import time

import pytest
from fastapi.testclient import TestClient

import app as relay_app
from app import Relay, parse_verdict, relay


def alert(**kw):
    base = {"fingerprint": "fp1", "name": "PrometheusTargetDown", "status": "firing", "severity": "critical", "plane": "kaiser",
            "host": "neptune", "instance": "10.1.1.92:9100", "stack": "cn-outline", "job": "node", "agent": "", "summary": "s",
            "description": "d", "startsAt": "2026-12-11T00:00:00Z", "url": "", "source": "test"}
    base.update(kw)
    return base


# ── policy ──────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("name,expected", [
    ("PrometheusTargetDown", "investigate"), ("SmsPhoneSilent", "none"), ("SmsArchiveDown", "none"),
    ("AgentTokenExpiringSoon", "none"), ("TailnetCertExpiringSoon", "none"), ("GitLabUpdateAvailable", "none"),
    ("GitLabPatchAvailable", "none"), ("GitLabMirrorTokenExpiring", "none"), ("GitLabMirrorPublicOnly", "none"),
    ("PrinterTonerLow", "none"), ("PiUndervoltage", "none"), ("SmartFailingDrive", "none"), ("DiskSpaceLow", "none"),
    ("NeptuneHomeFilling", "none"), ("Watchdog", "none"), ("KeepDown", "none"), ("BlackboxProbeFailed", "investigate"),
    ("CertExpired", "investigate"), ("GitLabDown", "investigate"),
])
def test_policy_names(name, expected):
    assert relay.policy.decide(alert(name=name))[0] == expected


def test_policy_label_override_and_defaults():
    assert relay.policy.decide(alert(name="SmsPhoneSilent", agent="investigate"))[0] == "investigate"
    assert relay.policy.decide(alert(agent="none"))[0] == "none"
    assert relay.policy.decide(alert(severity="info"))[0] == "none"
    assert relay.policy.decide(alert(plane="cluster"))[0] == "none"
    assert relay.policy.decide(alert(severity="warning"))[0] == "investigate"


def test_cooldown_and_correlate_and_hosts():
    assert relay.policy.cooldown_hours("BlackboxProbeFailed") == 2
    assert relay.policy.cooldown_hours("Whatever") == 6
    assert relay.policy.correlate_key("RaidnasUnreachable")[0] == "raidnas"
    assert relay.policy.correlate_key("Other") is None
    assert relay.policy.ssh_target("neptune") == ("neptune", "neptune.lan")
    assert relay.policy.ssh_target("llmrouter") == ("kaiser", "kaiser.lan")      # sidecar node → host
    assert relay.policy.ssh_target("nvr.ts.gn.al") == ("cerberus", "cerberus.lan")
    assert relay.policy.ssh_target("raidnas") is None
    assert "probe" in relay.policy.read_verbs and "recreate" in relay.policy.write_verbs
    assert relay.policy.allowed_write_verbs("Anything") == set()                  # phase 3 map is empty


# ── intake semantics ────────────────────────────────────────────────────────
def test_ingest_idempotent_queue_and_resolve():
    a = alert(fingerprint="fp-idem")
    assert relay.ingest(dict(a))["result"] == "queued"
    assert relay.ingest(dict(a))["result"] == "duplicate"
    assert relay.state.queue_depth() >= 1
    r = relay.ingest(dict(a, status="resolved"))
    assert r["result"] == "resolved"
    assert all(q["fingerprint"] != "fp-idem" for q in relay.state.all_queued())


def test_ingest_policy_none_and_watchdog():
    assert relay.ingest(alert(fingerprint="fp-sms", name="SmsPhoneSilent"))["result"] == "none"
    assert relay.ingest(alert(fingerprint="fp-wd", name="Watchdog", plane="vps"))["result"] == "watchdog"
    assert "vps" in relay.state.watchdog_rows()


def test_watchdog_seen_keeps_max_and_keep_poll_parses():
    relay.state.watchdog_seen("kaiser", 1000.0)
    relay.state.watchdog_seen("kaiser", 500.0)
    assert relay.state.watchdog_rows()["kaiser"][0] == 1000.0
    import app as m
    orig = m.Keep.firing
    m.Keep.firing = lambda self, flt="": [{"name": "Watchdog", "plane": "vps", "lastReceived": "2026-12-12T00:14:22.294Z"}, {"name": "Other", "plane": "vps", "lastReceived": "x"}]
    try:
        t = relay.keep.watchdog_times()
    finally:
        m.Keep.firing = orig
    assert list(t) == ["vps"] and int(t["vps"]) == 1797034462


def test_storm_counter_and_cooldown():
    for i in range(3):
        relay.ingest(alert(fingerprint=f"fp-storm-{i}", name=f"X{i}"))
    assert relay.state.storm_count(600) >= 3
    relay.state.set_cooldown("fp-cd", 1)
    assert relay.state.in_cooldown("fp-cd") is not None
    assert relay.state.in_cooldown("fp-nope") is None


def test_normalize_alertmanager():
    payload = {"commonLabels": {"plane": "vps"}, "alerts": [{"status": "firing", "fingerprint": "abc", "labels": {"alertname": "LLMRouterDown", "severity": "critical", "host": "llmrouter"},
               "annotations": {"summary": "x", "description": "y"}, "startsAt": "t", "generatorURL": "u"}]}
    out = Relay.normalize_alertmanager(payload)
    assert out[0]["name"] == "LLMRouterDown" and out[0]["plane"] == "vps" and out[0]["source"] == "alertmanager"


def test_normalize_keep_drops_none_strings():
    n = Relay.normalize_keep({"fingerprint": "f", "name": "A", "status": "FIRING", "plane": "None", "agent": None})
    assert n["plane"] == "" and n["agent"] == "" and n["status"] == "firing"


def test_normalize_keep_parses_rendered_labels():
    body = {"fingerprint": "dcb6", "name": "Watchdog", "status": "firing", "severity": "info", "description": "d",
            "lastReceived": "2026-12-12T00:14:22.294Z", "startsAt": "None",
            "labels": "{'agent': 'none', 'alertname': 'Watchdog', 'plane': 'kaiser', 'severity': 'info', 'site': 'kaiser'}",
            "annotations": "{'summary': 'kaiser plane heartbeat (always firing)'}", "url": "None"}
    n = Relay.normalize_keep(body)
    assert n["plane"] == "kaiser" and n["agent"] == "none" and n["host"] == "" and n["summary"].startswith("kaiser plane")
    assert n["startsAt"] == "2026-12-12T00:14:22.294Z" and n["url"] == ""
    j = Relay.normalize_keep({**body, "labels": '{"host": "neptune", "stack": "cn-outline"}'})
    assert j["host"] == "neptune" and j["stack"] == "cn-outline"


# ── verdict parsing ─────────────────────────────────────────────────────────
def test_parse_verdict_fenced_and_plain():
    v = parse_verdict({"analysis": "```json\n{\"summary\": \"ok\", \"probable_cause\": \"c\", \"evidence\": [\"e\"], \"suggested_action\": null, \"confidence\": 0.8, \"needs_human\": false}\n```"})
    assert v["probable_cause"] == "c" and v["needs_human"] is False
    v = parse_verdict({"analysis": "I could not determine anything."})
    assert v["needs_human"] is True and v.get("_unstructured")


def test_chat_body_has_no_response_format_and_contract_in_system():
    from app import Holmes
    b = Holmes.build_body("ask", "sys", "qwen4-minerva")
    assert "response_format" not in b and b["model"] == "qwen4-minerva"
    assert "Output contract" in relay.system_prompt and '"needs_human": boolean' in relay.system_prompt


def test_parse_verdict_prefers_last_json_block():
    text = "I checked things.\n```json\n{\"summary\": \"draft\"}\n```\nmore\n```json\n{\"summary\": \"final\", \"probable_cause\": \"x\", \"evidence\": [], \"suggested_action\": null, \"confidence\": 0.5, \"needs_human\": true}\n```"
    assert parse_verdict({"analysis": text})["summary"] == "final"


def test_build_ask_mentions_ssh_host():
    ask = relay.build_ask([alert(host="docs")], "alert")
    assert "Target host for SSH tools: kaiser" in ask


# ── HTTP surface ────────────────────────────────────────────────────────────
client = TestClient(relay_app.app)


def test_http_auth_and_endpoints():
    assert client.post("/keep", json=alert(fingerprint="fp-http")).status_code == 401
    r = client.post("/keep", json=alert(fingerprint="fp-http"), headers={"X-Triage-Secret": "s3cret"})
    assert r.status_code == 202 and r.json()["result"] == "queued"
    assert client.get("/healthz").json()["ok"] is True
    assert b"triage_queue_depth" in client.get("/metrics").content
    r = client.post("/exec", json={"host": "neptune", "verb": "recreate", "args": ["x"]}, headers={"X-Triage-Secret": "s3cret"})
    assert r.status_code == 403                                      # write verb never through /exec
    r = client.post("/exec", json={"host": "nowhere", "verb": "probe"}, headers={"X-Triage-Secret": "s3cret"})
    assert r.status_code == 400                                      # unknown host
    r = client.post("/exec", json={"host": "kaiser", "verb": "probe", "args": ["a;b"]}, headers={"X-Triage-Secret": "s3cret"})
    assert r.status_code == 400                                      # shell metacharacters
    r = client.post("/proposals", json={"name": "X", "verb": "recreate", "host": "kaiser"}, headers={"X-Triage-Secret": "s3cret"})
    assert r.status_code == 403                                      # phase 3 disabled
    assert client.get("/runs/not-a-run-id", headers={"X-Triage-Secret": "s3cret"}).status_code == 400
