# -*- coding: utf-8 -*-
"""إسكات قاعدة Suricata: لجهاز واحد ولمدة محدودة، بس admin بـ MFA، والخطيرة تحتاج تأكيد."""
import time

import pytest
from fastapi.testclient import TestClient

import api
import notifier
import signatures
from conftest import DNS_CONNECTION, mfa_token

client = TestClient(api.app)
ANYDESK, MALWARE = "ET REMOTE_ACCESS Anydesk Domain", "ET MALWARE Test C2"


@pytest.fixture(autouse=True)
def fresh_evidence(monkeypatch):
    monkeypatch.setattr(api, "SIGNATURES", signatures.SignatureEvidence())


def fire(ip="10.42.0.49", signature=ANYDESK, severity=2, **kw):
    return client.post("/signatures/batch", json={"alerts": [
        {"ts": time.time(), "src_ip": ip, "dst_ip": "9.9.9.9", "signature": signature, "severity": severity}]}, **kw).json()


def connect(ip="10.42.0.49"):
    return client.post("/predict", json={**DNS_CONNECTION, "src_ip": ip, "dst_ip": "142.250.1.1", "ts": time.time()}).json()


def test_mute_silences_rule_and_its_connections_on_that_device_only(fresh_store):
    alert_id = fire()["results"][0]["alert_id"]
    assert connect()["prediction"] == "signature_match"
    mute = client.post("/mutes", json={"alert_id": alert_id}).json()
    assert mute["entity"] == "10.42.0.49" and mute["days"] == 30
    assert connect()["signature"] is None  # الدليل المحفوظ قبل الإسكات هم ما ينحسب
    assert fire() == {"count": 1, "recorded": 0, "muted": 1, "results": []}
    assert fire(signature=MALWARE)["recorded"] == 1 and connect()["prediction"] == "signature_match"
    assert fire(ip="10.42.0.50")["recorded"] == 1 and connect("10.42.0.50")["prediction"] == "signature_match"
    assert client.get("/mutes").json()[0]["hits"] == 1


def test_mute_from_related_connection_uses_the_signature_device(fresh_store):
    fire()
    linked = connect()["alert_id"]
    mute = client.post("/mutes", json={"alert_id": linked}).json()
    assert (mute["entity"], mute["signature"]) == ("10.42.0.49", ANYDESK)


def test_dangerous_rules_need_confirmation(fresh_store):
    assert not signatures.dangerous_to_mute(ANYDESK, "medium")
    for name, severity in ((MALWARE, "medium"), (ANYDESK, "high"), ("UNKNOWN family", "medium")):
        assert signatures.dangerous_to_mute(name, severity)
    alert_id = fire(signature=MALWARE, severity=1)["results"][0]["alert_id"]
    assert client.post("/mutes", json={"alert_id": alert_id}).status_code == 409
    assert fire(signature=MALWARE, severity=1)["recorded"] == 1  # بعدها تنبّه
    assert client.post("/mutes", json={"alert_id": alert_id, "confirm": True}).status_code == 200
    assert notifier.SENT[-1]["event"] == "signature_muted" and notifier.SENT[-1]["detail"]["dangerous"]


def test_mute_expires_and_can_be_cancelled(fresh_store):
    fresh_store.mute_signature("10.42.0.49", ANYDESK, "boss", days=-1)
    assert fire()["recorded"] == 1
    first = fresh_store.mute_signature("10.42.0.49", ANYDESK, "boss", days=1)
    assert fresh_store.mute_signature("10.42.0.49", ANYDESK, "boss", days=30) == first  # تمديد مو تكرار
    assert fire()["recorded"] == 0
    assert client.post(f"/mutes/{first}/cancel", json={}).status_code == 200
    assert fire()["recorded"] == 1 and client.get("/mutes").json() == []
    assert client.post(f"/mutes/{first}/cancel", json={}).status_code == 404


def test_only_admin_with_mfa_can_mute(secure, fresh_store):
    analyst = {"X-API-Key": fresh_store.add_user("collector", "analyst")}
    no_mfa = {"X-API-Key": fresh_store.add_user("boss", "admin")}
    alert_id = fire(headers=analyst)["results"][0]["alert_id"]
    for headers in (analyst, no_mfa):
        assert client.post("/mutes", json={"alert_id": alert_id}, headers=headers).status_code == 403
    admin = mfa_token(client, fresh_store, "root")
    assert client.post("/mutes", json={"alert_id": alert_id}, headers=admin).status_code == 200
    assert client.post("/mutes/1/cancel", json={}, headers=analyst).status_code == 403


def test_only_signature_alerts_and_no_training_sample(fresh_store):
    other = fresh_store.record_alert("network", "flood", "high", "10.0.0.5", {})["alert_id"]
    assert client.post("/mutes", json={"alert_id": other}).status_code == 400
    assert client.post("/mutes", json={"alert_id": 999}).status_code == 404
    fire()
    linked = connect()["alert_id"]
    r = client.post(f"/alerts/{linked}/feedback", json={"label": "false_positive"}).json()
    assert r["status"] == "recorded" and fresh_store.list_labels("pending") == []
