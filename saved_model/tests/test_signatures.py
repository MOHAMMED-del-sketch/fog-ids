# -*- coding: utf-8 -*-
"""طبقة التوقيعات (Suricata): قراءة eve.json، تسجيل الإنذار بحادثة الشبكة، والدليل للاتصالات اللي بعده."""
import json
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

import api
import signatures
import suricata_collector
from conftest import DNS_CONNECTION

client = TestClient(api.app)

EVE_ALERT = {
    "timestamp": "2026-11-29T10:15:02.123456+0300", "event_type": "alert", "src_ip": "10.9.0.5", "src_port": 51515,
    "dest_ip": "10.9.0.20", "dest_port": 445, "proto": "TCP",
    "alert": {"action": "allowed", "signature_id": 2024218, "severity": 1, "category": "Attempted Administrator",
              "signature": "ET EXPLOIT Possible ETERNALBLUE Probe MS17-010"},
}


@pytest.fixture(autouse=True)
def fresh_evidence(monkeypatch):
    monkeypatch.setattr(api, "SIGNATURES", signatures.SignatureEvidence())


def test_parse_eve_alert_and_ignore_other_events():
    a = signatures.parse_eve(json.dumps(EVE_ALERT))
    assert a["src_ip"] == "10.9.0.5" and a["dst_port"] == 445 and a["severity"] == 1 and a["proto"] == "tcp"
    expected = datetime(2026, 11, 29, 7, 15, 2, 123456, tzinfo=timezone.utc).timestamp()  # 10:15 +0300 = 07:15 UTC
    assert a["ts"] == pytest.approx(expected)  # +0300 بدون : (صيغة Suricata)
    assert signatures.parse_eve('{"event_type": "flow", "src_ip": "1.2.3.4"}') is None
    assert signatures.parse_eve("not json") is None
    assert signatures.parse_eve('{"event_type": "alert", "alert": {}}') is None


def test_alert_is_recorded_as_network_incident(fresh_store):
    alert = signatures.parse_eve(EVE_ALERT)
    r = client.post("/signatures/batch", json={"alerts": [alert]}).json()
    assert r["recorded"] == 1
    incidents = fresh_store.list_incidents()
    assert incidents[0]["entity"] == "10.9.0.5" and incidents[0]["source"] == "network"
    assert incidents[0]["severity"] == "high"
    assert fresh_store.list_alerts(source="network")[0]["kind"].startswith("signature: ET EXPLOIT")


def test_signature_makes_later_connections_high(fresh_store):
    """الموديل يشوف اتصال DNS عادي، بس نفس الجهاز طلع عليه توقيع قبل دقيقة: high."""
    conn = {**DNS_CONNECTION, "src_ip": "10.9.0.5", "dst_ip": "10.9.0.1"}
    before = client.post("/predict", json={**conn, "ts": 1000.0}).json()
    assert before["severity"] == "none"
    client.post("/signatures/batch", json={"alerts": [{**signatures.parse_eve(EVE_ALERT), "ts": 1000.0}]})
    after = client.post("/predict", json={**conn, "ts": 1060.0}).json()
    assert after["severity"] == "high" and after["prediction"] == "signature_match"
    assert after["signature"]["signature"].startswith("ET EXPLOIT")
    expired = client.post("/predict", json={**conn, "ts": 1000.0 + signatures.WINDOW_SECONDS + 1}).json()
    assert expired["severity"] == "none"


def test_low_severity_is_noise_not_evidence(fresh_store):
    low = {**signatures.parse_eve(EVE_ALERT), "severity": 3, "signature": "ET POLICY BitTorrent", "ts": 2000.0}
    r = client.post("/signatures/batch", json={"alerts": [low]}).json()
    assert r["recorded"] == 0 and fresh_store.list_alerts(source="network") == []
    conn = {**DNS_CONNECTION, "src_ip": "10.9.0.5", "ts": 2010.0}
    assert client.post("/predict", json=conn).json()["severity"] == "none"


def test_informational_rule_is_an_alert_but_not_evidence(fresh_store):
    """"ET INFO Suspicious Domain (*.icu)" على الموبايل: إنذار واحد، بس اتصالاته الثانية ما تصير high."""
    info = {**signatures.parse_eve(EVE_ALERT), "severity": 2, "src_ip": "10.42.0.229",
            "signature": "ET INFO Suspicious Domain (*.icu) in TLS SNI", "ts": 3000.0}
    assert client.post("/signatures/batch", json={"alerts": [info]}).json()["recorded"] == 1
    conn = {**DNS_CONNECTION, "src_ip": "10.42.0.229", "dst_ip": "10.42.0.1", "ts": 3010.0}
    assert client.post("/predict", json=conn).json()["severity"] == "none"
    assert signatures.informational("ET POLICY Possible VPN") and not signatures.informational("ET EXPLOIT x")


def test_bad_alerts_are_rejected():
    r = client.post("/signatures/batch", json={"alerts": [{"src_ip": "1.2.3.4", "signature": "x", "severity": 9}]})
    assert r.status_code == 422


def test_collector_reads_eve_file_once(tmp_path):
    eve = tmp_path / "eve.json"
    lines = [json.dumps({"event_type": "stats"}), json.dumps(EVE_ALERT), json.dumps({"event_type": "dns"}),
             json.dumps({**EVE_ALERT, "src_ip": "10.9.0.6"})]
    eve.write_text("\n".join(lines) + "\n", encoding="utf-8")

    class FakeSender:
        sent = []

        def send(self, batch):
            self.sent.extend(batch)
            return {"recorded": len(batch)}

    sender = FakeSender()
    totals = suricata_collector.run(str(eve), sender, once=True)
    assert totals == {"sent": 2, "recorded": 2}
    assert [a["src_ip"] for a in sender.sent] == ["10.9.0.5", "10.9.0.6"]


def test_redis_hits_round_trip():
    fakeredis = pytest.importorskip("fakeredis")
    evidence = signatures.SignatureEvidence(signatures.RedisHits(fakeredis.FakeRedis()))
    evidence.remember({**signatures.parse_eve(EVE_ALERT), "ts": 500.0})
    hit = evidence.match("10.9.0.99", "10.9.0.5", 520.0)  # الهدف هو اللي عليه التوقيع
    assert hit["role"] == "destination" and hit["severity"] == "high"
