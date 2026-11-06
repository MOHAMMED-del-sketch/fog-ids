# -*- coding: utf-8 -*-
"""تجميع الإنذارات بحوادث، سطور ECS للـ SIEM، ورأي المحلل اللي يرجع للتدريب."""
import json

from fastapi.testclient import TestClient

import api
import storage

client = TestClient(api.app)


def test_alerts_group_into_incidents(fresh_store):
    t = 1_000_000.0
    a = [fresh_store.record_alert("network", "scanning", "medium", "10.0.0.5", {}, ts=t + i) for i in range(3)]
    assert len({x["incident_id"] for x in a}) == 1
    fresh_store.record_alert("network", "flood", "high", "10.0.0.5", {}, ts=t + 10)
    inc = fresh_store.list_incidents()[0]
    assert inc["alert_count"] == 4 and inc["severity"] == "high"
    other = fresh_store.record_alert("network", "scanning", "medium", "10.0.0.9", {}, ts=t + 11)
    later = fresh_store.record_alert("network", "scanning", "medium", "10.0.0.5", {},
                                     ts=t + 11 + storage.INCIDENT_WINDOW_SECONDS + 1)
    assert len({a[0]["incident_id"], other["incident_id"], later["incident_id"]}) == 3


def test_closed_incident_is_not_reused(fresh_store):
    first = fresh_store.record_alert("llm", "jailbreak", "high", "ali", {}, ts=100.0)
    fresh_store.set_incident_status(first["incident_id"], "closed")
    assert fresh_store.record_alert("llm", "jailbreak", "high", "ali", {}, ts=101.0)["incident_id"] != first["incident_id"]


def test_ecs_line_for_siem(fresh_store):
    fresh_store.record_alert("network", "c2", "high", "192.168.1.7", {"dst_ip": "203.0.113.9"}, ts=1_700_000_000.0)
    with open(fresh_store.alert_log, encoding="utf-8") as f:
        event = json.loads(f.readline())
    assert event["@timestamp"].startswith("2023-11-14")
    assert event["event"]["kind"] == "alert" and event["event"]["category"] == ["network"]
    assert event["source"]["ip"] == "192.168.1.7" and event["destination"]["ip"] == "203.0.113.9"
    assert event["event"]["severity"] == 75 and event["rule"]["name"] == "c2"


def test_network_false_positive_feeds_the_baseline(fresh_store):
    key = fresh_store.add_user("ali", "analyst")
    ids = fresh_store.record_alert("network", "ddos", "medium", "10.0.0.5", {"connection": {"proto": "tcp"}})
    r = client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"}, headers={"X-API-Key": key})
    assert r.status_code == 200 and "baseline" in r.json()["learned"]
    assert fresh_store.count_baseline_samples() == {"feedback": 1}
    assert fresh_store.get_alert(ids["alert_id"])["feedback_by"] == "ali"


def test_phishing_feedback_becomes_training_data(fresh_store):
    key = fresh_store.add_user("ali", "analyst")
    ids = fresh_store.record_alert("phishing", "suspicious", "medium", "hr@company.iq",
                                   {"subject": "Payroll", "body": "Your payslip is attached"})
    client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"}, headers={"X-API-Key": key})
    assert [(r["subject"], r["label"]) for r in fresh_store.list_reports()] == [("Payroll", "legit")]


def test_incident_status_and_unknown_ids(fresh_store):
    key = fresh_store.add_user("ali", "analyst")
    ids = fresh_store.record_alert("network", "scanning", "medium", "10.0.0.5", {})
    hdr = {"X-API-Key": key}
    assert client.post(f"/incidents/{ids['incident_id']}/status", json={"status": "investigating"}, headers=hdr).status_code == 200
    assert client.post("/incidents/999/status", json={"status": "closed"}, headers=hdr).status_code == 404
    assert client.post("/alerts/999/feedback", json={"label": "true_positive"}, headers=hdr).status_code == 404
    assert client.post(f"/incidents/{ids['incident_id']}/status", json={"status": "deleted"}, headers=hdr).status_code == 422
