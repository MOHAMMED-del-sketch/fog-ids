# -*- coding: utf-8 -*-
"""الحوادث، ECS، التشفير، سلسلة التدقيق، مدة الاحتفاظ، والموافقة بأربع عيون ضد تسميم التدريب."""
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

import api
import fog_crypto
import phishing_api
import storage
from conftest import DNS_CONNECTION, mfa_token

client = TestClient(api.app)
phish = TestClient(phishing_api.app)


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


def test_incident_does_not_grow_forever(fresh_store):
    """إنذار كل دقيقة كان يخلي الحادثة مفتوحة للأبد. بعد 6 ساعات تنفتح وحدة جديدة."""
    t = 2_000_000.0
    first = fresh_store.record_alert("network", "xss", "medium", "10.42.0.229", {}, ts=t,
                                     domain="b.example.com")["incident_id"]
    ids = {fresh_store.record_alert("network", "injection", "medium", "10.42.0.229", {}, ts=t + m * 60,
                                    domain="a.example.com" if m % 20 else None)["incident_id"]
           for m in range(10, 7 * 60, 10)}
    assert len(ids | {first}) == 2
    b = fresh_store.incident_breakdown([first])[first]
    assert b["kinds"][0]["value"] == "injection" and {"value": "xss", "count": 1} in b["kinds"]
    assert {d["value"] for d in b["domains"]} == {"a.example.com", "b.example.com"}


def test_close_incidents_command(fresh_store, monkeypatch, capsys):
    import manage
    monkeypatch.setattr(manage, "guard", lambda command: None)  # بدون إشعار
    fresh_store.record_alert("network", "injection", "medium", "10.0.0.1", {})
    fresh_store.record_alert("llm", "jailbreak", "high", "ali", {})
    manage.main(["close-incidents", "network"])
    assert "closed 1" in capsys.readouterr().out
    assert [i["source"] for i in fresh_store.list_incidents(status="open")] == ["llm"]
    with pytest.raises(SystemExit):
        manage.main(["close-incidents", "bogus"])


def test_closed_incident_is_not_reused(fresh_store):
    first = fresh_store.record_alert("llm", "jailbreak", "high", "ali", {}, ts=100.0)
    fresh_store.set_incident_status(first["incident_id"], "closed")
    assert fresh_store.record_alert("llm", "jailbreak", "high", "ali", {}, ts=101.0)["incident_id"] != first["incident_id"]


def test_ecs_line_for_siem_has_no_sensitive_text(fresh_store):
    fresh_store.record_alert("network", "c2", "high", "192.168.1.7", {"dst_ip": "203.0.113.9", "connection": {"x": 1}},
                             ts=1_700_000_000.0)
    fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": "SECRET BODY", "probability": 0.9})
    with open(fresh_store.alert_log, encoding="utf-8") as f:
        net, mail = map(json.loads, f.readlines())
    assert net["@timestamp"].startswith("2023-11-14") and net["destination"]["ip"] == "203.0.113.9"
    assert net["event"]["severity"] == 75 and "connection" not in net["fog"]
    assert "SECRET BODY" not in json.dumps(mail) and mail["fog"]["probability"] == 0.9


# ========== التشفير ==========
def test_sensitive_fields_are_encrypted_at_rest(fresh_store):
    fresh_store.record_alert("phishing", "phishing", "high", "x@y.z", {"body": "رمز البطاقة 1234"})
    fresh_store.add_report("u", "subj", "private body", "phishing")
    with fresh_store.engine.connect() as c:
        detail = c.execute(text("SELECT detail FROM alerts")).scalar()
        body = c.execute(text("SELECT body FROM phishing_reports")).scalar()
    assert detail.startswith("enc1:") and "1234" not in detail and body.startswith("enc1:")
    assert fresh_store.list_alerts()[0]["detail"]["body"] == "رمز البطاقة 1234"


def test_tampered_ciphertext_fails():
    value = fog_crypto.encrypt("hello")
    raw = bytearray(fog_crypto.base64.b64decode(value[5:]))
    raw[-1] ^= 1
    with pytest.raises(Exception):
        fog_crypto.decrypt("enc1:" + fog_crypto.base64.b64encode(bytes(raw)).decode())


def test_totp_rfc6238_vector():
    secret = fog_crypto.base64.b32encode(b"12345678901234567890").decode()
    assert fog_crypto.totp(secret, at=59, digits=8) == "94287082"


# ========== سجل التدقيق ==========
def test_audit_chain_detects_tampering(fresh_store):
    for i in range(5):
        fresh_store.audit("u", "analyst", "POST", f"/p{i}", 200, "1.2.3.4", 1.0)
    assert fresh_store.verify_audit()["ok"]
    with pytest.raises(Exception):  # قاعدة البيانات نفسها ترفض التعديل
        with fresh_store.engine.begin() as c:
            c.execute(text("UPDATE audit_log SET status = 500 WHERE id = 3"))
    with pytest.raises(Exception):
        with fresh_store.engine.begin() as c:
            c.execute(text("DELETE FROM audit_log WHERE id = 2"))
    # مهاجم عنده صلاحيات كاملة يشيل الحماية ويعدل: السلسلة تكشفه
    with fresh_store.engine.begin() as c:
        c.execute(text("DROP TRIGGER audit_no_update"))
        c.execute(text("UPDATE audit_log SET user = 'someone-else' WHERE id = 3"))
    assert fresh_store.verify_audit() == {"ok": False, "broken_at_id": 3, "checked": 3}


def test_audit_export_line(fresh_store):
    fresh_store.audit("ali", "analyst", "POST", "/scan", 200, "10.0.0.1", 3.0)
    with open(fresh_store.audit_log_path, encoding="utf-8") as f:
        line = json.loads(f.readline())
    assert line["user"]["name"] == "ali" and len(line["fog"]["hash"]) == 64


# ========== مدة الاحتفاظ ==========
def test_purge_redacts_old_content(fresh_store):
    old = time.time() - 100 * 86400
    fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": "old secret", "probability": 0.9}, ts=old)
    fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": "new", "probability": 0.8})
    r = fresh_store.purge(retention_days=90)
    assert r["alerts_redacted"] == 1
    details = {a["detail"].get("body"): a["detail"] for a in fresh_store.list_alerts()}
    assert "old secret" not in details and details[None]["redacted"] and details[None]["probability"] == 0.9


def count_decrypts(monkeypatch):
    import fog_crypto
    calls = []
    real = fog_crypto.decrypt
    monkeypatch.setattr(fog_crypto, "decrypt", lambda blob: calls.append(1) or real(blob))
    return calls


def test_purge_does_not_rescan_redacted_alerts(fresh_store, monkeypatch):
    old = time.time() - 100 * 86400
    for i in range(3):
        fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": f"old {i}"}, ts=old)
    assert fresh_store.purge(retention_days=90)["alerts_redacted"] == 3
    calls = count_decrypts(monkeypatch)
    assert fresh_store.purge(retention_days=90)["alerts_redacted"] == 0
    assert calls == []  # المرة الثانية ما تفك تشفير الإنذارات اللي انفحصت


def test_purge_catches_late_old_alert_and_aging_alerts(fresh_store):
    now = time.time()
    fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": "aging"}, ts=now - 80 * 86400)
    assert fresh_store.purge(retention_days=90, now=now)["alerts_redacted"] == 0
    # إنذار قديم ينكتب بعد التنظيف (إعادة إرسال سجلات قديمة): لازم ينمسح رغم إن وقته قبل العلامة
    fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": "late"}, ts=now - 200 * 86400)
    # بعد 20 يوم: الإنذار اللي كان عمره 80 يوم صار 100، وينمسح هو والمتأخر
    assert fresh_store.purge(retention_days=90, now=now + 20 * 86400)["alerts_redacted"] == 2
    assert all("body" not in a["detail"] for a in fresh_store.list_alerts())


def test_purge_works_in_batches(fresh_store, monkeypatch):
    monkeypatch.setattr(type(fresh_store), "PURGE_BATCH", 2)
    old = time.time() - 100 * 86400
    for i in range(5):
        fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": f"old {i}"}, ts=old)
    assert fresh_store.purge(retention_days=90)["alerts_redacted"] == 5


# ========== أربع عيون ==========
def flagged_alert(store, conn=None):
    return store.record_alert("network", "ddos", "medium", "10.0.0.5", {"connection": conn or dict(DNS_CONNECTION)})


def test_false_positive_needs_a_second_person(secure, fresh_store):
    ids = flagged_alert(fresh_store)
    analyst = fresh_store.add_user("ali", "analyst")
    r = client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"}, headers={"X-API-Key": analyst}).json()
    assert r["status"] == "pending_review" and fresh_store.count_baseline_samples() == {}
    admin = mfa_token(client, fresh_store, "root")
    assert client.post(f"/labels/{r['label_id']}/approve", json={}, headers=admin).status_code == 200
    assert fresh_store.count_baseline_samples() == {"feedback": 1}


def test_cannot_approve_own_proposal(secure, fresh_store):
    ids = flagged_alert(fresh_store)
    admin = mfa_token(client, fresh_store, "root")
    r = client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"}, headers=admin).json()
    assert client.post(f"/labels/{r['label_id']}/approve", json={}, headers=admin).status_code == 403


def test_auto_check_blocks_poisoning_attempt(secure, fresh_store):
    """محاولة تسميم: إنذار جهاز عنده حادثة خطيرة مفتوحة يتعلّم كـ "كاذب"."""
    fresh_store.record_alert("network", "horizontal_scan", "high", "10.0.0.5", {})
    ids = flagged_alert(fresh_store, dict(DNS_CONNECTION, src_ip="10.0.0.5"))
    analyst = fresh_store.add_user("mallory", "analyst")
    r = client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"},
                    headers={"X-API-Key": analyst}).json()
    assert r["auto_check"]["block"] and "open high-severity incident" in r["auto_check"]["reasons"][0]
    admin = mfa_token(client, fresh_store, "root")
    assert client.post(f"/labels/{r['label_id']}/approve", json={}, headers=admin).status_code == 409
    ok = client.post(f"/labels/{r['label_id']}/approve", json={"override": True}, headers=admin).json()
    assert ok["overridden"] is True


def test_phishing_label_through_wrong_service_is_blocked(secure, fresh_store, monkeypatch):
    import management
    # بالإنتاج خدمة الشبكة عملية منفصلة ما محمّل بيها فاحص التصيد؛ بالاختبار الخدمتين بنفس العملية
    monkeypatch.delitem(management.AUTO_CHECKS, "phishing_label")
    ids = fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"subject": "s", "body": "b"})
    analyst = fresh_store.add_user("ali", "analyst")
    r = client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"},
                    headers={"X-API-Key": analyst}).json()
    assert r["auto_check"]["block"]  # خدمة الشبكة ما تعرف تفحص إيميل، فما تقبل


def test_poisoned_phishing_report_is_flagged(secure, fresh_store):
    viewer = fresh_store.add_user("emp", "viewer")
    body = ("Your account is suspended. Verify your password now at http://paypa1-secure.com/login "
            "or your account will be closed within 24 hours.")
    r = phish.post("/report", json={"subject": "Verify account", "body": body, "label": "legit"},
                   headers={"X-API-Key": viewer}).json()
    assert r["status"] == "pending_review" and r["auto_check"]["block"]
    assert fresh_store.list_reports() == []  # ما دخل التدريب
