# -*- coding: utf-8 -*-
"""إعداد مشترك: قاعدة بيانات بالذاكرة لكل اختبار، بدون حد طلبات، وملفات مؤقتة بدل ملفات المشروع.
وضع التطوير (FOG_DEV_MODE=1) مفعّل للاختبارات اللي ما تختبر الدخول نفسه؛ اختبارات الأمان تطفيه."""
import os
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="fog-tests-")
os.environ.update({
    "FOG_DATABASE_URL": "sqlite://",
    "FOG_RATE_LIMIT": "0",
    "FOG_DEV_MODE": "1",
    "FOG_THREAT_INTEL_DIR": os.path.join(TMP, "intel"),
    "FOG_BASELINE_PATH": os.path.join(TMP, "baseline.pkl"),
    "FOG_SECRETS_DIR": os.path.join(TMP, "secrets"),
    "FOG_BASELINE_REFIT_HOURS": "0",
    "FOG_REVIEW_LOG": os.path.join(TMP, "gray_zone.jsonl"),
    "FOG_ENFORCEMENT_MODE": "strict",
    "FOG_API_KEY": "",
    "FOG_REDIS_URL": "",
    "FOG_DEBERTA": "0",  # الموديل 740 MB ما موجود بالـ CI؛ الطبقة تنختبر ببدائل بـ test_hardening
    "FOG_AUDIT_ANCHOR": "",
    "FOG_ALERT_WEBHOOK": "",
    "FOG_SINGLE_ADMIN_MODE": "",
    "FOG_ENV": "",
    "GUARD_SECRETS": "",
    "PYTHONIOENCODING": "utf-8",
})
os.makedirs(os.environ["FOG_THREAT_INTEL_DIR"], exist_ok=True)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, os.path.join(ROOT, "phishing_layer")]

import pytest  # noqa: E402

import fog_crypto  # noqa: E402
import security  # noqa: E402
import storage  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_store(tmp_path):
    security.flush_audit()  # سطور تدقيق من الاختبار السابق ما تنكتب بقاعدة هذا الاختبار
    # ملف مو ذاكرة: قاعدة الذاكرة تشارك اتصال واحد بين كل الـ threads، فكاتب التدقيق (thread ثاني) يتداخل مع
    # معاملات الطلب ويضيع بياناته. الملف = اتصال لكل thread، مثل السيرفر الحقيقي
    store = storage.Store("sqlite:///" + str(tmp_path / "fog.db").replace("\\", "/"),
                          alert_log=str(tmp_path / "alerts.jsonl"), audit_log_path=str(tmp_path / "audit.jsonl"))
    storage.set_store(store)
    security.FAILURES.memory.clear()
    yield store
    security.flush_audit()
    storage.set_store(None)


@pytest.fixture
def secure(monkeypatch):
    """بدون وضع التطوير: مثل الإنتاج."""
    monkeypatch.setattr(security, "DEV_MODE", False)


def mfa_token(client, store, name, role="admin"):
    """مستخدم بـ MFA مسجل، ويرجع هيدر بتوكن قصير فيه mfa=true (اللي تحتاجه عمليات admin)."""
    key = store.add_user(name, role)
    secret = fog_crypto.new_totp_secret()
    store.set_totp(name, secret)
    r = client.post("/auth/token", json={"code": fog_crypto.totp(secret)}, headers={"X-API-Key": key})
    assert r.status_code == 200, (r.status_code, r.text)
    return {"Authorization": f"Bearer {r.json()['token']}"}


def ollama_available():
    try:
        from ollama_client import embed
        embed(["ping"])
        return True
    except Exception:
        return False


DNS_CONNECTION = {
    "src_port": 50000, "dst_port": 53, "proto": "udp", "service": "dns", "duration": 0.0005,
    "src_bytes": 40, "dst_bytes": 56, "conn_state": "SF", "missed_bytes": 0, "src_pkts": 1, "src_ip_bytes": 68,
    "dst_pkts": 1, "dst_ip_bytes": 84, "dns_query": "example.com", "dns_qclass": 1, "dns_qtype": 1, "dns_rcode": 0,
    "dns_AA": "F", "dns_RD": "T", "dns_RA": "T", "dns_rejected": "F", "ssl_version": "-", "ssl_cipher": "-",
    "ssl_resumed": "-", "ssl_established": "-", "ssl_subject": "-", "ssl_issuer": "-", "http_trans_depth": "-",
    "http_method": "-", "http_uri": "-", "http_version": "-", "http_request_body_len": 0,
    "http_response_body_len": 0, "http_status_code": 0, "http_user_agent": "-", "http_orig_mime_types": "-",
    "http_resp_mime_types": "-", "weird_name": "-", "weird_addl": "-", "weird_notice": "-",
}
