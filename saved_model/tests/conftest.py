# -*- coding: utf-8 -*-
"""إعداد مشترك: قاعدة بيانات بالذاكرة لكل اختبار، وبدون حد طلبات، وملفات مؤقتة بدل ملفات المشروع."""
import os
import sys
import tempfile

TMP = tempfile.mkdtemp(prefix="fog-tests-")
os.environ.update({
    "FOG_DATABASE_URL": "sqlite://",
    "FOG_RATE_LIMIT": "0",
    "FOG_THREAT_INTEL_DIR": os.path.join(TMP, "intel"),
    "FOG_BASELINE_PATH": os.path.join(TMP, "baseline.pkl"),
    "FOG_API_KEY": "",
    "FOG_REQUIRE_AUTH": "",
    "GUARD_SECRETS": "",
    "PYTHONIOENCODING": "utf-8",
})
os.makedirs(os.environ["FOG_THREAT_INTEL_DIR"], exist_ok=True)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, os.path.join(ROOT, "phishing_layer")]

import pytest  # noqa: E402

import storage  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_store(tmp_path):
    store = storage.Store("sqlite://", alert_log=str(tmp_path / "alerts.jsonl"))
    storage.set_store(store)
    yield store
    storage.set_store(None)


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
