# -*- coding: utf-8 -*-
"""شرح الإنذارات بالعربي (ui/explain.js): كل نوع إله سبب مبني على الـ JSON الفعلي، ويقول الحقيقة عن قوة الدليل."""
import json
import os
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

import api
import host_monitor
import waf
from conftest import DNS_CONNECTION

NODE = shutil.which("node")
SCRIPT = os.path.join(os.path.dirname(api.__file__), "ui", "explain.js")
needs_node = pytest.mark.skipif(NODE is None, reason="node is not installed")
client = TestClient(api.app)


def explain(*alerts):
    code = ("const {explainAlert}=require(process.argv[1]);"
            "console.log(JSON.stringify(JSON.parse(require('fs').readFileSync(0,'utf8')).map(explainAlert)))")
    run = subprocess.run([NODE, "-e", code, SCRIPT], input=json.dumps(alerts), capture_output=True, text=True,
                         encoding="utf-8", timeout=30)
    assert run.returncode == 0, run.stderr
    results = json.loads(run.stdout)
    for r in results:
        text = json.dumps(r, ensure_ascii=False)
        assert r["what"] and r["why"] and "undefined" not in text and "NaN" not in text and "null" not in text, r
    return results


def alert(source, kind, detail, entity="10.42.0.49"):
    return {"source": source, "kind": kind, "detail": detail, "entity": entity}


@needs_node
def test_related_signature_is_called_indirect(fresh_store):
    """اتصال عادي انعلّم بس لأن جهازه طلع عليه توقيع قبل شوية: الشرح لازم يقول دليل غير مباشر."""
    conn = {**DNS_CONNECTION, "src_ip": "10.42.0.49", "dst_ip": "142.250.1.1", "ts": 1000.0}
    client.post("/signatures/batch", json={"alerts": [{"ts": 940.0, "src_ip": "10.42.0.49", "dst_ip": "9.9.9.9",
                "signature": "ET REMOTE_ACCESS Anydesk Domain", "signature_id": 2060512, "severity": 2}]})
    client.post("/predict", json=conn)
    by_kind = {a["kind"]: a for a in fresh_store.list_alerts()}
    linked, direct = explain({**by_kind["signature_match"], "entity": "10.42.0.49"},
                             {**next(a for k, a in by_kind.items() if k.startswith("signature:")), "entity": "10.42.0.49"})
    assert linked["strength"] == "medium" and any("غير مباشر" in t for t in linked["doubt"])
    assert any("Anydesk" in t and "60 ثانية" in t for t in linked["why"])
    assert any("2060512" in t for t in direct["why"]) and not any("غير مباشر" in t for t in direct["doubt"])


@needs_node
def test_every_kind_has_an_explanation():
    behaviors = [{"behavior": "horizontal_scan", "distinct_hosts": 42, "no_reply": 0.9},
                 {"behavior": "vertical_scan", "distinct_ports": 35, "target": "10.0.0.1"},
                 {"behavior": "flood", "connections": 600, "target": "10.0.0.1"},
                 {"behavior": "slow_scan", "unanswered_hosts_24h": 100},
                 {"behavior": "persistent_failed_connections", "attempts": 20, "target": "10.0.0.1:80"}]
    alerts = [alert("network", b["behavior"], {"dst_ip": "10.0.0.1", "dst_port": 80, "behavior": b}) for b in behaviors]
    alerts += [alert("waf", kind, {"method": "GET", "path": "/x", "query": "q=1", "mode": "strict"})
               for kind in [*waf.RULES, "recon", "scanner", "header_injection", "ml_detected"]]
    alerts += [
        alert("network", "threat_intel_match", {"dst_ip": "6.6.6.6", "dst_port": 443, "threat_intel": ["6.6.6.6"]}),
        alert("network", "malicious_site", {"domain": "evil.test", "reasons": ["بقائمة المواقع الخبيثة (evil.test)"]}),
        alert("api", "brute_force_auth", {"path": "/auth/token", "failed_attempts": 5, "window_seconds": 60}),
        alert("api", "brute_force_keys", {"path": "/x", "distinct_bad_keys": 10, "window_seconds": 60}),
        alert("api", "recon_api_docs", {"path": "/docs", "user_agent": "curl/8"}),
        alert("waf", "ml_suspicious", {"method": "GET", "path": "/x", "ml_probability": 0.6, "mode": "strict"}),
        alert("phishing", "phishing", {"subject": "s", "probability": 0.97, "indicators": ["spf_fail", "punycode_link"]}),
        alert("llm", "jailbreak", {"message": "hi"}), alert("llm", "output_protected_secret_leaked", {"message": "hi"}),
    ]
    results = explain(*alerts)
    assert not any("ماكو شرح جاهز" in t or "النوع: " in t for r in results for t in r["why"])
    assert "42" in results[0]["why"][0] and results[0]["strength"] == "strong"


@needs_node
def test_model_guess_is_weak_and_unknown_is_honest():
    guess, agree, unknown, empty = explain(
        alert("network", "ddos", {"dst_ip": "1.1.1.1", "dst_port": 443, "attack_probability": 0.91,
                                  "baseline": {"anomalous": False, "score": 0.1}}),
        alert("network", "ddos", {"dst_ip": "1.1.1.1", "dst_port": 443, "attack_probability": 0.91,
                                  "baseline": {"anomalous": True, "score": 0.9}}),
        alert("new_source", "new_kind", {}), alert("network", "horizontal_scan", None))
    assert guess["strength"] == "weak" and "91.0%" in guess["why"][0]
    assert agree["strength"] == "medium"
    assert unknown["strengthText"] == "غير محدد" and "ماكو شرح" in unknown["why"][0]
    assert empty["what"]


def test_page_loads_explanation_and_limits_match_detector():
    html = client.get("/soc").text
    assert html.index("/static/explain.js") < html.index("/static/soc.js")
    text = client.get("/static/explain.js").text
    assert "innerHTML" not in text
    for limit in (host_monitor.FANOUT_HOSTS, host_monitor.FLOOD_CONNECTIONS, host_monitor.SLOW_SCAN_HOSTS,
                  host_monitor.RETRY_ATTEMPTS):
        assert f"(الحد {limit})" in text
