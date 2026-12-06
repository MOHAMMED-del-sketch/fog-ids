# -*- coding: utf-8 -*-
"""كشف الشبكة: الموديل + مراقب السلوك + القوائم الخبيثة + خط الأساس (نافذة متحركة، تجميد وقت الحوادث، حد عينات المحللين)."""
import json
import os
import time

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

import api
import network_baseline
from conftest import DNS_CONNECTION
from network_baseline import Baseline, fuse

client = TestClient(api.app)


def normal_traffic(n=400, seed=0):
    """ترافيك "طبيعي" مصطنع لشبكة صغيرة: DNS و HTTPS باحجام متقاربة."""
    rng = np.random.default_rng(seed)
    rows = []
    for i in range(n):
        row = dict(DNS_CONNECTION)
        if i % 2:
            row.update(dst_port=443, proto="tcp", service="ssl", conn_state="SF", duration=float(rng.uniform(0.2, 2)),
                       src_pkts=int(rng.integers(8, 15)), dst_pkts=int(rng.integers(8, 15)))
            row.update(src_bytes=row["src_pkts"] * 90, dst_bytes=row["dst_pkts"] * 900,
                       src_ip_bytes=row["src_pkts"] * 130, dst_ip_bytes=row["dst_pkts"] * 950)
        else:
            row.update(duration=float(rng.uniform(0.0003, 0.002)))
        rows.append(row)
    return pd.DataFrame(rows)


def test_model_ignores_destination_port():
    """dst_port خلّى الموديل يحفظ منافذ المختبر: نفس السلوك على منفذ ثاني لازم ياخذ نفس النتيجة."""
    assert "dst_port" not in api.MODEL_FEATURES and list(api.NETWORK["model"].feature_names_in_) == api.MODEL_FEATURES
    rows = pd.DataFrame([DNS_CONNECTION, {**DNS_CONNECTION, "dst_port": 51782}])
    scores = api.model_score(rows)[0]
    assert scores[0] == pytest.approx(scores[1])


def test_empty_connection_is_not_a_model_alert():
    """0 حزم و 0 بايتات بالاتجاهين: ما بيه سلوك. بـ TON هذني 14% من الطبيعي وصفر من الهجمات."""
    empty = {**DNS_CONNECTION, "proto": "tcp", "service": "-", "conn_state": "OTH", "duration": 0.0, "src_bytes": 0,
             "dst_bytes": 0, "src_pkts": 0, "dst_pkts": 0, "src_ip_bytes": 0, "dst_ip_bytes": 0, "dst_port": 10502}
    r = client.post("/predict", json=empty).json()
    assert r["attack_probability"] == "0.00%" and not r["is_attack"]


def test_training_reads_local_normal_from_the_database(fresh_store):
    import train_network_model
    for i in range(3):
        fresh_store.add_baseline_sample({**DNS_CONNECTION, "src_ip": f"10.5.0.{i}"}, "learning")
    fresh_store.add_baseline_sample({**DNS_CONNECTION, "src_ip": "10.5.0.9"}, "feedback")
    local = train_network_model.load_local_normal(from_db=True)
    assert len(local) == 4 and set(local["attack_type"]) == {"normal"} and set(local["source"]) == {"local"}
    assert train_network_model.features(local).shape == (4, len(api.MODEL_FEATURES))


def test_predict_response_shape():
    r = client.post("/predict", json=DNS_CONNECTION).json()
    assert {"prediction", "attack_probability", "is_attack", "severity", "baseline", "threat_intel"} <= set(r)


def test_zeek_minimal_fields_are_enough():
    """conn.log ما بيه حقول DNS/HTTP/SSL: لازم يتقبل بدونها."""
    minimal = {"dst_port": 443, "proto": "tcp", "service": "ssl", "duration": 1.2, "src_bytes": 900, "dst_bytes": 5000,
               "conn_state": "SF", "src_pkts": 10, "dst_pkts": 12, "src_ip_bytes": 1400, "dst_ip_bytes": 5600}
    assert client.post("/predict", json=minimal).status_code == 200


def test_batch_endpoint(fresh_store):
    rows = [dict(DNS_CONNECTION, src_ip="10.1.1.1", dst_ip=f"10.2.0.{i}", ts=9000.0 + i) for i in range(20)]
    r = client.post("/predict/batch", json={"connections": rows}).json()
    assert r["count"] == 20
    too_many = {"connections": [DNS_CONNECTION] * (api.MAX_BATCH + 1)}
    assert client.post("/predict/batch", json=too_many).status_code in (413, 422)


def test_scan_is_detected_and_grouped_into_one_incident(fresh_store):
    scan = dict(DNS_CONNECTION, proto="tcp", service="-", conn_state="S0", dst_pkts=0, dst_bytes=0,
                dst_ip_bytes=0, dst_port=23)
    results = [client.post("/predict", json={**scan, "src_ip": "10.9.0.66", "dst_ip": f"10.9.1.{i}",
                                             "ts": 5000.0 + i}).json() for i in range(40)]
    hits = [r for r in results if r.get("behavior_alert")]
    # إنذار الفحص مرة وحدة (مو على كل اتصال بعد ما يعبر الحد)، وبنفس الحادثة ويا إنذارات الموديل
    assert len(hits) == 1 and hits[0]["severity"] == "high" and hits[0]["behavior_alert"]["behavior"] == "horizontal_scan"
    incidents = [i for i in fresh_store.list_incidents() if i["entity"] == "10.9.0.66"]
    assert len(incidents) == 1 and incidents[0]["severity"] == "high"


def test_threat_intel_match(fresh_store):
    path = os.path.join(os.environ["FOG_THREAT_INTEL_DIR"], "test_list.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write("# test\n203.0.113.66\nnot-an-ip-or-domain!!\nevil-c2.example\n")
    try:
        r = client.post("/predict", json={**DNS_CONNECTION, "src_ip": "10.0.0.2", "dst_ip": "203.0.113.66"}).json()
        assert r["prediction"] == "threat_intel_match" and r["severity"] == "high"
        assert api.INTEL.match_domain("cdn.evil-c2.example") == "evil-c2.example"
        assert api.INTEL.match_domain("example") is None
    finally:
        os.remove(path)


@pytest.mark.parametrize("ml, anomalous, behavior, intel, expected", [
    (False, None, None, [], "none"), (True, None, None, [], "medium"),
    (True, False, None, [], "low"), (True, True, None, [], "high"),
    (False, True, None, [], "medium"), (False, False, None, [], "none"),
    (False, False, {"behavior": "flood"}, [], "high"), (False, False, None, ["1.2.3.4"], "high"),
])
def test_fuse(ml, anomalous, behavior, intel, expected):
    assert fuse(ml, anomalous, behavior, intel) == expected


def test_baseline_learns_the_network():
    base = Baseline.fit(normal_traffic())
    assert base.is_anomalous(normal_traffic(200, seed=1)).mean() < 0.05
    weird = pd.DataFrame([dict(DNS_CONNECTION, proto="tcp", service="-", dst_port=4444, conn_state="REJ",
                               src_pkts=900, src_bytes=900000, src_ip_bytes=950000, duration=0.5)])
    assert base.is_anomalous(weird)[0]


def test_baseline_needs_enough_data():
    with pytest.raises(ValueError):
        Baseline.fit(normal_traffic(50))


@pytest.fixture
def baseline_state(monkeypatch):
    monkeypatch.setitem(api.BASELINE, "model", None)
    monkeypatch.setitem(api.BASELINE, "learning", False)


def test_learning_mode_and_fit_endpoint(fresh_store, baseline_state):
    assert client.post("/baseline/fit", json={}).status_code == 400  # ماكو عينات
    client.post("/baseline/learning", json={"enabled": True})
    r = client.post("/predict", json=DNS_CONNECTION).json()
    assert fresh_store.count_baseline_samples().get("learning", 0) == (0 if r["severity"] != "none" else 1)
    for row in normal_traffic().to_dict("records"):
        fresh_store.add_baseline_sample(row, "learning")
    fit = client.post("/baseline/fit", json={}).json()
    assert fit["learned_from"] >= 400 and os.path.exists(network_baseline.BASELINE_PATH)
    r = client.post("/predict", json=DNS_CONNECTION).json()
    assert r["baseline"] is not None and r["baseline"]["anomalous"] is False


def test_baseline_freezes_during_open_high_incident(fresh_store, baseline_state):
    for row in normal_traffic().to_dict("records"):
        fresh_store.add_baseline_sample(row, "learning")
    fresh_store.record_alert("network", "horizontal_scan", "high", "10.0.0.66", {})
    r = client.post("/baseline/fit", json={})
    assert r.status_code == 409 and "frozen" in r.json()["detail"]
    assert client.get("/baseline/status").json()["frozen"]
    assert client.post("/baseline/fit", json={"force": True}).status_code == 200


def test_sliding_window_and_feedback_cap(fresh_store, baseline_state):
    old = time.time() - (api.WINDOW_DAYS + 1) * 86400
    for row in normal_traffic(300, seed=3).to_dict("records"):
        fresh_store.add_baseline_sample(row, "learning", ts=old)  # برة النافذة: ما تنحسب
    assert client.post("/baseline/fit", json={}).status_code == 400
    for row in normal_traffic(300).to_dict("records"):
        fresh_store.add_baseline_sample(row, "learning")
    for _ in range(200):  # تسميم محتمل: عينات "موافق عليها" كثيرة
        fresh_store.add_baseline_sample(dict(DNS_CONNECTION, dst_port=4444, proto="tcp"), "feedback")
    note = client.post("/baseline/fit", json={}).json()["note"]
    assert "300 learning + 30 approved feedback" in note  # حدها 10%


@pytest.fixture
def fixed_score(monkeypatch, baseline_state):
    """الموديل يرجع احتمالية نحددها، حتى نختبر السياسة بدون ما نعتمد على شكل الموديل."""
    real = api.model_score

    def set_p(p):
        def fake(df):
            _, types, unknown, X = real(df)
            return np.full(len(df), p), types, unknown, X
        monkeypatch.setattr(api, "model_score", fake)
    return set_p


@pytest.mark.parametrize("p, decision, is_attack", [(0.2, "allow", False), (0.6, "review", False),
                                                      (0.9, "block", True)])
def test_three_tier_decision(fixed_score, p, decision, is_attack):
    fixed_score(p)
    r = client.post("/predict", json=DNS_CONNECTION).json()
    assert (r["decision"], r["is_attack"], r["action"]) == (decision, is_attack, "block" if is_attack else "allow")


def test_gray_zone_is_logged_with_features(fixed_score, monkeypatch, tmp_path):
    log = tmp_path / "gray.jsonl"
    monkeypatch.setattr(api, "REVIEW_LOG", str(log))
    fixed_score(0.6)
    rows = [dict(DNS_CONNECTION, src_ip="10.3.0.1", dst_ip=f"10.3.1.{i}", ts=7000.0 + i * 60) for i in range(3)]
    r = client.post("/predict/batch", json={"connections": rows}).json()
    assert r["review"] == 3 and r["alerts"] == 0 and len(r["results"]) == 3
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 3 and set(lines[0]["features"]) == set(api.FEATURES)
    fixed_score(0.2)
    client.post("/predict", json=DNS_CONNECTION)
    assert len(log.read_text(encoding="utf-8").splitlines()) == 3  # allow ما ينكتب


def test_gray_zone_log_failure_does_not_break_detection(fixed_score, monkeypatch, tmp_path):
    monkeypatch.setattr(api, "REVIEW_LOG", str(tmp_path))  # مجلد مو ملف: الكتابة تفشل
    fixed_score(0.6)
    assert client.post("/predict", json=DNS_CONNECTION).json()["decision"] == "review"


def test_monitor_mode_never_blocks(fixed_score, monkeypatch, fresh_store):
    monkeypatch.setattr(api, "ENFORCEMENT_MODE", "monitor")
    fixed_score(0.95)
    r = client.post("/predict", json={**DNS_CONNECTION, "src_ip": "10.4.0.1"}).json()
    assert r["decision"] == "block" and r["is_attack"] and r["action"] == "allow"
    assert any(i["entity"] == "10.4.0.1" for i in fresh_store.list_incidents())  # الكشف والتسجيل نفسه


def test_alert_shows_site_name_and_known_services_are_calmed(fixed_score, fresh_store):
    """تخمين الموديل لوحده على خدمة Apple (الاسم من جواب DNS) ينزل low وما ينسجل. على موقع ثاني يبقى إنذار
    وياه اسم الموقع. واسم Apple من TLS بس (ينزوّر) ما يهدّي الإنذار."""
    fixed_score(0.95)
    now = time.time()
    fresh_store.add_ip_names([
        {"ts": now - 60, "src_ip": "10.42.0.229", "ip": "17.1.1.1", "domain": "gateway.icloud.com", "source": "dns"},
        {"ts": now - 60, "src_ip": "10.42.0.229", "ip": "203.0.113.5", "domain": "shop.example.net", "source": "dns"},
        {"ts": now - 60, "src_ip": "10.42.0.229", "ip": "198.51.100.7", "domain": "www.apple.com", "source": "tls"},
    ])
    conn = dict(DNS_CONNECTION, src_ip="10.42.0.229", ts=now)
    apple = client.post("/predict", json={**conn, "dst_ip": "17.1.1.1"}).json()
    assert apple["severity"] == "low" and apple["domain"] == "gateway.icloud.com" and "alert_id" not in apple
    other = client.post("/predict", json={**conn, "dst_ip": "203.0.113.5"}).json()
    assert other["severity"] == "medium" and other["evidence"] == "guess" and other["alert_id"]
    assert fresh_store.get_alert(other["alert_id"])["domain"] == "shop.example.net"
    spoofed = client.post("/predict", json={**conn, "dst_ip": "198.51.100.7"}).json()
    assert spoofed["severity"] == "medium" and spoofed["domain"] == "www.apple.com"
    inc = client.get("/incidents").json()[0]
    assert inc["domains"][0]["value"] in ("shop.example.net", "www.apple.com") and inc["kinds"][0]["count"] == 2


def test_unanswered_connections_to_resolved_sites_are_not_a_slow_scan(fixed_score, fresh_store):
    """الموبايل يفتح اتصالات مسبقة لمواقع سأل عنها DNS وما يكملها. هذا مو فحص بطيء."""
    fixed_score(0.1)
    t = 5_000_000.0
    fresh_store.add_ip_names([{"ts": t + i * 600 - 5, "src_ip": "10.42.0.31", "ip": f"17.2.0.{i}",
                               "domain": f"s{i}.apple.com", "source": "dns"} for i in range(120)])
    rows = [dict(DNS_CONNECTION, src_ip="10.42.0.31", dst_ip=f"17.2.0.{i}", dst_port=443, proto="tcp",
                 dst_pkts=0, dst_bytes=0, dst_ip_bytes=0, ts=t + i * 600) for i in range(120)]
    r = client.post("/predict/batch", json={"connections": rows}).json()
    assert not [x for x in r["results"] if x.get("behavior_alert")]


def test_infinite_values_do_not_crash():
    r = client.post("/predict", content=json.dumps({**DNS_CONNECTION, "duration": float("inf")}),
                    headers={"Content-Type": "application/json"})
    assert r.status_code in (200, 422)


def test_metrics_endpoint():
    client.post("/predict", json=DNS_CONNECTION)
    text = client.get("/metrics").text
    assert "fog_network_predictions_total" in text and "fog_drift_psi" in text
