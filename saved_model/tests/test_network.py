# -*- coding: utf-8 -*-
"""كشف الشبكة: الموديل + مراقب السلوك + القوائم الخبيثة + خط الأساس (نافذة متحركة، تجميد وقت الحوادث، حد عينات المحللين)."""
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
    last = None
    for i in range(40):
        last = client.post("/predict", json={**scan, "src_ip": "10.9.0.66", "dst_ip": f"10.9.1.{i}", "ts": 5000.0 + i}).json()
    assert last["is_attack"] and last["severity"] == "high" and last["behavior_alert"]["behavior"] == "horizontal_scan"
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


def test_metrics_endpoint():
    client.post("/predict", json=DNS_CONNECTION)
    text = client.get("/metrics").text
    assert "fog_network_predictions_total" in text and "fog_drift_psi" in text
