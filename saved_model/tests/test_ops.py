# -*- coding: utf-8 -*-
"""مراقب السلوك (ذاكرة و Redis)، جامع Zeek، و MLOps (سجل الموديلات، الرجوع لنسخة، الانحراف)."""
import json
import os

import fakeredis
import numpy as np
import pytest

import host_monitor
import mlops
import zeek_collector
from host_monitor import HostMonitor, MemoryState, RedisState


def states():
    return [MemoryState(), RedisState(fakeredis.FakeRedis())]


@pytest.mark.parametrize("state", states(), ids=["memory", "redis"])
def test_horizontal_scan(state):
    mon = HostMonitor(state)
    hits = [h for h in (mon.update("10.0.0.9", f"10.0.1.{i}", 23, 100.0 + i, False) for i in range(40)) if h]
    assert [h["behavior"] for h in hits] == ["horizontal_scan"]  # مرة وحدة، مو على كل اتصال بعد الحد
    later = [mon.update("10.0.0.9", f"10.0.2.{i}", 23, 800.0 + i, False) for i in range(40)]
    assert any(h and h["behavior"] == "horizontal_scan" for h in later)  # بعد 10 دقايق ينذر مرة ثانية


@pytest.mark.parametrize("state", states(), ids=["memory", "redis"])
def test_app_connection_racing_is_not_a_scan_or_cnc(state):
    """TikTok: عشرات سيرفراته سوا (DNS)، وإعادة محاولات على اللي ما يرد. قبل: 2054 + 219 إنذار HIGH."""
    mon = HostMonitor(state)
    racing = [mon.update("10.42.0.229", f"34.1.{i // 250}.{i % 250}", 443, 100.0 + i * 0.5, i % 4 == 0, named=True)
              for i in range(80)]
    retries = [mon.update("10.42.0.229", "156.225.109.33", 443, 200.0 + i * 10, False, named=True, known=True)
               for i in range(30)]
    assert not any(racing) and not any(retries)


@pytest.mark.parametrize("state", states(), ids=["memory", "redis"])
def test_failed_retries_to_unknown_server_alert_once(state):
    """بوت يعيد على سيرفر C&C مجهول: ينكشف، بس مرة وحدة بالـ 10 دقايق، مو على كل محاولة."""
    mon = HostMonitor(state)
    hits = [h for h in (mon.update("10.0.0.5", "203.0.113.7", 8443, 100.0 + i * 10, False, named=True)
                        for i in range(50)) if h]
    assert [h["behavior"] for h in hits] == ["persistent_failed_connections"]


@pytest.mark.parametrize("state", states(), ids=["memory", "redis"])
def test_slow_scan_over_hours(state):
    """فحص بطيء: عنوان كل 10 دقايق (6 بالساعة) ما يكشفه حد الدقيقة، بس يبين خلال 24 ساعة."""
    mon, hits = HostMonitor(state), []
    for i in range(120):
        hits.append(mon.update("10.0.0.7", f"10.5.{i // 250}.{i % 250}", 22, 1000.0 + i * 600, False))
    first = next(i for i, h in enumerate(hits) if h)
    assert hits[first]["behavior"] == "slow_scan" and first == host_monitor.SLOW_SCAN_HOSTS - 1


@pytest.mark.parametrize("state", states(), ids=["memory", "redis"])
def test_slow_scan_alerts_once_per_hundred_not_every_connection(state):
    """قبل: بعد ما الجهاز يعبر 100 عنوان، كل اتصال (حتى الناجح) يطلع إنذار، فطلعت مئات الإنذارات."""
    mon = HostMonitor(state)
    hits = [mon.update("10.0.0.8", f"10.6.{i // 250}.{i % 250}", 22, 1000.0 + i * 600, False) for i in range(140)]
    hits += [mon.update("10.0.0.8", "10.6.0.1", 22, 1000.0 + 140 * 600, False)]  # نفس العنوان مرة ثانية
    hits += [mon.update("10.0.0.8", f"8.8.8.{i}", 443, 1000.0 + 141 * 600 + i, True) for i in range(5)]
    assert [h["unanswered_hosts_24h"] for h in hits if h] == [100]


@pytest.mark.parametrize("state", states(), ids=["memory", "redis"])
def test_multicast_and_named_addresses_are_not_scan_targets(state):
    """الموبايل: mDNS/SSDP ما ترد بطبيعتها، واتصالات مسبقة لمواقع سأل عنها DNS وما كمّلها."""
    mon = HostMonitor(state)
    multicast = [mon.update("10.0.0.9", f"239.255.{i // 250}.{i % 250}", 1900, 100.0 + i * 600, False)
                 for i in range(150)]
    named = [mon.update("10.0.0.9", f"17.{i // 250}.0.{i % 250}", 443, 100_000.0 + i * 600, False, named=True)
             for i in range(150)]
    assert not any(multicast) and not any(named)


@pytest.mark.parametrize("state", states(), ids=["memory", "redis"])
def test_normal_client_is_quiet(state):
    mon = HostMonitor(state)
    results = [mon.update("10.0.0.3", f"10.0.2.{i % 5}", 443, 100.0 + i * 30, True) for i in range(300)]
    assert not any(results)


def test_redis_state_survives_restart_and_is_shared():
    server = fakeredis.FakeServer()
    a = HostMonitor(RedisState(fakeredis.FakeRedis(server=server)))
    for i in range(20):
        a.update("10.0.0.9", f"10.0.1.{i}", 23, 100.0 + i, False)
    b = HostMonitor(RedisState(fakeredis.FakeRedis(server=server)))  # سيرفر ثاني او بعد إعادة التشغيل
    results = [b.update("10.0.0.9", f"10.0.1.{i}", 23, 120.0 + i, False) for i in range(20, 35)]
    assert any(r and r["behavior"] == "horizontal_scan" for r in results)


# ========== جامع Zeek ==========
TSV = """#separator \\x09
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring\tinterval\tcount\tcount\tstring\tbool\tbool\tcount\tstring\tcount\tcount\tcount\tcount\tset[string]
1700000000.1\tC1\t10.0.0.5\t50000\t8.8.8.8\t53\tudp\tdns\t0.01\t40\t56\tSF\t-\t-\t0\tDd\t1\t68\t1\t84\t-
1700000001.2\tC2\t10.0.0.5\t50001\t10.0.0.9\t23\ttcp\t-\t-\t-\t-\tS0\t-\t-\t0\tS\t1\t60\t0\t0\t-
"""


def test_parser_tsv_and_json():
    p = zeek_collector.Parser()
    rows = [c for c in map(p.line, TSV.splitlines(True)) if c]
    assert len(rows) == 2 and rows[0]["dst_port"] == 53 and rows[0]["src_ip"] == "10.0.0.5"
    assert rows[1]["duration"] == 0.0 and rows[1]["dst_bytes"] == 0 and rows[1]["conn_state"] == "S0"
    j = p.line(json.dumps({"ts": 1.5, "id.orig_h": "1.1.1.1", "id.resp_h": "2.2.2.2", "id.resp_p": 443,
                           "proto": "tcp", "conn_state": "SF", "orig_pkts": 3}) + "\n")
    assert j["dst_port"] == 443 and j["src_pkts"] == 3 and j["service"] == "-"


def test_collector_reads_file_and_handles_rotation(tmp_path):
    path = tmp_path / "conn.log"
    path.write_text(TSV, encoding="utf-8")

    class FakeSender:
        def __init__(self):
            self.batches = []

        def send(self, batch):
            self.batches.append(batch)
            return {"alerts": 0, "results": []}

    sender = FakeSender()
    totals = zeek_collector.run(str(path), sender, batch_size=1, once=True)
    assert totals["sent"] == 2 and len(sender.batches) == 2
    lines = list(zeek_collector.follow(str(path), once=True))
    assert len([x for x in lines if x]) == len(TSV.splitlines())


def test_collector_resumes_where_it_stopped_after_restart(tmp_path):
    """قبل: كل إعادة تشغيل للجامع ترسل سجل الساعة من أوله (1492 إنذار مكرر من 3969)."""
    path = tmp_path / "conn.log"
    path.write_text(TSV, encoding="utf-8")
    state = str(tmp_path / "offsets-conn.json")

    class FakeSender:
        def __init__(self):
            self.rows = []

        def send(self, batch):
            self.rows.extend(batch)
            return {"alerts": 0, "results": []}

    first = FakeSender()
    zeek_collector.run(str(path), first, once=True, offsets=zeek_collector.Offsets(state))
    assert len(first.rows) == 2
    # Zeek يكمل يكتب بنفس الملف، والجامع يعيد تشغيله
    with open(path, "a", encoding="utf-8") as f:
        f.write("1700000002.3\tC3\t10.0.0.5\t50002\t1.1.1.1\t443\ttcp\tssl\t1.0\t500\t900\tSF\t-\t-\t0\tShAD\t5\t700\t6\t1200\t-\n")
    second = FakeSender()
    zeek_collector.run(str(path), second, once=True, offsets=zeek_collector.Offsets(state))
    assert [r["dst_ip"] for r in second.rows] == ["1.1.1.1"]  # الجديد بس، ويا أسماء الأعمدة من أول الملف
    # ملف جديد (تدوير، او Zeek بدّل المجلد): يبدي من أوله
    path.unlink()
    path.write_text(TSV, encoding="utf-8")
    third = FakeSender()
    zeek_collector.run(str(path), third, once=True, offsets=zeek_collector.Offsets(state))
    assert len(third.rows) == 2


def test_collector_exits_when_log_folder_is_replaced(tmp_path):
    """بعد إعادة تشغيل الجهاز zeekctl يبدّل مجلد السجلات، والجامع بـ Docker كان يبقى يقرا القديم المحذوف."""
    folder = tmp_path / "zeek"
    folder.mkdir()
    assert not zeek_collector.folder_gone(str(folder))
    folder.rmdir()
    assert zeek_collector.folder_gone(str(folder))

    def stop(code):
        raise SystemExit(code)

    with pytest.raises(SystemExit) as exc:
        zeek_collector.watch_folder(str(folder), interval=0, stop=stop)
    assert exc.value.code == 1


def test_collector_sends_to_api(fresh_store, tmp_path):
    from fastapi.testclient import TestClient
    import api
    client = TestClient(api.app)

    class ApiSender:
        def send(self, batch):
            return client.post("/predict/batch", json={"connections": batch}).json()

    path = tmp_path / "conn.log"
    path.write_text(TSV, encoding="utf-8")
    assert zeek_collector.run(str(path), ApiSender(), once=True)["sent"] == 2


# ========== MLOps ==========
def test_psi_detects_drift():
    ref = mlops.histogram(np.random.default_rng(0).beta(1, 8, 5000))
    same = mlops.histogram(np.random.default_rng(1).beta(1, 8, 5000))
    shifted = mlops.histogram(np.random.default_rng(2).beta(5, 2, 5000))
    assert mlops.psi(ref, same) < 0.1 and mlops.psi(ref, shifted) > mlops.PSI_ALERT


def test_registry_record_rollback_and_tamper_check(tmp_path, monkeypatch):
    monkeypatch.setattr(mlops, "REGISTRY_DIR", str(tmp_path / "models"))
    monkeypatch.setattr(mlops, "REGISTRY", str(tmp_path / "models" / "registry.json"))
    monkeypatch.setattr(mlops, "HERE", str(tmp_path))
    model = tmp_path / "m.pkl"
    model.write_bytes(b"version-1")
    assert mlops.record("demo", str(model), {"acc": 0.9}, ["d1"], reference_scores=[0.1, 0.9]) == 1
    model.write_bytes(b"version-2")
    assert mlops.record("demo", str(model), {"acc": 0.8}, ["d2"]) == 2
    assert mlops.verify_active("demo") is True
    mlops.rollback("demo", 1)
    assert model.read_bytes() == b"version-1" and mlops.active("demo")["version"] == 1
    model.write_bytes(b"swapped by attacker")
    assert mlops.verify_active("demo") is False
    archive = tmp_path / mlops.load_registry()["demo"][1]["archive"]
    archive.write_bytes(b"tampered archive")
    with pytest.raises(ValueError):
        mlops.rollback("demo", 2)


def test_metrics_render():
    m = mlops.Metrics()
    m.inc("fog_x_total", {"severity": "high"})
    for s in np.random.default_rng(0).uniform(size=300):
        m.observe_score(s)
    text = m.render(reference=[0.1] * 10)
    assert 'fog_x_total{severity="high"} 1' in text and "fog_drift_psi 0." in text
