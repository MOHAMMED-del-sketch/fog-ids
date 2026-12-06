# -*- coding: utf-8 -*-
"""المواقع اللي تفتحها الأجهزة: فحص الخطورة بالاسم، التخزين والتجميع، الإنذار للقوائم الخبيثة، وجامع Zeek."""
import time

import pytest
from fastapi.testclient import TestClient

import api
import site_risk
import zeek_collector
from threat_intel import ThreatIntel

client = TestClient(api.app)


@pytest.fixture
def intel(tmp_path, monkeypatch):
    (tmp_path / "bad.txt").write_text("# test list\nevil-malware.com\n", encoding="utf-8")
    ti = ThreatIntel(str(tmp_path))
    monkeypatch.setattr(api, "INTEL", ti)
    return ti


@pytest.mark.parametrize("name", ["10.42.0.1", "192.168.1.1.in-addr.arpa", "printer.local", "router", "-", "",
                                  "_dns.resolver.arpa", "localhost"])
def test_normalize_drops_non_sites(name):
    assert site_risk.normalize(name) is None


def test_normalize_cleans_names():
    assert site_risk.normalize("WWW.Example.COM.") == "www.example.com"


@pytest.mark.parametrize("name", ["www.google.com", "r3---sn-4g5edn6k.googlevideo.com", "e3528.dscg.akamaiedge.net",
                                  "login.microsoftonline.com", "api.weather.com", "www.paypal.com",
                                  "accounts.google.com", "www.bbc.co.uk", "pineapple-recipes.com",
                                  "googleadservices.com", "edge-295.defra2.icloud-content.com",
                                  "gateway.icloud.com", "m.media-amazon.com"])
def test_normal_sites_have_no_risk(name):
    assert site_risk.assess(name)["risk"] == "none", site_risk.assess(name)


def test_phishing_looking_names_are_flagged():
    r = site_risk.assess("paypal.com.secure-login.xyz")
    assert r["risk"] == "medium" and 50 <= r["score"] < 100
    assert any("paypal" in reason for reason in r["reasons"])
    assert site_risk.assess("paypal-verify.com")["risk"] in ("low", "medium")
    assert site_risk.assess("xn--pple-43d.com")["risk"] == "low"  # punycode لوحده انتباه مو مشبوه
    assert site_risk.assess("kq3zx8vbnwplmt.top")["risk"] == "medium"  # اسم عشوائي + امتداد رخيص


def test_threat_list_is_high_including_subdomains(intel):
    r = site_risk.assess("cdn.evil-malware.com", intel)
    assert r == {"risk": "high", "score": 100, "reasons": [r["reasons"][0]]} and "evil-malware.com" in r["reasons"][0]


def test_batch_stores_groups_and_alerts(fresh_store, intel):
    now = time.time()
    visits = [
        {"ts": now - 60, "src_ip": "10.42.0.229", "domain": "www.wikipedia.org", "source": "dns"},
        {"ts": now - 30, "src_ip": "10.42.0.229", "domain": "www.wikipedia.org", "source": "tls"},
        {"ts": now - 20, "src_ip": "10.42.0.229", "domain": "cdn.evil-malware.com", "source": "tls"},
        {"ts": now - 10, "src_ip": "10.42.0.50", "domain": "paypal.com.secure-login.xyz", "source": "dns"},
        {"ts": now, "src_ip": "10.42.0.50", "domain": "10.42.0.1", "source": "dns"},  # مو اسم موقع: ينترك
    ]
    r = client.post("/sites/batch", json={"visits": visits}).json()
    assert r["stored"] == 4 and r["alerts"] == 1

    incident = fresh_store.list_incidents()[0]
    assert incident["entity"] == "10.42.0.229" and incident["kind"] == "malicious_site" and incident["severity"] == "high"

    data = client.get("/sites").json()
    by_name = {s["domain"]: s for s in data["sites"]}
    assert by_name["www.wikipedia.org"]["visits"] == 2 and by_name["www.wikipedia.org"]["risk"] == "none"
    assert by_name["cdn.evil-malware.com"]["risk"] == "high"
    assert by_name["paypal.com.secure-login.xyz"]["risk"] == "medium"
    devices = {d["src_ip"]: d for d in data["devices"]}
    assert devices["10.42.0.229"]["sites"] == 2 and devices["10.42.0.229"]["risky"] == 1

    risky = client.get("/sites", params={"risky": "true", "src_ip": "10.42.0.229"}).json()["sites"]
    assert [s["domain"] for s in risky] == ["cdn.evil-malware.com"]


def test_risk_is_recomputed_when_lists_update(fresh_store, tmp_path, monkeypatch):
    """زيارة قديمة لموقع ما كان بالقائمة، وبعدين انضاف: اللوحة تبينه خطير."""
    monkeypatch.setattr(api, "INTEL", ThreatIntel(str(tmp_path)))
    client.post("/sites/batch", json={"visits": [{"src_ip": "10.42.0.7", "domain": "late-listed.net"}]})
    assert client.get("/sites").json()["sites"][0]["risk"] == "none"
    (tmp_path / "new.txt").write_text("late-listed.net\n", encoding="utf-8")
    assert client.get("/sites").json()["sites"][0]["risk"] == "high"


def test_old_visits_are_purged(fresh_store):
    fresh_store.add_site_visits([{"ts": time.time() - 200 * 86400, "src_ip": "10.0.0.1", "domain": "old.com",
                                  "source": "dns", "score": 0}])
    assert fresh_store.purge(retention_days=90)["site_visits_deleted"] == 1


def test_manual_check():
    assert client.get("/sites/check", params={"domain": "https://paypal.com.secure-login.xyz/a"}).json()[
        "risk"] == "medium"
    assert client.get("/sites/check", params={"domain": "10.0.0.1"}).status_code == 400


def test_bad_batches_are_rejected():
    assert client.post("/sites/batch", json={"visits": [{"src_ip": "1.2.3.4", "domain": "a.com",
                                                         "source": "ftp"}]}).status_code == 422


def test_collector_reads_site_logs_once(tmp_path):
    header = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\t{}\n"
    (tmp_path / "dns.log").write_text(
        "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tquery\tqtype_name\n"
        "100.0\tC1\t10.42.0.229\twww.example.com\tA\n"
        "101.0\tC2\t10.42.0.229\twww.example.com\tAAAA\n"  # تكرار خلال 5 دقايق: ينترك
        "102.0\tC3\t10.42.0.229\t229.0.42.10.in-addr.arpa\tPTR\n"
        "103.0\tC4\t10.42.0.229\t-\tA\n", encoding="utf-8")
    (tmp_path / "ssl.log").write_text(header.format("server_name") + "104.0\tC5\t10.42.0.50\tlogin.bank.com\n",
                                      encoding="utf-8")
    (tmp_path / "http.log").write_text('{"ts": 105.0, "id.orig_h": "10.42.0.50", "host": "neverssl.com:80"}\n'
                                       '{"ts": 900.0, "id.orig_h": "10.42.0.229", "host": "www.example.com"}\n',
                                       encoding="utf-8")

    class FakeSender:
        sent = []

        def send(self, batch):
            self.sent.extend(batch)
            return {"alerts": 0}

    sender = FakeSender()
    totals = zeek_collector.run_sites(str(tmp_path), sender, once=True)
    got = [(v["src_ip"], v["domain"], v["source"]) for v in sender.sent]
    assert got == [("10.42.0.229", "www.example.com", "dns"), ("10.42.0.50", "login.bank.com", "tls"),
                   ("10.42.0.50", "neverssl.com", "http"), ("10.42.0.229", "www.example.com", "http")]
    assert totals["sent"] == 4


def test_batch_stores_site_addresses(fresh_store):
    now = time.time()
    client.post("/sites/batch", json={"visits": [
        {"ts": now, "src_ip": "10.42.0.229", "domain": "www.bbc.com", "source": "dns", "ips": ["151.101.0.81", "bad"]},
        {"ts": now + 1, "src_ip": "10.42.0.229", "domain": "www.bbc.com", "source": "tls", "ips": ["151.101.64.81"],
         "repeat": True},
    ]})
    assert client.get("/sites").json()["sites"][0]["visits"] == 1  # repeat ما تنحسب زيارة
    names = fresh_store.names_for([("10.42.0.229", "151.101.0.81"), ("10.42.0.50", "151.101.64.81"),
                                   ("10.42.0.229", "9.9.9.9")], now - 60)
    assert names == {("10.42.0.229", "151.101.0.81"): {"domain": "www.bbc.com", "source": "dns"},
                     ("10.42.0.50", "151.101.64.81"): {"domain": "www.bbc.com", "source": "tls"}}


def test_collector_sends_site_names_every_second():
    """قبل كل 10 ثواني + اللوحة كل 30: الموقع كان يتأخر لحد 40 ثانية."""
    import inspect
    assert inspect.signature(zeek_collector.run_sites).parameters["flush_seconds"].default <= 1.0


def test_dns_answer_beats_tls_name(fresh_store):
    """برنامج خبيث يكتب بـ TLS اسم apple.com وهو رايح لعنوان ثاني: جواب DNS للعنوان يغلب."""
    fresh_store.add_ip_names([
        {"ts": 100.0, "src_ip": "10.0.0.2", "ip": "203.0.113.9", "domain": "evil.example", "source": "dns"},
        {"ts": 200.0, "src_ip": "10.0.0.2", "ip": "203.0.113.9", "domain": "www.apple.com", "source": "tls"},
    ])
    assert fresh_store.names_for([("10.0.0.2", "203.0.113.9")], 0)[("10.0.0.2", "203.0.113.9")]["domain"] == "evil.example"


def test_collector_sends_addresses(tmp_path):
    (tmp_path / "dns.log").write_text(
        "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tquery\tqtype_name\tanswers\n"
        "100.0\tC1\t10.42.0.229\twww.bbc.com\tA\tbbc.map.fastly.net,151.101.0.81,151.101.64.81\n"
        "110.0\tC2\t10.42.0.229\twww.bbc.com\tA\t151.101.0.81\n"  # نفس العنوان خلال 5 دقايق: ينترك
        "120.0\tC3\t10.42.0.229\twww.bbc.com\tA\t151.101.128.81\n", encoding="utf-8")  # عنوان جديد: ينرسل بس
    (tmp_path / "ssl.log").write_text('{"ts": 130.0, "id.orig_h": "10.42.0.50", "id.resp_h": "17.1.1.1", '
                                      '"server_name": "gateway.icloud.com"}\n', encoding="utf-8")

    class FakeSender:
        sent = []

        def send(self, batch):
            self.sent.extend(batch)
            return {"alerts": 0}

    sender = FakeSender()
    zeek_collector.run_sites(str(tmp_path), sender, once=True)
    got = [(v["domain"], v["ips"], v.get("repeat", False)) for v in sender.sent]
    assert got == [("www.bbc.com", ["151.101.0.81", "151.101.64.81"], False),
                   ("www.bbc.com", ["151.101.128.81"], True), ("gateway.icloud.com", ["17.1.1.1"], False)]


def test_collector_does_not_hang_on_missing_log(tmp_path):
    """http.log ممكن ما ينخلق بساعة كاملة: المتابعة ترجع None بدل ما تتعلق."""
    lines = zeek_collector.follow(str(tmp_path / "http.log"), once=False, poll=0)
    assert next(lines) is None


def test_collector_reads_quic_names(tmp_path, fresh_store):
    """إنستغرام وجوجل يفتحون اتصالات QUIC (HTTP/3)، واسم الموقع بيها بـ quic.log مثل ssl.log."""
    (tmp_path / "quic.log").write_text('{"ts": ' + str(time.time()) + ', "id.orig_h": "10.42.0.229", "id.resp_h": "157.240.1.174", '
                                       '"server_name": "i.instagram.com"}\n', encoding="utf-8")

    class ApiSender:
        def send(self, batch):
            return client.post("/sites/batch", json={"visits": batch}).json()

    zeek_collector.run_sites(str(tmp_path), ApiSender(), once=True)
    row = client.get("/sites").json()["sites"]
    assert [(s["domain"], s["app"]) for s in row] == [("i.instagram.com", "Instagram")]


@pytest.mark.parametrize("name,site,app,background", [
    ("edition.cnn.com", "cnn.com", None, False),
    ("scontent-ams2-1.cdninstagram.com", "cdninstagram.com", "Instagram", False),
    ("g.whatsapp.net", "whatsapp.net", "WhatsApp", False),
    ("youtubei.googleapis.com", "googleapis.com", "YouTube", False),  # الأطول يغلب على googleapis (خلفية)
    ("gsp-ssl.ls.apple.com", "apple.com", site_risk.APPLE_SYSTEM, True),
    ("www.apple.com", "apple.com", None, False),  # فتح موقع Apple بيده: مو خلفية
    ("securepubads.g.doubleclick.net", "doubleclick.net", site_risk.ADS, True),
    ("www.googletagmanager.com", "googletagmanager.com", site_risk.ADS, True),  # www ما يخليه موقع فتحه بيده
    ("www.bbc.co.uk", "bbc.co.uk", None, False),
])
def test_describe_names_app_and_background(name, site, app, background):
    assert site_risk.describe(name) == {"site": site, "app": app, "background": background}


def test_sites_grouped_by_app_and_site_with_background_hidden(fresh_store, intel):
    """فتح cnn.com: الموبايل يتصل بأسماء cnn، إعلانات، وخدمات الآيفون. اللوحة تبين cnn.com و Instagram بس."""
    now = time.time()
    names = ["edition.cnn.com", "cdn.cnn.com", "media.cnn.com", "securepubads.g.doubleclick.net",
             "gsp-ssl.ls.apple.com", "i.instagram.com", "scontent.cdninstagram.com", "tracker.evil-malware.com"]
    client.post("/sites/batch", json={"visits": [{"ts": now - i, "src_ip": "10.42.0.229", "domain": d}
                                                 for i, d in enumerate(names)]})
    shown = client.get("/sites", params={"group": "true", "background": "false"}).json()["sites"]
    by_key = {s["app"] or s["site"]: s for s in shown}
    assert set(by_key) == {"cnn.com", "Instagram", "evil-malware.com"}
    assert by_key["cnn.com"]["visits"] == 3 and len(by_key["cnn.com"]["names"]) == 3
    assert by_key["evil-malware.com"]["risk"] == "high"  # مو خلفية ومو مخفي
    every = client.get("/sites", params={"group": "true"}).json()["sites"]
    assert {s["app"] or s["site"] for s in every} >= {site_risk.ADS, site_risk.APPLE_SYSTEM}
