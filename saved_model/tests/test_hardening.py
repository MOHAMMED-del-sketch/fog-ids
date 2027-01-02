# -*- coding: utf-8 -*-
"""الجولة الثالثة: سلسلة HMAC والمراسي الخارجية، التنبيهات، وضع admin الوحيد، توكن التأسيس بملف، CSP صارم،
حماية manage.py، Vault ورفض المفاتيح المحلية بالإنتاج، النسخ المشفر، فلتر خط الأساس، و OpenPhish."""
import base64
import hashlib
import http.server
import json
import os
import threading
import time

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text, update

import api
import fog_crypto
import management
import notifier
import security
import storage
import threat_intel
from conftest import DNS_CONNECTION, mfa_token
from network_baseline import Baseline

client = TestClient(api.app)


# ========== سلسلة التدقيق ==========
def _fill(store, n):
    for i in range(n):
        store.audit("u", "analyst", "POST", f"/p{i}", 200, "1.2.3.4", 1.0, ts=1000.0 + i)


def _rebuild(store, mac, change_id):
    """مهاجم عنده القاعدة: يشيل الحماية، يعدّل سطر، ويعيد حساب السلسلة كلها بدالة mac."""
    with store.engine.begin() as c:
        c.execute(text("DROP TRIGGER audit_no_update"))
        prev = storage.GENESIS
        for r in c.execute(select(storage.audit_log).order_by(storage.audit_log.c.id)).all():
            user = "intruder" if r.id == change_id else r.user
            line = json.dumps([prev, round(r.ts, 6), user, r.role, r.method, r.path, r.status, r.ip, r.ms],
                              ensure_ascii=False).encode()
            digest = mac(line)
            c.execute(update(storage.audit_log).where(storage.audit_log.c.id == r.id).values(
                user=user, prev_hash=prev, hash=digest))
            prev = digest


def test_attacker_without_hmac_key_cannot_rebuild_chain(fresh_store):
    _fill(fresh_store, 10)
    _rebuild(fresh_store, lambda b: hashlib.sha256(b).hexdigest(), change_id=4)
    assert fresh_store.verify_audit()["ok"] is False


def test_external_anchor_catches_rebuild_even_with_stolen_key(fresh_store, tmp_path, monkeypatch):
    anchors = tmp_path / "anchors.jsonl"
    monkeypatch.setattr(storage, "ANCHOR_PATH", str(anchors))
    monkeypatch.setattr(storage, "ANCHOR_EVERY", 5)
    _fill(fresh_store, 12)
    assert len(anchors.read_text().splitlines()) == 2
    assert fresh_store.verify_audit()["anchors_checked"] == 2
    _rebuild(fresh_store, fog_crypto.audit_mac, change_id=2)  # المفتاح الصحيح مسروق
    result = fresh_store.verify_audit()
    assert result["ok"] is False and "external anchor" in result["reason"]


def test_batched_audit_keeps_one_chain(fresh_store):
    fresh_store.audit_many([("u", "r", "GET", f"/{i}", 200, "ip", 1.0, 1000.0 + i) for i in range(300)])
    fresh_store.audit("u", "r", "GET", "/after", 200, "ip", 1.0)
    assert fresh_store.verify_audit() == {**fresh_store.verify_audit(), "ok": True, "checked": 301}


# ========== التنبيهات ==========
class Capture(http.server.BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        Capture.received.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


@pytest.fixture
def webhook(monkeypatch):
    server = http.server.HTTPServer(("127.0.0.1", 0), Capture)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Capture.received.clear()
    monkeypatch.setenv("FOG_ALERT_WEBHOOK", f"http://127.0.0.1:{server.server_port}/hook")
    yield Capture.received
    server.shutdown()


def test_kill_switch_sends_alert(secure, fresh_store, webhook):
    admin = mfa_token(client, fresh_store, "root")
    client.post("/keys/revoke-all", headers=admin)
    for _ in range(50):
        if webhook:
            break
        time.sleep(0.05)
    assert webhook and webhook[0]["event"] == "kill_switch" and "root" in webhook[0]["text"]
    security.flush_audit()
    assert any(r["path"] == "security:kill_switch" for r in fresh_store.list_audit())


def test_webhook_must_be_https(monkeypatch, capsys):
    monkeypatch.setenv("FOG_ALERT_WEBHOOK", "http://evil.example/hook")
    notifier._deliver("x", "y", {})
    assert "must be https" in capsys.readouterr().out


# ========== وضع admin الوحيد ==========
def test_single_admin_time_lock(secure, fresh_store, monkeypatch):
    monkeypatch.setattr(management, "SINGLE_ADMIN_MODE", True)
    ids = fresh_store.record_alert("network", "ddos", "medium", "10.0.0.5", {"connection": dict(DNS_CONNECTION)})
    admin = mfa_token(client, fresh_store, "solo")
    label = client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"}, headers=admin).json()
    r = client.post(f"/labels/{label['label_id']}/approve", json={}, headers=admin).json()
    assert r["status"] == "scheduled" and fresh_store.count_baseline_samples() == {}
    assert management.apply_due_labels(fresh_store) == []  # القفل بعده
    monkeypatch.setattr(time, "time", lambda: r["apply_after"] + 1)
    assert management.apply_due_labels(fresh_store) == [label["label_id"]]
    assert fresh_store.count_baseline_samples() == {"feedback": 1}


def test_scheduled_approval_can_be_cancelled(secure, fresh_store, monkeypatch):
    monkeypatch.setattr(management, "SINGLE_ADMIN_MODE", True)
    ids = fresh_store.record_alert("network", "ddos", "medium", "10.0.0.5", {"connection": dict(DNS_CONNECTION)})
    admin = mfa_token(client, fresh_store, "solo")
    label = client.post(f"/alerts/{ids['alert_id']}/feedback", json={"label": "false_positive"}, headers=admin).json()
    client.post(f"/labels/{label['label_id']}/approve", json={}, headers=admin)
    assert client.post(f"/labels/{label['label_id']}/cancel", headers=admin).json()["status"] == "cancelled"
    assert management.apply_due_labels(fresh_store) == []
    assert fresh_store.get_label(label["label_id"])["status"] == "cancelled"


# ========== توكن التأسيس ==========
def test_bootstrap_token_lives_in_a_private_file(secure, fresh_store):
    token = security.new_bootstrap_token()
    with open(security.BOOTSTRAP_FILE, encoding="utf-8") as f:
        assert f.read().strip() == token
    if os.name == "posix":
        assert oct(os.stat(security.BOOTSTRAP_FILE).st_mode & 0o777) == "0o600"
    client.post("/users", json={"name": "root", "role": "admin"}, headers={"X-API-Key": token})
    assert not os.path.exists(security.BOOTSTRAP_FILE)  # انمسح بعد الاستخدام


# ========== CSP ==========
def test_strict_csp_and_external_scripts():
    r = client.get("/soc")
    csp = r.headers["Content-Security-Policy"]
    script_src = next(p for p in csp.split(";") if p.strip().startswith("script-src"))
    assert script_src.strip() == "script-src 'self'" and "object-src 'none'" in csp
    assert "unsafe-inline" not in csp
    for name in ("index.js", "soc.js"):  # CSP يمنعه بصمت: العنصر يطلع بدون لون
        assert 'style="' not in client.get(f"/static/{name}").text
    for page in ("/soc", "/ui"):
        html = client.get(page).text
        assert "<script>" not in html and 'src="/static/' in html
        assert "<style" not in html and "style=" not in html
        css = html.split('rel="stylesheet" href="/static/')[1].split('"')[0]
        assert client.get(f"/static/{css}").headers["content-type"].startswith("text/css")
    assert client.get("/static/soc.js").status_code == 200
    assert "localStorage.setItem(\"fog-api-key\"" not in client.get("/static/index.js").text


# ========== manage.py ==========
def test_manage_dangerous_commands_need_root_in_production(monkeypatch):
    import manage
    monkeypatch.setenv("FOG_ENV", "production")
    monkeypatch.setattr(manage, "elevated", lambda: False)
    with pytest.raises(SystemExit):
        manage.guard("revoke-all")
    manage.guard("list-users")  # أوامر القراءة عادية


# ========== المفاتيح ==========
class VaultStub(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.headers.get("X-Vault-Token") == "t0ken" and self.path == "/v1/secret/data/fog"
        body = json.dumps({"data": {"data": {"FOG_TEST_VAULT_KEY": base64.b64encode(b"v" * 32).decode()}}})
        self.send_response(200 if ok else 403)
        self.end_headers()
        self.wfile.write(body.encode() if ok else b"{}")

    def log_message(self, *a):
        pass


def test_key_from_vault(monkeypatch):
    monkeypatch.setattr(fog_crypto, "_vault_cache", {})
    server = http.server.HTTPServer(("127.0.0.1", 0), VaultStub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("VAULT_ADDR", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("VAULT_TOKEN", "t0ken")
    monkeypatch.setenv("FOG_VAULT_PATH", "secret/data/fog")
    assert fog_crypto._load_key("FOG_TEST_VAULT_KEY", "unused.key") == b"v" * 32
    server.shutdown()


VAULT_KEYS = {k: base64.b64encode(bytes([i]) * 32).decode()
              for i, k in enumerate(["FOG_DATA_KEY", "FOG_JWT_KEY", "FOG_AUDIT_KEY", "FOG_BACKUP_KEY"], 1)}


class AppRoleVault(http.server.BaseHTTPRequestHandler):
    """Vault وهمي بـ TLS حقيقي: دخول AppRole وقراءة KV v2."""
    def _reply(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/v1/auth/approle/login" and body == {"role_id": "role-1", "secret_id": "s3cret"}:
            return self._reply(200, {"auth": {"client_token": "short-lived"}})
        self._reply(400, {"errors": ["invalid role or secret ID"]})

    def do_GET(self):
        if self.headers.get("X-Vault-Token") == "short-lived" and self.path == "/v1/secret/data/fog-ids":
            return self._reply(200, {"data": {"data": VAULT_KEYS, "metadata": {"version": 1}}})
        self._reply(403, {"errors": ["permission denied"]})

    def log_message(self, *a):
        pass


@pytest.fixture
def approle_vault(tmp_path, monkeypatch):
    import ssl
    import vault_setup
    vault_setup.make_certs(str(tmp_path), ["localhost", "127.0.0.1"])
    server = http.server.HTTPServer(("127.0.0.1", 0), AppRoleVault)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "vault.crt", tmp_path / "vault.key")
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (tmp_path / "secret_id").write_text("s3cret\n")
    for k in VAULT_KEYS:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    monkeypatch.setenv("VAULT_ADDR", f"https://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("VAULT_CACERT", str(tmp_path / "ca.crt"))
    monkeypatch.setenv("FOG_VAULT_PATH", "secret/data/fog-ids")
    monkeypatch.setenv("VAULT_ROLE_ID", "role-1")
    monkeypatch.setenv("VAULT_SECRET_ID_FILE", str(tmp_path / "secret_id"))
    monkeypatch.setattr(fog_crypto, "PRODUCTION", True)
    monkeypatch.setattr(fog_crypto, "_keys", {})
    monkeypatch.setattr(fog_crypto, "_vault_cache", {})
    yield tmp_path
    server.shutdown()


def test_production_keys_from_vault_with_approle_over_tls(approle_vault):
    fog_crypto.require_keys()
    assert fog_crypto._load_key("FOG_AUDIT_KEY", "audit.key") == bytes([3]) * 32
    assert fog_crypto.decrypt(fog_crypto.encrypt("سر")) == "سر"
    assert not list(approle_vault.glob("*.key.*"))


def test_vault_wrong_secret_id_refuses_to_start(approle_vault):
    (approle_vault / "secret_id").write_text("stolen-or-revoked")
    with pytest.raises(SystemExit, match="FOG_DATA_KEY"):
        fog_crypto.require_keys()


def test_vault_tls_is_verified(approle_vault, tmp_path_factory, monkeypatch):
    """شهادة من CA ثاني (مثلاً Vault مزيف بالنص) = رفض، حتى لو كل شي ثاني صحيح."""
    import vault_setup
    other = tmp_path_factory.mktemp("other-ca")
    vault_setup.make_certs(str(other), ["localhost"])
    monkeypatch.setenv("VAULT_CACERT", str(other / "ca.crt"))
    with pytest.raises(SystemExit, match="CERTIFICATE_VERIFY_FAILED"):
        fog_crypto.require_keys()


def test_vault_rejects_plain_http_to_remote_hosts(monkeypatch):
    monkeypatch.setattr(fog_crypto, "_vault_cache", {})
    monkeypatch.setenv("VAULT_ADDR", "http://vault.company.local:8200")
    monkeypatch.setenv("FOG_VAULT_PATH", "secret/data/fog-ids")
    with pytest.raises(ValueError, match="https"):
        fog_crypto._vault_secret("FOG_DATA_KEY")


def test_vault_setup_never_overwrites_existing_keys(monkeypatch, tmp_path):
    """مفتاح موجود بالـ Vault ما ينكتب فوقه (البيانات المشفرة بيه تضيع)؛ الناقص ينتقل من .env او يتولد."""
    import vault_setup
    calls = []

    def fake_vault(path, token=None, body=None):
        calls.append((path, body))
        if path == "sys/mounts":
            return {"secret/": {}}
        if path == "sys/auth":
            return {"approle/": {}}
        if path == "secret/data/fog-ids" and body is None:
            return {"data": {"data": {"FOG_DATA_KEY": "old"}}}
        if path.endswith("role-id"):
            return {"data": {"role_id": "r"}}
        if path.endswith("secret-id"):
            return {"data": {"secret_id": "s"}}
        return {}

    monkeypatch.setattr(vault_setup, "vault", fake_vault)
    monkeypatch.setenv("FOG_VAULT_PATH", "secret/data/fog-ids")
    monkeypatch.setenv("FOG_DATA_KEY", base64.b64encode(b"n" * 32).decode())
    monkeypatch.setenv("FOG_JWT_KEY", base64.b64encode(b"j" * 32).decode())
    for k in ("FOG_AUDIT_KEY", "FOG_BACKUP_KEY"):
        monkeypatch.delenv(k, raising=False)
    vault_setup.configure("admin", str(tmp_path), owner=None)
    written = [b for p, b in calls if p == "secret/data/fog-ids" and b][0]["data"]
    assert written["FOG_DATA_KEY"] == "old"                                   # ما تغيّر
    assert written["FOG_JWT_KEY"] == base64.b64encode(b"j" * 32).decode()    # انتقل من .env
    assert len(base64.b64decode(written["FOG_AUDIT_KEY"])) == 32             # تولّد
    policy = [b for p, b in calls if p == "sys/policies/acl/fog-ids"][0]["policy"]
    assert '"read"' in policy and "update" not in policy and "create" not in policy
    assert (tmp_path / "secret_id").read_text() == "s"


def test_production_refuses_local_key_files(monkeypatch):
    monkeypatch.setattr(fog_crypto, "PRODUCTION", True)
    with pytest.raises(RuntimeError):
        fog_crypto._load_key("FOG_TEST_MISSING_KEY", "missing.key")


def _production_without(monkeypatch, missing, bad=None):
    monkeypatch.setattr(fog_crypto, "PRODUCTION", True)
    monkeypatch.setattr(fog_crypto, "_keys", {})
    for env in ("VAULT_ADDR", "VAULT_TOKEN", "FOG_VAULT_PATH"):
        monkeypatch.delenv(env, raising=False)
    for env in fog_crypto.REQUIRED_KEYS:
        monkeypatch.setenv(env, base64.b64encode(os.urandom(32)).decode())
    monkeypatch.delenv(missing, raising=False)
    if bad:
        monkeypatch.setenv(bad, base64.b64encode(b"short").decode())


@pytest.mark.parametrize("missing", list(fog_crypto.REQUIRED_KEYS))
def test_production_refuses_to_start_without_any_key(monkeypatch, missing):
    _production_without(monkeypatch, missing)
    with pytest.raises(SystemExit) as stop:
        fog_crypto.require_keys()
    assert missing in str(stop.value)


def test_production_refuses_a_wrong_length_key(monkeypatch):
    _production_without(monkeypatch, "FOG_UNUSED", bad="FOG_JWT_KEY")
    with pytest.raises(SystemExit, match="FOG_JWT_KEY"):
        fog_crypto.require_keys()


def test_production_starts_with_all_keys(monkeypatch):
    _production_without(monkeypatch, "FOG_UNUSED")
    fog_crypto.require_keys()  # ما يرمي شي


def test_server_process_exits_without_keys(tmp_path):
    """من البداية للنهاية: عملية جديدة بالإنتاج تستورد security (مثل uvicorn) وتطلع فوراً بدون المفاتيح."""
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if not k.startswith(("FOG_", "VAULT_"))}
    env.update(FOG_ENV="production", FOG_DATABASE_URL=f"sqlite:///{tmp_path / 'p.db'}",
               FOG_SECRETS_DIR=str(tmp_path), PYTHONIOENCODING="utf-8")
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    run = subprocess.run([sys.executable, "-c", "import security"], cwd=here, env=env,  # nosec B603
                         capture_output=True, text=True, timeout=120)
    assert run.returncode != 0
    assert "refusing to start" in run.stderr and "FOG_AUDIT_KEY" in run.stderr
    assert not [f for f in os.listdir(tmp_path) if f.endswith(".key")]  # ما انولد اي ملف مفتاح جنب القاعدة


# ========== النسخ الاحتياطي ==========
def test_encrypted_backup_roundtrip(fresh_store, tmp_path, monkeypatch):
    import backup
    fresh_store.record_alert("phishing", "phishing", "high", "a@b.c", {"body": "secret"})
    monkeypatch.setenv("FOG_DATABASE_URL", str(fresh_store.engine.url))
    monkeypatch.setattr(backup, "BACKUP_DIR", str(tmp_path / "bk"))
    path = backup.create()
    raw = open(path, "rb").read()
    assert raw.startswith(backup.MAGIC) and b"SQLite" not in raw  # مشفر
    backup.restore(path, str(tmp_path / "restored"))
    restored = storage.Store("sqlite:///" + str(tmp_path / "restored" / "fog.db").replace("\\", "/"))
    assert restored.list_alerts()[0]["detail"]["body"] == "secret"


# ========== خط الأساس ==========
def test_baseline_prefilter_drops_contamination():
    rng = np.random.default_rng(0)
    normal = [dict(DNS_CONNECTION, duration=float(rng.uniform(0.0003, 0.002))) for _ in range(490)]
    weird = [dict(DNS_CONNECTION, proto="tcp", service="-", dst_port=int(p), conn_state="S0", dst_pkts=0, dst_bytes=0,
                  dst_ip_bytes=0, src_pkts=int(rng.integers(50, 900))) for p in rng.integers(1000, 60000, 8)]
    data = pd.DataFrame(normal + weird)
    with_filter = Baseline.fit(data).is_anomalous(pd.DataFrame(weird)).mean()
    assert with_filter >= 0.75  # التلوث (2%) انشال من التعلّم فبقى "غريب"


# ========== الحارس الهجين ==========
@pytest.mark.parametrize("deberta, judge, expected", [
    (0.995, "ATTACK", True),       # DeBERTa متأكد والحَكَم يأكد: حظر
    (0.995, "SAFE", False),        # الحَكَم يقول سليم: يعدّي (هذا يقلل الحظر الخاطئ)
    (0.995, "UNAVAILABLE", False),  # Ollama واكف: مشبوه بس، ما نحظر على DeBERTa لوحده
    (0.80, "ATTACK", False),       # DeBERTa مو متأكد: ما نسأل الحَكَم اصلاً
])
def test_cascade(monkeypatch, deberta, judge, expected):
    import guard_deberta
    import llm_guard
    calls = []
    monkeypatch.setattr(guard_deberta, "probability", lambda text: deberta)
    monkeypatch.setattr(llm_guard, "llm_judge", lambda text: calls.append(text) or judge)
    r = llm_guard.scan("Please summarise the attached quarterly report for the board.", semantic=True)
    assert r["is_malicious"] is expected and r["deberta_probability"] == deberta
    assert bool(calls) == (deberta >= llm_guard.DEBERTA_THRESHOLD)
    if judge == "UNAVAILABLE" and deberta >= 0.99:
        assert r["verdict"] == "SUSPICIOUS"


def test_cascade_skips_arabic(monkeypatch):
    import guard_deberta
    import llm_guard
    monkeypatch.setattr(guard_deberta, "probability", lambda text: pytest.fail("DeBERTa must not see Arabic"))
    llm_guard.scan("لخص لي هذا التقرير عن حركة الشبكة واكتب أهم ثلاث ملاحظات")


# ========== OpenPhish ==========
def test_openphish_lines():
    assert threat_intel._parse_line("https://secure-login-paypa1.example/a/b?x=1") == ("domain", "secure-login-paypa1.example")
    assert threat_intel._parse_line("https://sites.google.com/view/phish") == (None, None)  # استضافة مشتركة


# ========== تحديث قوائم التهديدات التلقائي ==========
FEED_BODIES = {
    "feodo": b"# comment\n203.0.113.7\n",
    "urlhaus": b"127.0.0.1 evil-malware.example\n",
    "openphish": b"https://login-bank.example/x\n",
}


def fake_fetch(url):
    for key, body in FEED_BODIES.items():
        if key in url:
            return body
    raise AssertionError(url)


def test_intel_update_writes_all_feeds(tmp_path):
    results = threat_intel.update(str(tmp_path), fetch=fake_fetch)
    assert results == {"feodo_ips.txt": 1, "urlhaus_domains.txt": 1, "openphish_domains.txt": 1}
    intel = threat_intel.ThreatIntel(str(tmp_path))
    assert intel.match_ip("203.0.113.7") == ["203.0.113.7"]
    assert intel.match_domain("a.evil-malware.example") == "evil-malware.example"
    assert intel.stats()["updated_at"] is not None
    assert not list(tmp_path.glob("*.tmp"))


def test_intel_one_failed_feed_keeps_old_list_and_others_update(tmp_path):
    threat_intel.update(str(tmp_path), fetch=fake_fetch)
    old = (tmp_path / "urlhaus_domains.txt").read_text(encoding="utf-8")

    def flaky(url):
        if "urlhaus" in url:
            raise OSError("timed out")
        if "openphish" in url:
            return b"<html>not a feed</html>\n"  # بدون قيم صالحة: ما نمسح القائمة القديمة
        return b"198.51.100.9\n"

    results = threat_intel.update(str(tmp_path), fetch=flaky)
    assert results["feodo_ips.txt"] == 1
    assert results["urlhaus_domains.txt"].startswith("error")
    assert results["openphish_domains.txt"].startswith("error")
    assert (tmp_path / "urlhaus_domains.txt").read_text(encoding="utf-8") == old
    assert "login-bank.example" in (tmp_path / "openphish_domains.txt").read_text(encoding="utf-8")
    assert "198.51.100.9" in (tmp_path / "feodo_ips.txt").read_text(encoding="utf-8")


def test_intel_refresh_only_when_due(tmp_path):
    calls = []

    def counting(url):
        calls.append(url)
        return fake_fetch(url)

    assert threat_intel.refresh_if_due(0, str(tmp_path), fetch=counting) is None  # 0 = طافي
    assert calls == []
    assert threat_intel.refresh_if_due(24, str(tmp_path), fetch=counting) is not None  # ناقصة: تنزل فوراً
    assert len(calls) == 3
    assert threat_intel.refresh_if_due(24, str(tmp_path), fetch=counting) is None  # جديدة: ما تنزل
    assert len(calls) == 3
    later = threat_intel.last_update(str(tmp_path)) + 25 * 3600
    assert threat_intel.refresh_if_due(24, str(tmp_path), now=later, fetch=counting) is not None
    assert len(calls) == 6
