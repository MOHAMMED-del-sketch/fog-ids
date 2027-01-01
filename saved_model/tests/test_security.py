# -*- coding: utf-8 -*-
"""الدخول والصلاحيات: الرفض الافتراضي وتوكن التأسيس، MFA، انتهاء المفاتيح وتدويرها، زر الطوارئ، SSO،
حد الطلبات، حجم الطلب، الترويسات، وسجل التدقيق."""
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

import api
import fog_crypto
import security
from conftest import mfa_token
from security import require

client = TestClient(api.app)


def h(key):
    return {"X-API-Key": key}


# ========== الرفض الافتراضي ==========
def test_fail_closed_without_users(secure, fresh_store):
    assert client.get("/whoami").status_code == 401
    assert client.post("/scan", json={"prompt": "hi"}).status_code == 401


def test_bootstrap_token_creates_only_the_first_admin(secure, fresh_store):
    boot = security.new_bootstrap_token()
    assert client.get("/alerts", headers=h(boot)).status_code == 403  # يصلح بس لإنشاء admin
    assert client.post("/users", json={"name": "ops", "role": "analyst"}, headers=h(boot)).status_code == 403
    r = client.post("/users", json={"name": "root", "role": "admin"}, headers=h(boot))
    assert r.status_code == 200
    assert client.post("/users", json={"name": "x", "role": "admin"}, headers=h(boot)).status_code == 401  # انستهلك
    assert client.get("/whoami", headers=h(r.json()["api_key"])).json()["name"] == "root"


def test_bootstrap_token_expires(secure, fresh_store, monkeypatch):
    boot = security.new_bootstrap_token()
    monkeypatch.setitem(security._bootstrap, "expires", time.time() - 1)
    assert client.post("/users", json={"name": "root", "role": "admin"}, headers=h(boot)).status_code == 401


def test_dev_mode_only_when_requested(fresh_store):
    assert client.get("/whoami").json()["via"] == "dev-mode"
    fresh_store.add_user("boss", "admin")
    assert client.get("/whoami").status_code == 401  # اول ما ينخلق مستخدم، وضع التطوير يطفى


# ========== الصلاحيات و MFA ==========
def test_roles_are_enforced(secure, fresh_store):
    viewer = fresh_store.add_user("vera", "viewer")
    analyst = fresh_store.add_user("ali", "analyst")
    assert client.get("/alerts", headers=h(viewer)).status_code == 200
    assert client.post("/scan", json={"prompt": "hello"}, headers=h(viewer)).status_code == 403
    assert client.post("/scan", json={"prompt": "hello"}, headers=h(analyst)).status_code == 200
    assert client.get("/users", headers=h(analyst)).status_code == 403
    assert client.get("/alerts", headers=h("fog_wrong")).status_code == 401


def test_admin_actions_need_mfa(secure, fresh_store):
    admin_key = fresh_store.add_user("root", "admin")
    r = client.get("/users", headers=h(admin_key))
    assert r.status_code == 403 and "MFA" in r.json()["detail"]
    hdr = mfa_token(client, fresh_store, "root2")
    assert client.get("/users", headers=hdr).status_code == 200


def test_token_without_code_has_no_mfa(secure, fresh_store):
    key = fresh_store.add_user("ali", "analyst")
    r = client.post("/auth/token", json={}, headers=h(key)).json()
    assert r["mfa"] is False
    assert client.get("/whoami", headers={"Authorization": f"Bearer {r['token']}"}).json()["via"] == "token"


def test_mfa_lockout_after_wrong_codes(secure, fresh_store):
    key = fresh_store.add_user("root", "admin")
    secret = fog_crypto.new_totp_secret()
    fresh_store.set_totp("root", secret)
    codes = [client.post("/auth/token", json={"code": "000000"}, headers=h(key)).status_code for _ in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429
    # حتى الكود الصحيح ينرفض وقت القفل
    assert client.post("/auth/token", json={"code": fog_crypto.totp(secret)}, headers=h(key)).status_code == 429


def test_mfa_enrollment_flow(secure, fresh_store):
    key = fresh_store.add_user("noor", "admin")
    secret = client.post("/auth/mfa/enroll", headers=h(key)).json()["secret"]
    assert client.post("/auth/mfa/confirm", json={"code": "123456"}, headers=h(key)).status_code in (401, 200)
    assert client.post("/auth/mfa/confirm", json={"code": fog_crypto.totp(secret)}, headers=h(key)).json() == {"mfa": "enabled"}
    # بعد التسجيل، المفتاح لوحده (مسروق مثلاً) ما يقدر يسجل جهاز ثاني
    assert client.post("/auth/mfa/enroll", headers=h(key)).status_code == 403


# ========== دورة حياة المفاتيح ==========
def test_expired_key_is_rejected(secure, fresh_store):
    key = fresh_store.add_user("old", "viewer", ttl_days=-1)
    assert client.get("/whoami", headers=h(key)).status_code == 401


def test_rotation_invalidates_old_key(secure, fresh_store):
    key = fresh_store.add_user("sara", "viewer")
    new = client.post("/keys/rotate", headers=h(key)).json()["api_key"]
    assert client.get("/whoami", headers=h(key)).status_code == 401
    assert client.get("/whoami", headers=h(new)).status_code == 200


def test_kill_switch_revokes_keys_and_tokens(secure, fresh_store):
    analyst = fresh_store.add_user("ali", "analyst")
    token = client.post("/auth/token", json={}, headers=h(analyst)).json()["token"]
    admin = mfa_token(client, fresh_store, "root")
    r = client.post("/keys/revoke-all", headers=admin).json()
    assert "ali" in r["revoked"]
    assert client.get("/whoami", headers=h(analyst)).status_code == 401
    assert client.get("/whoami", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert client.get("/whoami", headers=admin).status_code == 401  # حتى توكن المدير القديم: epoch تغيّر


def test_disabled_user_token_stops_working(secure, fresh_store):
    key = fresh_store.add_user("sara", "viewer")
    token = client.post("/auth/token", json={}, headers=h(key)).json()["token"]
    fresh_store.set_user_active("sara", False)
    assert client.get("/whoami", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_admin_creates_user_through_api(secure, fresh_store):
    admin = mfa_token(client, fresh_store, "root")
    r = client.post("/users", json={"name": "new.analyst", "role": "analyst"}, headers=admin)
    assert r.status_code == 200
    assert client.get("/whoami", headers=h(r.json()["api_key"])).json()["role"] == "analyst"
    assert client.post("/users", json={"name": "bad name!", "role": "analyst"}, headers=admin).status_code == 422


def test_legacy_env_key_cannot_bypass_mfa(secure, monkeypatch, fresh_store):
    monkeypatch.setattr(security, "API_KEY", "legacy-secret")
    assert client.get("/whoami", headers=h("legacy-secret")).json()["role"] == "admin"
    assert client.get("/users", headers=h("legacy-secret")).status_code == 403


# ========== SSO ==========
class FakeJWKS:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token):
        return self


@pytest.fixture
def oidc(monkeypatch, secure):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(security, "OIDC", {"issuer": "https://idp.test", "audience": "fog", "jwks_url": "https://idp.test/keys"})
    monkeypatch.setattr(security, "_jwks_client", FakeJWKS(private.public_key()))

    def token(**claims):
        base = {"iss": "https://idp.test", "aud": "fog", "exp": time.time() + 300, "sub": "u1",
                "preferred_username": "noor", "fog_role": "analyst"}
        return jwt.encode({**base, **claims}, private, algorithm="RS256")

    return token


def test_oidc_sso_token(oidc):
    ok = client.get("/whoami", headers={"Authorization": f"Bearer {oidc()}"}).json()
    assert ok == {"name": "noor", "role": "analyst", "via": "oidc", "mfa": False}
    for bad in (oidc(exp=time.time() - 10), oidc(iss="https://evil.test"), oidc(aud="other"), oidc(fog_role="superuser")):
        assert client.get("/whoami", headers={"Authorization": f"Bearer {bad}"}).status_code == 401
    admin_mfa = oidc(fog_role="admin", amr=["pwd", "mfa"])
    assert client.get("/users", headers={"Authorization": f"Bearer {admin_mfa}"}).status_code == 200


def test_oidc_token_signed_by_another_key_is_rejected(oidc):
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode({"iss": "https://idp.test", "aud": "fog", "exp": time.time() + 300, "fog_role": "admin"},
                        attacker, algorithm="RS256")
    assert client.get("/whoami", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_forged_fog_token_is_rejected(secure, fresh_store):
    fresh_store.add_user("root", "admin")
    forged = jwt.encode({"iss": "fog-ids", "sub": "root", "role": "admin", "mfa": True, "iat": time.time(),
                         "exp": time.time() + 300, "epoch": 0}, "guessed-secret", algorithm="HS256")
    assert client.get("/users", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


# ========== حد الطلبات والترويسات والتدقيق ==========
def small_app(monkeypatch, limit):
    monkeypatch.setattr(security, "RATE_LIMIT", limit)
    app = FastAPI()
    security.install(app)

    @app.post("/echo")
    def echo(body: dict, user=Depends(require("viewer"))):
        return body

    return TestClient(app)


def test_rate_limit(monkeypatch):
    c = small_app(monkeypatch, 3)
    assert [c.post("/echo", json={}).status_code for _ in range(5)] == [200, 200, 200, 429, 429]


def test_collector_has_its_own_limit_on_batch_paths_only(monkeypatch, secure, fresh_store):
    """الجامع يرسل المواقع كل ثانية: عداد خاص بيه على أبواب الدفعات، والحد العادي ما يتغير لأي أحد."""
    monkeypatch.setattr(security, "RATE_LIMIT", 3)
    monkeypatch.setattr(security, "INGEST_RATE_LIMIT", 6)
    app = FastAPI()
    security.install(app)

    @app.post("/sites/batch")
    def batch(body: dict, user=Depends(require("analyst"))):
        return body

    @app.post("/echo")
    def echo(body: dict, user=Depends(require("viewer"))):
        return body

    c = TestClient(app)
    collector, viewer = h(fresh_store.add_user("zeek", "analyst")), h(fresh_store.add_user("screen", "viewer"))
    assert [c.post("/sites/batch", json={}, headers=collector).status_code for _ in range(7)] == [200] * 6 + [429]
    # الجامع خلص عداده الخاص، بس عداده العادي باقي: وحدة ما تاكل من الثانية
    assert [c.post("/echo", json={}, headers=collector).status_code for _ in range(4)] == [200] * 3 + [429]
    # viewer ومفتاح مزيف على نفس الباب: الحد العادي (3)، مو حد الجامع
    assert [c.post("/sites/batch", json={}, headers=viewer).status_code for _ in range(4)] == [403] * 3 + [429]
    fake = h("fog_fake")
    assert [c.post("/sites/batch", json={}, headers=fake).status_code for _ in range(4)] == [401] * 3 + [429]


def test_changes_returns_latest_ids(fresh_store):
    assert client.get("/changes").json() == {"alert": 0, "site": 0}
    fresh_store.record_alert("network", "flood", "high", "10.0.0.5", {})
    client.post("/sites/batch", json={"visits": [{"src_ip": "10.0.0.5", "domain": "example.com"}]})
    assert client.get("/changes").json() == {"alert": 1, "site": 1}


def test_redis_limiter_shared_between_servers():
    import fakeredis
    server = fakeredis.FakeServer()
    a = security.RedisLimiter(fakeredis.FakeRedis(server=server), 3)
    b = security.RedisLimiter(fakeredis.FakeRedis(server=server), 3)  # سيرفر ثاني، نفس Redis
    assert [a.allow("ip1"), b.allow("ip1"), a.allow("ip1"), b.allow("ip1")] == [True, True, True, False]


def test_body_size_limit_and_headers(monkeypatch):
    c = small_app(monkeypatch, 0)
    assert c.post("/echo", json={"x": "a" * (security.MAX_BODY_BYTES + 10)}).status_code == 413
    r = c.post("/echo", json={"x": 1})
    assert r.headers["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_audit_log_records_who_did_what(secure, fresh_store):
    key = fresh_store.add_user("auditor", "analyst")
    client.post("/scan", json={"prompt": "hello"}, headers=h(key))
    client.get("/users", headers=h(key))  # 403
    security.flush_audit()
    rows = fresh_store.list_audit()
    assert {(r["user"], r["path"], r["status"]) for r in rows} >= {("auditor", "/scan", 200), ("auditor", "/users", 403)}


def test_memory_limiter_window():
    lim = security.MemoryLimiter(2, window=0.2)
    assert [lim.allow("a"), lim.allow("a"), lim.allow("a"), lim.allow("b")] == [True, True, False, True]
    time.sleep(0.25)
    assert lim.allow("a")


# ========== ضد التخمين ==========
def kinds(store):
    return [a["kind"] for a in store.list_alerts(source="api")]


def test_login_attempts_are_limited_per_ip(secure, fresh_store):
    """18 محاولة بمفاتيح مختلفة: خمسة 401 والباقي 429، وإنذار واحد مو 13."""
    codes = [client.post("/auth/token", json={}, headers=h(f"fog_guess{i}")).status_code for i in range(18)]
    assert codes == [401] * 5 + [429] * 13
    assert kinds(fresh_store) == ["brute_force_auth"]
    key = fresh_store.add_user("ali", "analyst")
    assert client.post("/auth/token", json={}, headers=h(key)).status_code == 429  # حتى الصحيح ينتظر الدقيقة
    assert client.get("/whoami", headers=h(key)).status_code == 200  # بس باقي الـ API ما يتأثر


def test_successful_logins_are_not_counted(secure, fresh_store):
    key = fresh_store.add_user("ali", "analyst")
    assert {client.post("/auth/token", json={}, headers=h(key)).status_code for _ in range(12)} == {200}


def test_mfa_lock_follows_the_user_not_the_ip(secure, fresh_store):
    key = fresh_store.add_user("root", "admin")
    secret = fog_crypto.new_totp_secret()
    fresh_store.set_totp("root", secret)

    def login(ip, code):
        return TestClient(api.app, client=(ip, 1)).post("/auth/token", json={"code": code}, headers=h(key)).status_code

    assert [login(f"10.0.0.{i}", "000000") for i in range(7)] == [401] * 5 + [429] * 2
    assert login("10.0.0.99", fog_crypto.totp(secret)) == 429


def test_correct_mfa_code_resets_the_counter(secure, fresh_store):
    assert [security.mfa_attempt("root") for _ in range(4)] == [1, 2, 3, 4]
    security.mfa_succeeded("root")
    assert security.mfa_attempt("root") == 1


def test_random_keys_do_not_escape_the_rate_limit(monkeypatch, secure, fresh_store):
    """قبل: كل مفتاح وهمي جديد ياخذ عداد جديد، فاللي يبدّل المفتاح كل مرة ما ينحد ابداً."""
    c = small_app(monkeypatch, 3)
    codes = [c.post("/echo", json={}, headers=h(f"fog_random{i}")).status_code for i in range(6)]
    assert codes == [401] * 3 + [429] * 3
    good = h(fresh_store.add_user("vera", "viewer"))  # نفس الـ IP بمفتاح صحيح: عداده الخاص
    assert c.post("/echo", json={}, headers=good).status_code == 200


def test_key_guessing_raises_one_alert(secure, fresh_store):
    for _ in range(15):  # شاشة توكنها منتهي تعيد نفس المفتاح: مو تخمين
        client.get("/whoami", headers=h("fog_expired"))
    assert kinds(fresh_store) == []
    for i in range(15):
        client.get("/whoami", headers=h(f"fog_guess{i}"))
    assert kinds(fresh_store) == ["brute_force_keys"]


def test_docs_are_off_in_production_and_probing_alerts(monkeypatch, secure, fresh_store):
    monkeypatch.setattr(fog_crypto, "PRODUCTION", True)
    monkeypatch.setattr(security, "RATE_LIMIT", 0)
    app = FastAPI(**security.docs_config())
    security.install(app)
    c = TestClient(app)
    assert {c.get(p).status_code for p in ("/docs", "/redoc", "/openapi.json")} == {404}
    assert kinds(fresh_store) == ["recon_api_docs"]


def test_hsts_on_https_even_when_rejected(monkeypatch):
    c = small_app(monkeypatch, 1)
    c.base_url = "https://testserver"
    responses = [c.post("/echo", json={}) for _ in range(2)]
    assert [r.status_code for r in responses] == [200, 429]
    assert all("max-age=31536000" in r.headers["Strict-Transport-Security"] for r in responses)


def test_failure_tracker_shared_in_redis_and_survives_restart():
    import fakeredis
    server = fakeredis.FakeServer()
    a, b = (security.FailureTracker(fakeredis.FakeRedis(server=server)) for _ in range(2))
    assert [t.reserve("mfa:x", 3, 60)[1] for t in (a, b, a)] == [1, 2, 3]
    assert b.reserve("mfa:x", 3, 60)[0] is None
    restarted = security.FailureTracker(fakeredis.FakeRedis(server=server))
    assert restarted.reserve("mfa:x", 3, 60)[0] is None
    assert 0 < fakeredis.FakeRedis(server=server).ttl("fog:fail:mfa:x") <= 61
    restarted.clear("mfa:x")
    assert a.reserve("mfa:x", 3, 60)[1] == 1


def test_parallel_guesses_cannot_pass_the_limit():
    from concurrent.futures import ThreadPoolExecutor
    tracker = security.FailureTracker()
    with ThreadPoolExecutor(20) as pool:
        got = list(pool.map(lambda _: tracker.reserve("mfa:x", 5, 60)[0], range(200)))
    assert sum(a is not None for a in got) <= 5


def test_redis_outage_keeps_limits_in_memory():
    import fakeredis
    server = fakeredis.FakeServer()
    tracker = security.FailureTracker(fakeredis.FakeRedis(server=server))
    limiter = security.RedisLimiter(fakeredis.FakeRedis(server=server), 2)
    server.connected = False
    assert [tracker.reserve("mfa:x", 2, 60)[0] is not None for _ in range(3)] == [True, True, False]
    assert [limiter.allow("ip") for _ in range(3)] == [True, True, False]


def test_failure_window_expires():
    tracker = security.FailureTracker()
    assert tracker.reserve("k", 1, 0.2)[0] and tracker.reserve("k", 1, 0.2)[0] is None
    time.sleep(0.25)
    assert tracker.reserve("k", 1, 0.2)[0]
