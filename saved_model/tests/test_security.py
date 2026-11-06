# -*- coding: utf-8 -*-
"""الصلاحيات، طرق الدخول (مفتاح / SSO / المفتاح القديم)، حد الطلبات، حجم الطلب، الترويسات، سجل التدقيق."""
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

import api
import security
import storage
from security import require

client = TestClient(api.app)


def h(key):
    return {"X-API-Key": key}


def test_dev_mode_is_open_only_when_nothing_is_configured(fresh_store):
    assert client.get("/whoami").json()["via"] == "dev-mode"
    fresh_store.add_user("boss", "admin")
    assert client.get("/whoami").status_code == 401


def test_roles_are_enforced(fresh_store):
    viewer = fresh_store.add_user("vera", "viewer")
    analyst = fresh_store.add_user("ali", "analyst")
    admin = fresh_store.add_user("root", "admin")
    assert client.get("/alerts", headers=h(viewer)).status_code == 200
    assert client.post("/scan", json={"prompt": "hello"}, headers=h(viewer)).status_code == 403
    assert client.post("/scan", json={"prompt": "hello"}, headers=h(analyst)).status_code == 200
    assert client.get("/users", headers=h(analyst)).status_code == 403
    assert client.get("/users", headers=h(admin)).status_code == 200
    assert client.get("/alerts", headers=h("fog_wrong")).status_code == 401


def test_bearer_header_and_disabled_users(fresh_store):
    key = fresh_store.add_user("sara", "viewer")
    assert client.get("/whoami", headers={"Authorization": f"Bearer {key}"}).json()["name"] == "sara"
    fresh_store.set_user_active("sara", False)
    assert client.get("/whoami", headers=h(key)).status_code == 401


def test_keys_are_stored_hashed(fresh_store):
    key = fresh_store.add_user("hash-check", "viewer")
    with fresh_store.engine.connect() as c:
        stored = c.execute(storage.users.select()).first().key_hash
    assert key not in stored and stored == storage.hash_key(key)


def test_admin_creates_user_through_api(fresh_store):
    admin = fresh_store.add_user("root", "admin")
    r = client.post("/users", json={"name": "new.analyst", "role": "analyst"}, headers=h(admin))
    assert r.status_code == 200
    assert client.get("/whoami", headers=h(r.json()["api_key"])).json()["role"] == "analyst"
    assert client.post("/users", json={"name": "bad name!", "role": "analyst"}, headers=h(admin)).status_code == 422


def test_legacy_env_key(monkeypatch, fresh_store):
    monkeypatch.setattr(security, "API_KEY", "legacy-secret")
    assert client.get("/whoami", headers=h("legacy-secret")).json()["role"] == "admin"
    assert client.get("/whoami").status_code == 401  # المفتاح مضبوط، فماكو وضع تطوير


class FakeJWKS:
    def __init__(self, key):
        self.key = key

    def get_signing_key_from_jwt(self, token):
        return self


@pytest.fixture
def oidc(monkeypatch):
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
    assert ok == {"name": "noor", "role": "analyst", "via": "oidc"}
    for bad in (oidc(exp=time.time() - 10), oidc(iss="https://evil.test"), oidc(aud="other"), oidc(fog_role="superuser")):
        assert client.get("/whoami", headers={"Authorization": f"Bearer {bad}"}).status_code == 401


def test_oidc_token_signed_by_another_key_is_rejected(oidc):
    attacker = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = jwt.encode({"iss": "https://idp.test", "aud": "fog", "exp": time.time() + 300, "fog_role": "admin"},
                        attacker, algorithm="RS256")
    assert client.get("/whoami", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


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
    codes = [c.post("/echo", json={}).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_body_size_limit_and_headers(monkeypatch):
    c = small_app(monkeypatch, 0)
    assert c.post("/echo", json={"x": "a" * (security.MAX_BODY_BYTES + 10)}).status_code == 413
    r = c.post("/echo", json={"x": 1})
    assert r.headers["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]


def test_audit_log_records_who_did_what(fresh_store):
    key = fresh_store.add_user("auditor", "analyst")
    client.post("/scan", json={"prompt": "hello"}, headers=h(key))
    client.get("/users", headers=h(key))  # 403
    rows = fresh_store.list_audit()
    assert {(r["user"], r["path"], r["status"]) for r in rows} >= {("auditor", "/scan", 200), ("auditor", "/users", 403)}


def test_memory_limiter_window():
    lim = security.MemoryLimiter(2, window=0.2)
    assert [lim.allow("a"), lim.allow("a"), lim.allow("a"), lim.allow("b")] == [True, True, False, True]
    time.sleep(0.25)
    assert lim.allow("a")
