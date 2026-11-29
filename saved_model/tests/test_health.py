# -*- coding: utf-8 -*-
"""/health: يفحص القاعدة و Redis، مفتوح بدون دخول، ويرجع 503 لما شي منهم واقف."""
from fastapi.testclient import TestClient
from sqlalchemy.pool import QueuePool

import api
import storage

client = TestClient(api.app)


def test_health_ok_without_login(monkeypatch):
    monkeypatch.delenv("FOG_REDIS_URL", raising=False)
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "checks": {"database": "ok"}}


def test_health_db_down_is_503(monkeypatch):
    monkeypatch.delenv("FOG_REDIS_URL", raising=False)

    def broken():
        raise RuntimeError("connection refused: secret-host:5432")

    monkeypatch.setattr(storage.get_store(), "ping", broken)
    r = client.get("/health")
    assert r.status_code == 503
    assert r.json()["checks"]["database"] == "down"
    assert "secret-host" not in r.text  # تفاصيل الخطأ ما تطلع على endpoint مفتوح


def test_health_checks_redis_when_configured(monkeypatch):
    monkeypatch.setenv("FOG_REDIS_URL", "redis://redis:6379/0")
    monkeypatch.setattr(api, "_redis_ping", lambda: None)
    assert client.get("/health").json()["checks"]["redis"] == "ok"

    def down():
        raise ConnectionError("redis down")

    monkeypatch.setattr(api, "_redis_ping", down)
    r = client.get("/health")
    assert r.status_code == 503 and r.json()["checks"]["redis"] == "down"


def test_migrate_adds_missing_index_to_existing_db(tmp_path):
    """قاعدة انبنت قبل index=True على pending_labels.alert_id: لازم ينضاف عند التشغيل، والبيانات تبقى."""
    import sqlite3
    path = tmp_path / "old.db"
    storage.Store(f"sqlite:///{path.as_posix()}")
    with sqlite3.connect(path) as db:
        db.execute("DROP INDEX ix_pending_labels_alert_id")
        db.execute("INSERT INTO pending_labels (ts, kind, alert_id, payload, proposed_by, status) "
                   "VALUES (1, 'x', 7, 'p', 'alice', 'pending')")
    storage.Store(f"sqlite:///{path.as_posix()}")
    with sqlite3.connect(path) as db:
        names = [r[1] for r in db.execute("PRAGMA index_list('pending_labels')")]
        assert "ix_pending_labels_alert_id" in names
        assert db.execute("SELECT alert_id FROM pending_labels").fetchone() == (7,)


def test_non_sqlite_engine_gets_bounded_pool(monkeypatch):
    """Postgres وغيره: سقف اتصالات واضح و pre_ping. (القاعدة نفسها ما تنفتح هنا، فنفحص إعدادات الـ engine بس)"""
    captured = {}

    def fake_create_engine(url, **kwargs):
        captured.update(kwargs)
        raise RuntimeError("stop before connecting")

    monkeypatch.setenv("FOG_DB_POOL_SIZE", "7")
    monkeypatch.setattr(storage, "create_engine", fake_create_engine)
    try:
        storage.Store("postgresql+psycopg://u:p@db:5432/fog")
    except RuntimeError:
        pass
    assert captured["pool_size"] == 7 and captured["max_overflow"] == 10
    assert captured["pool_pre_ping"] is True
    assert "statement_timeout" in captured["connect_args"]["options"]
    assert captured.get("poolclass") in (None, QueuePool)
