# -*- coding: utf-8 -*-
"""
قاعدة البيانات: المستخدمين، سجل التدقيق، الإنذارات، الحوادث، عينات خط الأساس، وبلاغات التصيد.

قبل: كل شي بالذاكرة، فإذا طفى السيرفر تضيع الإنذارات وما نعرف منو سوّى شنو.
هسه: SQLite افتراضياً (ملف fog.db بدون تنصيب اي شي)، و PostgreSQL للإنتاج بنفس الكود:
  set FOG_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/fog

الإنذارات تتجمع بحوادث (incidents): 500 إنذار من نفس الجهاز خلال نص ساعة = حادثة وحدة،
حتى المحلل يشوف 1 بدل 500 (اكبر سبب لتعب فرق الأمن من أنظمة IDS هو كثرة الإنذارات).

ولو انضبط FOG_ALERT_LOG، كل إنذار ينكتب كسطر JSON بصيغة ECS (Elastic Common Schema)
اللي يفهمها Elastic / Splunk / Sentinel / QRadar مباشرة عبر Filebeat او اي log shipper.
"""
import datetime
import hashlib
import json
import os
import secrets
import threading
import time

from sqlalchemy import (Boolean, Column, Float, Integer, MetaData, String, Table, Text, create_engine, desc,
                        func, insert, select, update)
from sqlalchemy.pool import StaticPool

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_URL = "sqlite:///" + os.path.join(HERE, "fog.db").replace("\\", "/")
INCIDENT_WINDOW_SECONDS = 1800
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}
ROLES = ("viewer", "analyst", "admin")
MAX_TEXT = 5000  # نص الإيميل اللي ينحفظ مع الإنذار (للتدريب لاحقاً)، مو اكثر

metadata = MetaData()
users = Table(
    "users", metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String(100), unique=True, nullable=False),
    Column("role", String(20), nullable=False),
    Column("key_hash", String(64), unique=True, nullable=False),
    Column("active", Boolean, nullable=False, default=True),
    Column("created", Float, nullable=False),
)
audit_log = Table(
    "audit_log", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False, index=True),
    Column("user", String(100)),
    Column("role", String(20)),
    Column("method", String(10)),
    Column("path", String(300)),
    Column("status", Integer),
    Column("ip", String(64)),
    Column("ms", Float),
)
incidents = Table(
    "incidents", metadata,
    Column("id", Integer, primary_key=True),
    Column("source", String(20), nullable=False),  # network / phishing / llm
    Column("entity", String(200), nullable=False),  # الجهاز او المرسل او المستخدم
    Column("kind", String(100), nullable=False),
    Column("severity", String(10), nullable=False),
    Column("first_ts", Float, nullable=False),
    Column("last_ts", Float, nullable=False, index=True),
    Column("alert_count", Integer, nullable=False),
    Column("status", String(20), nullable=False, default="open"),  # open / investigating / closed
)
alerts = Table(
    "alerts", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False, index=True),
    Column("source", String(20), nullable=False),
    Column("kind", String(100), nullable=False),
    Column("severity", String(10), nullable=False),
    Column("entity", String(200)),
    Column("detail", Text),
    Column("incident_id", Integer, index=True),
    Column("feedback", String(20)),  # true_positive / false_positive
    Column("feedback_by", String(100)),
)
baseline_samples = Table(
    "baseline_samples", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False),
    Column("origin", String(20), nullable=False),  # learning / feedback
    Column("connection", Text, nullable=False),
)
phishing_reports = Table(
    "phishing_reports", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False),
    Column("reporter", String(100)),
    Column("subject", Text),
    Column("body", Text),
    Column("label", String(20), nullable=False),  # phishing / legit
)


def hash_key(key):
    # المفاتيح عشوائية وطويلة (256 bit)، فـ sha256 يكفي وما نحتاج bcrypt
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()


class Store:
    def __init__(self, url=None, alert_log=None):
        url = url or os.getenv("FOG_DATABASE_URL", DEFAULT_URL)
        kwargs = {}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
            if url in ("sqlite://", "sqlite:///:memory:"):
                kwargs["poolclass"] = StaticPool  # قاعدة بالذاكرة للاختبارات
        self.engine = create_engine(url, future=True, **kwargs)
        metadata.create_all(self.engine)
        self.alert_log = alert_log if alert_log is not None else os.getenv("FOG_ALERT_LOG", "")
        self._lock = threading.Lock()  # تجميع الحوادث لازم يكون ذرّي

    # ---------- المستخدمين ----------
    def add_user(self, name, role):
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        key = "fog_" + secrets.token_urlsafe(32)
        with self.engine.begin() as c:
            c.execute(insert(users).values(name=name, role=role, key_hash=hash_key(key), active=True,
                                           created=time.time()))
        return key  # يظهر مرة وحدة بس، واحنا نخزن الـ hash

    def user_for_key(self, key):
        if not key:
            return None
        with self.engine.connect() as c:
            row = c.execute(select(users.c.name, users.c.role).where(
                users.c.key_hash == hash_key(key), users.c.active.is_(True))).first()
        return dict(row._mapping) if row else None

    def has_users(self):
        with self.engine.connect() as c:
            return c.execute(select(func.count()).select_from(users)).scalar() > 0

    def list_users(self):
        with self.engine.connect() as c:
            rows = c.execute(select(users.c.name, users.c.role, users.c.active, users.c.created)).all()
        return [dict(r._mapping) for r in rows]

    def set_user_active(self, name, active):
        with self.engine.begin() as c:
            return c.execute(update(users).where(users.c.name == name).values(active=active)).rowcount > 0

    # ---------- سجل التدقيق ----------
    def audit(self, user, role, method, path, status, ip, ms):
        with self.engine.begin() as c:
            c.execute(insert(audit_log).values(ts=time.time(), user=user, role=role, method=method,
                                               path=path[:300], status=status, ip=ip, ms=round(ms, 1)))

    def list_audit(self, limit=100):
        with self.engine.connect() as c:
            rows = c.execute(select(audit_log).order_by(desc(audit_log.c.id)).limit(limit)).all()
        return [dict(r._mapping) for r in rows]

    # ---------- الإنذارات والحوادث ----------
    def record_alert(self, source, kind, severity, entity, detail, ts=None):
        ts = ts or time.time()
        entity = str(entity or "unknown")[:200]
        with self._lock, self.engine.begin() as c:
            inc = c.execute(select(incidents).where(
                incidents.c.source == source, incidents.c.entity == entity, incidents.c.status != "closed",
                incidents.c.last_ts >= ts - INCIDENT_WINDOW_SECONDS).order_by(desc(incidents.c.last_ts))).first()
            if inc:
                incident_id = inc.id
                worst = max(inc.severity, severity, key=SEVERITY_RANK.get)
                c.execute(update(incidents).where(incidents.c.id == inc.id).values(
                    last_ts=max(ts, inc.last_ts), alert_count=inc.alert_count + 1, severity=worst))
            else:
                incident_id = c.execute(insert(incidents).values(
                    source=source, entity=entity, kind=kind, severity=severity, first_ts=ts, last_ts=ts,
                    alert_count=1, status="open")).inserted_primary_key[0]
            alert_id = c.execute(insert(alerts).values(
                ts=ts, source=source, kind=kind, severity=severity, entity=entity,
                detail=json.dumps(detail, ensure_ascii=False, default=str), incident_id=incident_id,
            )).inserted_primary_key[0]
        if self.alert_log:
            self._write_ecs(alert_id, incident_id, ts, source, kind, severity, entity, detail)
        return {"alert_id": alert_id, "incident_id": incident_id}

    def _write_ecs(self, alert_id, incident_id, ts, source, kind, severity, entity, detail):
        category = {"network": "network", "phishing": "email", "llm": "intrusion_detection"}.get(source, source)
        event = {
            "@timestamp": _iso(ts),
            "event": {"kind": "alert", "category": [category], "action": kind, "id": str(alert_id),
                      "severity": SEVERITY_RANK.get(severity, 0) * 25, "module": "fog_ids"},
            "rule": {"name": kind},
            "labels": {"severity": severity, "incident_id": str(incident_id)},
            "fog": detail,
        }
        if source == "network":
            event["source"] = {"ip": entity}
            if isinstance(detail, dict) and detail.get("dst_ip"):
                event["destination"] = {"ip": detail["dst_ip"]}
        elif source == "phishing":
            event["email"] = {"from": {"address": [entity]}}
        else:
            event["user"] = {"name": entity}
        line = json.dumps(event, ensure_ascii=False, default=str)
        with self._lock, open(self.alert_log, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def _alert_dict(self, row):
        d = dict(row._mapping)
        d["detail"] = json.loads(d["detail"]) if d.get("detail") else None
        return d

    def get_alert(self, alert_id):
        with self.engine.connect() as c:
            row = c.execute(select(alerts).where(alerts.c.id == alert_id)).first()
        return self._alert_dict(row) if row else None

    def list_alerts(self, limit=100, source=None, min_severity=None, incident_id=None):
        q = select(alerts).order_by(desc(alerts.c.id)).limit(limit)
        if source:
            q = q.where(alerts.c.source == source)
        if min_severity:
            q = q.where(alerts.c.severity.in_([s for s, r in SEVERITY_RANK.items()
                                               if r >= SEVERITY_RANK[min_severity]]))
        if incident_id:
            q = q.where(alerts.c.incident_id == incident_id)
        with self.engine.connect() as c:
            return [self._alert_dict(r) for r in c.execute(q).all()]

    def list_incidents(self, limit=100, status=None):
        q = select(incidents).order_by(desc(incidents.c.last_ts)).limit(limit)
        if status:
            q = q.where(incidents.c.status == status)
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(q).all()]

    def set_incident_status(self, incident_id, status):
        with self.engine.begin() as c:
            return c.execute(update(incidents).where(incidents.c.id == incident_id).values(status=status)).rowcount > 0

    def set_feedback(self, alert_id, label, by):
        with self.engine.begin() as c:
            ok = c.execute(update(alerts).where(alerts.c.id == alert_id).values(
                feedback=label, feedback_by=by)).rowcount > 0
        return self.get_alert(alert_id) if ok else None

    # ---------- خط الأساس ----------
    def add_baseline_sample(self, connection, origin):
        with self.engine.begin() as c:
            c.execute(insert(baseline_samples).values(ts=time.time(), origin=origin,
                                                      connection=json.dumps(connection, default=str)))

    def baseline_samples(self, origin=None):
        q = select(baseline_samples.c.connection)
        if origin:
            q = q.where(baseline_samples.c.origin == origin)
        with self.engine.connect() as c:
            return [json.loads(r.connection) for r in c.execute(q).all()]

    def count_baseline_samples(self):
        with self.engine.connect() as c:
            rows = c.execute(select(baseline_samples.c.origin, func.count()).group_by(baseline_samples.c.origin)).all()
        return {origin: n for origin, n in rows}

    # ---------- بلاغات التصيد ----------
    def add_report(self, reporter, subject, body, label):
        with self.engine.begin() as c:
            return c.execute(insert(phishing_reports).values(
                ts=time.time(), reporter=reporter, subject=(subject or "")[:1000], body=(body or "")[:MAX_TEXT],
                label=label)).inserted_primary_key[0]

    def list_reports(self, limit=1000):
        with self.engine.connect() as c:
            rows = c.execute(select(phishing_reports).order_by(desc(phishing_reports.c.id)).limit(limit)).all()
        return [dict(r._mapping) for r in rows]


_store = None
_store_lock = threading.Lock()


def get_store():
    global _store
    with _store_lock:
        if _store is None:
            _store = Store()
        return _store


def set_store(store):
    """للاختبارات: قاعدة بالذاكرة بدل fog.db."""
    global _store
    _store = store
