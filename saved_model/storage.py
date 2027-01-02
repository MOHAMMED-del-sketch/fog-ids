# -*- coding: utf-8 -*-
"""
قاعدة البيانات: المستخدمين، سجل التدقيق، الإنذارات، الحوادث، عينات خط الأساس، بلاغات التصيد، وطلبات الموافقة.

SQLite افتراضياً (ملف fog.db) و PostgreSQL للإنتاج بنفس الكود:
  set FOG_DATABASE_URL=postgresql+psycopg://user:pass@host:5432/fog

الحماية:
  - الحقول الحساسة (نص الإيميل، رسالة المحادثة، تفاصيل الإنذار، سر MFA) مشفرة بـ AES-256-GCM (fog_crypto.py)
  - سجل التدقيق سلسلة hash: كل سطر يحمل hash السطر اللي قبله، فاي تعديل او حذف بالنص ينكشف بـ verify_audit().
    وقاعدة البيانات نفسها ترفض UPDATE و DELETE على الجدول (triggers)، حتى لو أحد دخل عليها مباشرة.
  - مدة الاحتفاظ: purge() يمسح محتوى الإيميلات والرسائل بعد FOG_RETENTION_DAYS (الافتراضي 90 يوم).
  - تجميع الإنذارات بحوادث: 500 إنذار من نفس الجهاز خلال نص ساعة = حادثة وحدة، والحادثة ما تطول اكثر من 6 ساعات.
  - FOG_ALERT_LOG و FOG_AUDIT_LOG: نسخة فورية بصيغة JSON lines (ECS) لـ SIEM خارجي معزول.
"""
import datetime
import hashlib
import json
import os
import secrets
import threading
import time

from sqlalchemy import (Boolean, Column, Float, Integer, MetaData, String, Table, Text, case, create_engine, delete,
                        desc, func, insert, inspect, or_, select, text, update)
from sqlalchemy.pool import StaticPool

import fog_crypto

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_URL = "sqlite:///" + os.path.join(HERE, "fog.db").replace("\\", "/")
INCIDENT_WINDOW_SECONDS = 1800
# جهاز يطلع إنذار كل دقيقة كان يخلي الحادثة مفتوحة للأبد (10 آلاف إنذار بحادثة وحدة). بعد 6 ساعات تنفتح حادثة جديدة
INCIDENT_MAX_SECONDS = 6 * 3600
IP_NAMES_DAYS = 2
SEVERITY_RANK = {"none": 0, "low": 1, "medium": 2, "high": 3}
ROLES = ("viewer", "analyst", "admin")
MAX_TEXT = 5000  # نص الإيميل اللي ينحفظ مع الإنذار (للتدريب لاحقاً)، مو اكثر
KEY_TTL_DAYS = float(os.getenv("FOG_KEY_TTL_DAYS", "90"))
RETENTION_DAYS = float(os.getenv("FOG_RETENTION_DAYS", "90"))
SENSITIVE_DETAIL = ("body", "subject", "message", "verdict", "connection")
GENESIS = "0" * 64

metadata = MetaData()
users = Table(
    "users", metadata,
    Column("id", Integer, primary_key=True),
    Column("name", String(100), unique=True, nullable=False),
    Column("role", String(20), nullable=False),
    Column("key_hash", String(64), unique=True, nullable=False),
    Column("active", Boolean, nullable=False, default=True),
    Column("created", Float, nullable=False),
    Column("expires", Float),  # المفتاح ينتهي بعد FOG_KEY_TTL_DAYS
    Column("totp_secret", Text),  # مشفر
)
settings = Table(
    "settings", metadata,
    Column("key", String(100), primary_key=True),
    Column("value", Text),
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
    Column("prev_hash", String(64)),
    Column("hash", String(64)),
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
    Column("detail", Text),  # مشفر
    Column("incident_id", Integer, index=True),
    Column("feedback", String(20)),  # true_positive / false_positive (بعد الموافقة)
    Column("feedback_by", String(100)),
    Column("domain", String(253)),  # اسم الموقع اللي راح له الاتصال (من DNS/TLS)، حتى الحادثة تبين وين
)
baseline_samples = Table(
    "baseline_samples", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False, index=True),
    Column("origin", String(20), nullable=False),  # learning / feedback
    Column("connection", Text, nullable=False),
)
phishing_reports = Table(
    "phishing_reports", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False, index=True),
    Column("reporter", String(100)),
    Column("subject", Text),  # مشفر
    Column("body", Text),  # مشفر
    Column("label", String(20), nullable=False),  # phishing / legit
)
# المواقع اللي تفتحها الأجهزة (اسم الموقع من DNS / TLS SNI / HTTP Host بسجلات Zeek) ودرجة خطورتها (site_risk.py)
site_visits = Table(
    "site_visits", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False, index=True),
    Column("src_ip", String(64), nullable=False, index=True),
    Column("domain", String(253), nullable=False, index=True),
    Column("source", String(10), nullable=False),  # dns / tls / http
    Column("score", Integer, nullable=False, index=True),  # 0-100 وقت الزيارة
)
# عنوان IP -> اسم الموقع، لكل جهاز: جواب DNS (الجهاز سأل عن الاسم وهذا العنوان رجع) او عنوان اتصال TLS/HTTP.
# إنذارات الشبكة تعرف العنوان بس، فمن هنا تعرف اسم الموقع
ip_names = Table(
    "ip_names", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False, index=True),
    Column("src_ip", String(64), nullable=False),
    Column("ip", String(64), nullable=False, index=True),
    Column("domain", String(253), nullable=False),
    Column("source", String(10), nullable=False),  # dns = جواب DNS · tls/http = الاسم اللي كتبه الجهاز نفسه (ينزوّر)
)
# مبدأ الأربع عيون: اي تصنيف بشري يدخل التدريب يحتاج شخص ثاني يوافق عليه
pending_labels = Table(
    "pending_labels", metadata,
    Column("id", Integer, primary_key=True),
    Column("ts", Float, nullable=False),
    Column("kind", String(30), nullable=False),  # network_false_positive / phishing_label
    Column("alert_id", Integer, index=True),
    Column("payload", Text, nullable=False),  # مشفر: الاتصال او الإيميل والتصنيف
    Column("proposed_by", String(100), nullable=False),
    Column("auto_check", Text),  # نتيجة الفحص الآلي قبل المراجعة
    Column("status", String(20), nullable=False, default="pending"),  # pending/scheduled/approved/rejected/cancelled
    Column("reviewed_by", String(100)),
    Column("reviewed_ts", Float),
    Column("apply_after", Float),  # وضع admin الوحيد: الموافقة تتطبق بعد قفل زمني (24 ساعة) إذا ما انلغت
)
# إسكات قاعدة Suricata لجهاز واحد بعد ما الأدمن يكول "إنذار كاذب". السطر ما ينحذف: يبقى منو سكّت ومنو لغى
signature_mutes = Table(
    "signature_mutes", metadata,
    Column("id", Integer, primary_key=True),
    Column("entity", String(200), nullable=False, index=True),
    Column("signature", String(300), nullable=False),
    Column("created_by", String(100), nullable=False),
    Column("created_ts", Float, nullable=False),
    Column("expires_ts", Float, nullable=False, index=True),
    Column("hits", Integer, nullable=False, default=0),  # كم إنذار انسكت: رقم كبير مفاجئ يستاهل نظرة
    Column("last_hit_ts", Float),
    Column("cancelled_by", String(100)),
)


def hash_key(key):
    # المفاتيح عشوائية وطويلة (256 bit)، فـ sha256 يكفي وما نحتاج bcrypt
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat()


def _audit_hash(prev, ts, user, role, method, path, status, ip, ms):
    # HMAC مو sha256 عادي: لو مهاجم عنده القاعدة والكود بس (بدون FOG_AUDIT_KEY) ما يقدر يعيد بناء السلسلة
    line = json.dumps([prev, round(ts, 6), user, role, method, path, status, ip, ms], ensure_ascii=False)
    return fog_crypto.audit_mac(line.encode("utf-8"))


ANCHOR_PATH = os.getenv("FOG_AUDIT_ANCHOR", "")  # ملف على مجلد مشترك/للقراءة فقط بجهاز ثاني
ANCHOR_EVERY = int(os.getenv("FOG_AUDIT_ANCHOR_EVERY", "100"))
SYSLOG_ADDR = os.getenv("FOG_SYSLOG_ADDR", "")  # host:port (UDP) لسيرفر سجلات خارجي


APPEND_ONLY = {
    "sqlite": [
        "CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
        "CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit_log "
        "BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END",
    ],
    "postgresql": [
        "CREATE OR REPLACE FUNCTION fog_audit_append_only() RETURNS trigger AS $$ "
        "BEGIN RAISE EXCEPTION 'audit_log is append-only'; END; $$ LANGUAGE plpgsql",
        "DROP TRIGGER IF EXISTS audit_append_only ON audit_log",
        "CREATE TRIGGER audit_append_only BEFORE UPDATE OR DELETE ON audit_log "
        "FOR EACH ROW EXECUTE FUNCTION fog_audit_append_only()",
    ],
}


class Store:
    def __init__(self, url=None, alert_log=None, audit_log_path=None):
        url = url or os.getenv("FOG_DATABASE_URL", DEFAULT_URL)
        kwargs = {}
        if url.startswith("sqlite"):
            kwargs["connect_args"] = {"check_same_thread": False}
            if url in ("sqlite://", "sqlite:///:memory:"):
                kwargs["poolclass"] = StaticPool  # قاعدة بالذاكرة للاختبارات
        else:
            # سقف واضح للاتصالات لكل عملية (العمليات × (pool + overflow) لازم يبقى اقل من max_connections بـ Postgres)،
            # و pre_ping يكشف الاتصال الميت بعد إعادة تشغيل القاعدة بدل ما يطلع خطأ للمستخدم
            kwargs.update(pool_size=int(os.getenv("FOG_DB_POOL_SIZE", "10")),
                          max_overflow=int(os.getenv("FOG_DB_MAX_OVERFLOW", "10")),
                          pool_timeout=float(os.getenv("FOG_DB_POOL_TIMEOUT", "10")),
                          pool_recycle=1800, pool_pre_ping=True)
            if url.startswith("postgresql"):
                # استعلام عالق ما يحجز اتصال للأبد
                kwargs["connect_args"] = {"connect_timeout": 5,
                                          "options": f"-c statement_timeout={int(os.getenv('FOG_DB_STATEMENT_TIMEOUT_MS', '15000'))}"}
        self.engine = create_engine(url, future=True, **kwargs)
        metadata.create_all(self.engine)
        self._migrate()
        self.alert_log = alert_log if alert_log is not None else os.getenv("FOG_ALERT_LOG", "")
        self.audit_log_path = audit_log_path if audit_log_path is not None else os.getenv("FOG_AUDIT_LOG", "")
        self._lock = threading.Lock()  # تجميع الحوادث وسلسلة التدقيق لازم يكونن ذرّيات

    def ping(self):
        """فحص الصحة: القاعدة ترد على استعلام بسيط."""
        with self.engine.connect() as c:
            c.execute(text("SELECT 1"))

    def _migrate(self):
        """قاعدة قديمة (قبل هذي النسخة): نضيف الأعمدة الجديدة، ونفعّل منع التعديل على سجل التدقيق."""
        insp = inspect(self.engine)
        with self.engine.begin() as c:
            for table in (users, audit_log, pending_labels, alerts):
                have = {col["name"] for col in insp.get_columns(table.name)}
                for col in table.columns:
                    if col.name not in have:
                        c.execute(text(f'ALTER TABLE {table.name} ADD COLUMN "{col.name}" '
                                       f'{col.type.compile(self.engine.dialect)}'))
            # create_all ما يضيف index جديد لجدول موجود، فنضيف الناقص هنا (index=True انضاف بعد ما انبنت القاعدة)
            for table in metadata.sorted_tables:
                for index in table.indexes:
                    index.create(c, checkfirst=True)
            for stmt in APPEND_ONLY.get(self.engine.dialect.name, []):
                c.execute(text(stmt))

    # ---------- إعدادات عامة ----------
    def get_setting(self, key, default=None):
        with self.engine.connect() as c:
            row = c.execute(select(settings.c.value).where(settings.c.key == key)).first()
        return row.value if row else default

    def set_setting(self, key, value):
        with self.engine.begin() as c:
            if c.execute(update(settings).where(settings.c.key == key).values(value=str(value))).rowcount == 0:
                c.execute(insert(settings).values(key=key, value=str(value)))

    def security_epoch(self):
        return int(self.get_setting("security_epoch", "0"))

    # ---------- المستخدمين ----------
    def add_user(self, name, role, ttl_days=None):
        if role not in ROLES:
            raise ValueError(f"role must be one of {ROLES}")
        key = "fog_" + secrets.token_urlsafe(32)
        now = time.time()
        ttl = KEY_TTL_DAYS if ttl_days is None else ttl_days
        with self.engine.begin() as c:
            c.execute(insert(users).values(name=name, role=role, key_hash=hash_key(key), active=True, created=now,
                                           expires=now + ttl * 86400 if ttl else None))
        return key  # يظهر مرة وحدة بس، واحنا نخزن الـ hash

    def rotate_key(self, name, ttl_days=None):
        """مفتاح جديد بدل القديم (القديم يبطل فوراً)."""
        key = "fog_" + secrets.token_urlsafe(32)
        ttl = KEY_TTL_DAYS if ttl_days is None else ttl_days
        with self.engine.begin() as c:
            ok = c.execute(update(users).where(users.c.name == name).values(
                key_hash=hash_key(key), expires=time.time() + ttl * 86400 if ttl else None)).rowcount > 0
        return key if ok else None

    def user_for_key(self, key):
        if not key:
            return None
        with self.engine.connect() as c:
            row = c.execute(select(users.c.name, users.c.role, users.c.expires, users.c.totp_secret).where(
                users.c.key_hash == hash_key(key), users.c.active.is_(True))).first()
        if not row or (row.expires and row.expires < time.time()):
            return None
        return {"name": row.name, "role": row.role, "mfa_enrolled": bool(row.totp_secret)}

    def get_user(self, name):
        with self.engine.connect() as c:
            row = c.execute(select(users).where(users.c.name == name)).first()
        if not row:
            return None
        d = dict(row._mapping)
        d["totp_secret"] = fog_crypto.decrypt(d["totp_secret"])
        return d

    def set_totp(self, name, secret):
        with self.engine.begin() as c:
            return c.execute(update(users).where(users.c.name == name).values(
                totp_secret=fog_crypto.encrypt(secret) if secret else None)).rowcount > 0

    def has_users(self):
        with self.engine.connect() as c:
            return c.execute(select(func.count()).select_from(users)).scalar() > 0

    def list_users(self):
        with self.engine.connect() as c:
            rows = c.execute(select(users.c.name, users.c.role, users.c.active, users.c.created, users.c.expires,
                                    users.c.totp_secret)).all()
        return [{"name": r.name, "role": r.role, "active": r.active, "created": r.created, "expires": r.expires,
                 "mfa": bool(r.totp_secret)} for r in rows]

    def set_user_active(self, name, active):
        with self.engine.begin() as c:
            return c.execute(update(users).where(users.c.name == name).values(active=active)).rowcount > 0

    def revoke_all_keys(self, except_name=None):
        """زر الطوارئ: كل المفاتيح تبطل (تتبدل بقيمة عشوائية ما يعرفها احد) وكل التوكنات القصيرة تبطل."""
        with self.engine.begin() as c:
            names = [r.name for r in c.execute(select(users.c.name)).all() if r.name != except_name]
            for name in names:
                c.execute(update(users).where(users.c.name == name).values(
                    key_hash=hash_key(secrets.token_urlsafe(32))))
        self.set_setting("security_epoch", self.security_epoch() + 1)
        return names

    # ---------- سجل التدقيق (سلسلة HMAC، إضافة فقط) ----------
    def audit(self, user, role, method, path, status, ip, ms, ts=None):
        self.audit_many([(user, role, method, path, status, ip, ms, ts or time.time())])

    def audit_many(self, items):
        """يكتب دفعة سطور بمعاملة وحدة (اسرع بكثير من سطر سطر تحت الحمل)، والسلسلة تبقى متصلة."""
        if not items:
            return
        lines, anchors = [], []
        with self._lock, self.engine.begin() as c:
            if self.engine.dialect.name == "postgresql":
                c.execute(text("LOCK TABLE audit_log IN SHARE ROW EXCLUSIVE MODE"))  # سيرفرات متعددة: سلسلة وحدة
            last = c.execute(select(audit_log.c.id, audit_log.c.hash).order_by(desc(audit_log.c.id)).limit(1)).first()
            prev = last.hash if last and last.hash else GENESIS
            next_id = (last.id if last else 0) + 1
            for user, role, method, path, status, ip, ms, ts in items:
                path, ms = str(path)[:300], round(float(ms), 1)
                digest = _audit_hash(prev, ts, user, role, method, path, status, ip, ms)
                c.execute(insert(audit_log).values(id=next_id, ts=ts, user=user, role=role, method=method, path=path,
                                                   status=status, ip=ip, ms=ms, prev_hash=prev, hash=digest))
                lines.append((ts, user, role, method, path, status, ip, digest, prev))
                if next_id % ANCHOR_EVERY == 0:
                    anchors.append({"id": next_id, "hash": digest, "ts": ts})
                prev, next_id = digest, next_id + 1
        if self.audit_log_path:
            with open(self.audit_log_path, "a", encoding="utf-8") as f:
                for ts, user, role, method, path, status, ip, digest, prev in lines:
                    f.write(json.dumps({"@timestamp": _iso(ts), "event": {"kind": "event", "category": ["web"],
                            "module": "fog_ids", "outcome": "success" if status < 400 else "failure"},
                            "user": {"name": user, "roles": [role]}, "http": {"request": {"method": method},
                            "response": {"status_code": status}}, "url": {"path": path}, "source": {"ip": ip},
                            "fog": {"hash": digest, "prev_hash": prev}}, ensure_ascii=False) + "\n")
        for anchor in anchors:
            self._write_anchor(anchor)

    def _write_anchor(self, anchor):
        """تثبيت خارجي: hash السطر رقم 100، 200، ... ينكتب برة القاعدة. حتى لو انسرق المفتاح والقاعدة سوا
        وانبنت السلسلة من جديد، ما تطابق المراسي المكتوبة سابقاً بمكان ما يوصله المهاجم."""
        line = json.dumps(anchor)
        if ANCHOR_PATH:
            with open(ANCHOR_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        if SYSLOG_ADDR:
            import socket
            host, _, port = SYSLOG_ADDR.rpartition(":")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.sendto(f"<110>fog-ids audit-anchor {line}".encode("utf-8"), (host, int(port)))

    def verify_audit(self, anchor_path=None):
        """يعيد حساب السلسلة: يرجع ok او اول سطر انكسرت عنده (تعديل او حذف او إدراج مزوّر)،
        ويقارنها بالمراسي الخارجية (لو موجودة)."""
        prev, n, hashes = GENESIS, 0, {}
        with self.engine.connect() as c:
            for r in c.execute(select(audit_log).order_by(audit_log.c.id)):
                n += 1
                if r.prev_hash != prev or r.hash != _audit_hash(prev, r.ts, r.user, r.role, r.method, r.path, r.status,
                                                                 r.ip, r.ms):
                    return {"ok": False, "broken_at_id": r.id, "checked": n}
                prev = hashes[r.id] = r.hash
        path = anchor_path or ANCHOR_PATH
        checked_anchors = 0
        if path and os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                for line in f:
                    anchor = json.loads(line)
                    if hashes.get(anchor["id"]) != anchor["hash"]:
                        return {"ok": False, "broken_at_id": anchor["id"], "checked": n,
                                "reason": "does not match the external anchor (chain was rebuilt or rows deleted)"}
                    checked_anchors += 1
        return {"ok": True, "checked": n, "head": prev, "anchors_checked": checked_anchors}

    def list_audit(self, limit=100):
        with self.engine.connect() as c:
            rows = c.execute(select(audit_log).order_by(desc(audit_log.c.id)).limit(limit)).all()
        return [dict(r._mapping) for r in rows]

    # ---------- الإنذارات والحوادث ----------
    def record_alert(self, source, kind, severity, entity, detail, ts=None, domain=None):
        ts = ts or time.time()
        entity = str(entity or "unknown")[:200]
        with self._lock, self.engine.begin() as c:
            if self.engine.dialect.name == "postgresql":
                # self._lock يحمي العملية الوحدة بس: مع FOG_WORKERS > 1 عمليتين ممكن يفتحن حادثتين لنفس الجهاز سوا
                c.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"incident:{source}:{entity}"})
            inc = c.execute(select(incidents).where(
                incidents.c.source == source, incidents.c.entity == entity, incidents.c.status != "closed",
                incidents.c.last_ts >= ts - INCIDENT_WINDOW_SECONDS,
                incidents.c.first_ts >= ts - INCIDENT_MAX_SECONDS).order_by(desc(incidents.c.last_ts))).first()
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
                detail=fog_crypto.encrypt(json.dumps(detail, ensure_ascii=False, default=str)), incident_id=incident_id,
                domain=str(domain)[:253] if domain else None,
            )).inserted_primary_key[0]
        if self.alert_log:
            self._write_ecs(alert_id, incident_id, ts, source, kind, severity, entity, detail)
        return {"alert_id": alert_id, "incident_id": incident_id}

    def _write_ecs(self, alert_id, incident_id, ts, source, kind, severity, entity, detail):
        category = {"network": "network", "phishing": "email", "llm": "intrusion_detection"}.get(source, source)
        # الـ SIEM ياخذ الملخص بس، بدون نص الإيميل او الرسالة (البيانات الحساسة تبقى مشفرة بالقاعدة)
        safe = {k: v for k, v in (detail or {}).items() if k not in SENSITIVE_DETAIL} if isinstance(detail, dict) else {}
        event = {
            "@timestamp": _iso(ts),
            "event": {"kind": "alert", "category": [category], "action": kind, "id": str(alert_id),
                      "severity": SEVERITY_RANK.get(severity, 0) * 25, "module": "fog_ids"},
            "rule": {"name": kind},
            "labels": {"severity": severity, "incident_id": str(incident_id)},
            "fog": safe,
        }
        if source == "network":
            event["source"] = {"ip": entity}
            if safe.get("dst_ip"):
                event["destination"] = {"ip": safe["dst_ip"]}
        elif source == "phishing":
            event["email"] = {"from": {"address": [entity]}}
        else:
            event["user"] = {"name": entity}
        line = json.dumps(event, ensure_ascii=False, default=str)
        with self._lock, open(self.alert_log, "a", encoding="utf-8") as f:
            f.write(line + "\n")

    def _alert_dict(self, row):
        d = dict(row._mapping)
        d["detail"] = json.loads(fog_crypto.decrypt(d["detail"])) if d.get("detail") else None
        return d

    def get_alert(self, alert_id):
        with self.engine.connect() as c:
            row = c.execute(select(alerts).where(alerts.c.id == alert_id)).first()
        return self._alert_dict(row) if row else None

    def list_alerts(self, limit=100, source=None, min_severity=None, incident_id=None, after_id=None):
        q = select(alerts).order_by(desc(alerts.c.id)).limit(limit)
        if source:
            q = q.where(alerts.c.source == source)
        if min_severity:
            q = q.where(alerts.c.severity.in_([s for s, r in SEVERITY_RANK.items()
                                               if r >= SEVERITY_RANK[min_severity]]))
        if incident_id:
            q = q.where(alerts.c.incident_id == incident_id)
        if after_id is not None:
            q = q.where(alerts.c.id > after_id)
        with self.engine.connect() as c:
            return [self._alert_dict(r) for r in c.execute(q).all()]

    def list_incidents(self, limit=100, status=None, source=None, min_severity=None):
        q = select(incidents).order_by(desc(incidents.c.last_ts)).limit(limit)
        if status:
            q = q.where(incidents.c.status == status)
        if source:
            q = q.where(incidents.c.source == source)
        if min_severity:
            q = q.where(incidents.c.severity.in_([s for s, r in SEVERITY_RANK.items()
                                                  if r >= SEVERITY_RANK[min_severity]]))
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(q).all()]

    def incident_breakdown(self, incident_ids, top=3):
        """لكل حادثة: أكثر أنواع الإنذار وأكثر المواقع تكراراً. اسم الحادثة (kind) هو اول إنذار بس، فهذا يبين الصورة كلها."""
        out = {i: {"kinds": [], "domains": []} for i in incident_ids}
        if not incident_ids:
            return out
        n = func.count().label("n")
        with self.engine.connect() as c:
            for column, key in ((alerts.c.kind, "kinds"), (alerts.c.domain, "domains")):
                rows = c.execute(select(alerts.c.incident_id, column.label("value"), n)
                                 .where(alerts.c.incident_id.in_(incident_ids), column.is_not(None))
                                 .group_by(alerts.c.incident_id, column).order_by(desc(n))).all()
                for r in rows:
                    if len(out[r.incident_id][key]) < top:
                        out[r.incident_id][key].append({"value": r.value, "count": r.n})
        return out

    def close_incidents(self, source=None):
        """يسكّر كل الحوادث المفتوحة (او مصدر واحد). للبداية من الصفر بعد ما يتصلّح سبب الإنذارات الكاذبة."""
        q = update(incidents).where(incidents.c.status != "closed")
        if source:
            q = q.where(incidents.c.source == source)
        with self.engine.begin() as c:
            return c.execute(q.values(status="closed")).rowcount

    def set_incident_status(self, incident_id, status):
        with self.engine.begin() as c:
            return c.execute(update(incidents).where(incidents.c.id == incident_id).values(status=status)).rowcount > 0

    def set_feedback(self, alert_id, label, by):
        with self.engine.begin() as c:
            ok = c.execute(update(alerts).where(alerts.c.id == alert_id).values(
                feedback=label, feedback_by=by)).rowcount > 0
        return self.get_alert(alert_id) if ok else None

    def set_feedback_many(self, alert_ids, label, by):
        with self.engine.begin() as c:
            return c.execute(update(alerts).where(alerts.c.id.in_(alert_ids)).values(
                feedback=label, feedback_by=by)).rowcount

    # ---------- إسكات التواقيع ----------
    @staticmethod
    def _active_mute(now=None):
        return signature_mutes.c.cancelled_by.is_(None), signature_mutes.c.expires_ts > (now or time.time())

    def mute_signature(self, entity, signature, by, days):
        """يرجع رقم الإسكات. إذا موجود وشغّال: نمدد مدته بدل ما نكرره."""
        now = time.time()
        same = (signature_mutes.c.entity == entity, signature_mutes.c.signature == signature, *self._active_mute(now))
        with self.engine.begin() as c:
            row = c.execute(select(signature_mutes.c.id).where(*same)).first()
            if row:
                c.execute(update(signature_mutes).where(signature_mutes.c.id == row.id).values(
                    expires_ts=now + days * 86400, created_by=by))
                return row.id
            return c.execute(insert(signature_mutes).values(
                entity=entity, signature=signature, created_by=by, created_ts=now, expires_ts=now + days * 86400,
                hits=0)).inserted_primary_key[0]

    def muted_signatures(self):
        """{(الجهاز، التوقيع)} الشغّالة هسه."""
        with self.engine.connect() as c:
            return {(r.entity, r.signature) for r in c.execute(
                select(signature_mutes.c.entity, signature_mutes.c.signature).where(*self._active_mute())).all()}

    def count_muted(self, entity, signature, hits):
        with self.engine.begin() as c:
            c.execute(update(signature_mutes).where(
                signature_mutes.c.entity == entity, signature_mutes.c.signature == signature, *self._active_mute())
                .values(hits=signature_mutes.c.hits + hits, last_hit_ts=time.time()))

    def list_mutes(self):
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(select(signature_mutes).where(*self._active_mute())
                                                        .order_by(desc(signature_mutes.c.id))).all()]

    def cancel_mute(self, mute_id, by):
        with self.engine.begin() as c:
            row = c.execute(select(signature_mutes).where(signature_mutes.c.id == mute_id, *self._active_mute())).first()
            if row:  # كل النسخ الشغّالة لنفس الجهاز والقاعدة (طلبين سوا ممكن يسوون سطرين)
                c.execute(update(signature_mutes).where(
                    signature_mutes.c.entity == row.entity, signature_mutes.c.signature == row.signature,
                    *self._active_mute()).values(cancelled_by=by))
        return dict(row._mapping) if row else None

    # ---------- طلبات الموافقة (أربع عيون) ----------
    def propose_label(self, kind, alert_id, payload, proposed_by, auto_check):
        with self.engine.begin() as c:
            return c.execute(insert(pending_labels).values(
                ts=time.time(), kind=kind, alert_id=alert_id,
                payload=fog_crypto.encrypt(json.dumps(payload, ensure_ascii=False, default=str)),
                proposed_by=proposed_by, auto_check=json.dumps(auto_check, ensure_ascii=False), status="pending",
            )).inserted_primary_key[0]

    def _label_dict(self, row):
        d = dict(row._mapping)
        d["payload"] = json.loads(fog_crypto.decrypt(d["payload"]))
        d["auto_check"] = json.loads(d["auto_check"]) if d["auto_check"] else None
        return d

    def get_label(self, label_id):
        with self.engine.connect() as c:
            row = c.execute(select(pending_labels).where(pending_labels.c.id == label_id)).first()
        return self._label_dict(row) if row else None

    def list_labels(self, status="pending", limit=200):
        q = select(pending_labels).order_by(desc(pending_labels.c.id)).limit(limit)
        if status:
            q = q.where(pending_labels.c.status == status)
        with self.engine.connect() as c:
            return [self._label_dict(r) for r in c.execute(q).all()]

    def review_label(self, label_id, status, reviewer, apply_after=None, from_status="pending"):
        with self.engine.begin() as c:
            return c.execute(update(pending_labels).where(
                pending_labels.c.id == label_id, pending_labels.c.status == from_status).values(
                status=status, reviewed_by=reviewer, reviewed_ts=time.time(), apply_after=apply_after)).rowcount > 0

    def due_labels(self, now=None):
        """موافقات وضع admin الوحيد اللي خلص قفلها الزمني وما انلغت."""
        with self.engine.connect() as c:
            rows = c.execute(select(pending_labels).where(pending_labels.c.status == "scheduled",
                                                          pending_labels.c.apply_after <= (now or time.time()))).all()
        return [self._label_dict(r) for r in rows]

    # ---------- خط الأساس ----------
    def add_baseline_sample(self, connection, origin, ts=None):
        with self.engine.begin() as c:
            c.execute(insert(baseline_samples).values(ts=ts or time.time(), origin=origin,
                                                      connection=json.dumps(connection, default=str)))

    def baseline_samples(self, origin=None, since=None):
        q = select(baseline_samples.c.connection, baseline_samples.c.origin)
        if origin:
            q = q.where(baseline_samples.c.origin == origin)
        if since:
            q = q.where(baseline_samples.c.ts >= since)
        with self.engine.connect() as c:
            return [(json.loads(r.connection), r.origin) for r in c.execute(q).all()]

    def count_baseline_samples(self):
        with self.engine.connect() as c:
            rows = c.execute(select(baseline_samples.c.origin, func.count()).group_by(baseline_samples.c.origin)).all()
        return {origin: n for origin, n in rows}

    def prune_baseline(self, older_than):
        with self.engine.begin() as c:
            return c.execute(delete(baseline_samples).where(baseline_samples.c.ts < older_than)).rowcount

    # ---------- المواقع اللي تفتحها الأجهزة ----------
    def add_site_visits(self, rows):
        """rows: [{ts, src_ip, domain, source, score}]"""
        if rows:
            with self.engine.begin() as c:
                c.execute(insert(site_visits), [
                    {"ts": r["ts"], "src_ip": str(r["src_ip"])[:64], "domain": str(r["domain"])[:253],
                     "source": str(r["source"])[:10], "score": int(r["score"])} for r in rows])

    def list_sites(self, since, src_ip=None, min_score=0, limit=300):
        """زيارات كل جهاز مجمّعة حسب الموقع: عدد المرات، اول وآخر مرة، واعلى درجة. الأحدث اول."""
        last = func.max(site_visits.c.ts).label("last_ts")
        q = (select(site_visits.c.src_ip, site_visits.c.domain, func.count().label("visits"),
                    func.min(site_visits.c.ts).label("first_ts"), last, func.max(site_visits.c.score).label("score"))
             .where(site_visits.c.ts >= since)
             .group_by(site_visits.c.src_ip, site_visits.c.domain).order_by(desc(last)).limit(limit))
        if src_ip:
            q = q.where(site_visits.c.src_ip == src_ip)
        if min_score:
            q = q.where(site_visits.c.score >= min_score)
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(q).all()]

    def add_ip_names(self, rows):
        """rows: [{ts, src_ip, ip, domain, source}]"""
        if rows:
            with self.engine.begin() as c:
                c.execute(insert(ip_names), [
                    {"ts": r["ts"], "src_ip": str(r["src_ip"])[:64], "ip": str(r["ip"])[:64],
                     "domain": str(r["domain"])[:253], "source": str(r["source"])[:10]} for r in rows])

    def names_for(self, pairs, since):
        """pairs: [(src_ip, dst_ip)] -> {(src_ip, dst_ip): {"domain", "source"}}. الأحدث يغلب.
        نفس الجهاز اول (هو اللي سأل عن الاسم)، وإذا ماكو ناخذ اي جهاز ثاني فتح نفس العنوان. جواب DNS يغلب
        الاسم اللي كتبه الجهاز بـ TLS، لأن الثاني البرنامج الخبيث يقدر يزوّره."""
        dsts = sorted({d for _, d in pairs if d})
        if not dsts:
            return {}
        with self.engine.connect() as c:
            rows = c.execute(select(ip_names.c.src_ip, ip_names.c.ip, ip_names.c.domain, ip_names.c.source)
                             .where(ip_names.c.ip.in_(dsts), ip_names.c.ts >= since)
                             .order_by(ip_names.c.ts)).all()
        rank = lambda source: 1 if source == "dns" else 0  # noqa: E731
        mine, anyone = {}, {}
        for r in rows:
            for table, key in ((mine, (r.src_ip, r.ip)), (anyone, r.ip)):
                if key not in table or rank(r.source) >= rank(table[key]["source"]):
                    table[key] = {"domain": r.domain, "source": r.source}
        return {(s, d): mine.get((s, d)) or anyone[d] for s, d in pairs if (s, d) in mine or d in anyone}

    def latest_ids(self):
        """آخر رقم إنذار وآخر رقم زيارة: اللوحة تسأل كل ثانيتين وتعيد التحميل بس إذا تغيّر (max على المفتاح الأساسي = سريع)."""
        with self.engine.connect() as c:
            return {"alert": c.execute(select(func.max(alerts.c.id))).scalar() or 0,
                    "site": c.execute(select(func.max(site_visits.c.id))).scalar() or 0}

    def site_devices(self, since, risky_score=20):
        """كل جهاز: كم موقع فتح، وكم واحد منها بيه علامة خطورة."""
        risky = func.count(func.distinct(case((site_visits.c.score >= risky_score, site_visits.c.domain))))
        q = (select(site_visits.c.src_ip, func.count(func.distinct(site_visits.c.domain)).label("sites"),
                    func.count().label("visits"), risky.label("risky"), func.max(site_visits.c.ts).label("last_ts"))
             .where(site_visits.c.ts >= since).group_by(site_visits.c.src_ip).order_by(desc("last_ts")))
        with self.engine.connect() as c:
            return [dict(r._mapping) for r in c.execute(q).all()]

    # ---------- بلاغات التصيد ----------
    def add_report(self, reporter, subject, body, label):
        with self.engine.begin() as c:
            return c.execute(insert(phishing_reports).values(
                ts=time.time(), reporter=reporter, subject=fog_crypto.encrypt((subject or "")[:1000]),
                body=fog_crypto.encrypt((body or "")[:MAX_TEXT]), label=label)).inserted_primary_key[0]

    def list_reports(self, limit=1000):
        with self.engine.connect() as c:
            rows = c.execute(select(phishing_reports).order_by(desc(phishing_reports.c.id)).limit(limit)).all()
        out = []
        for r in rows:
            d = dict(r._mapping)
            d["subject"], d["body"] = fog_crypto.decrypt(d["subject"]), fog_crypto.decrypt(d["body"])
            out.append(d)
        return out

    # ---------- مدة الاحتفاظ ----------
    def purge(self, retention_days=RETENTION_DAYS, now=None):
        """بعد مدة الاحتفاظ: نمسح المحتوى الحساس من الإنذارات (نخلي النوع والخطورة والجهاز للإحصاء)،
        ونحذف بلاغات التصيد وطلبات الموافقة المنتهية. سجل التدقيق ما ينمسح (إضافة فقط)."""
        cutoff = (now or time.time()) - retention_days * 86400
        redacted = self._redact_old_alerts(cutoff)
        with self.engine.begin() as c:
            reports =c.execute(delete(phishing_reports).where(phishing_reports.c.ts < cutoff)).rowcount
            labels = c.execute(delete(pending_labels).where(pending_labels.c.ts < cutoff,
                                                            pending_labels.c.status != "pending")).rowcount
            sites = c.execute(delete(site_visits).where(site_visits.c.ts < cutoff)).rowcount  # سجل تصفح = بيانات شخصية
            c.execute(update(alerts).where(alerts.c.ts < cutoff, alerts.c.domain.is_not(None)).values(domain=None))
            # ربط العناوين بالأسماء ينفع لساعات بس (الإنذار ينكتب بعد الاتصال بثواني): يومين وينمسح
            names = c.execute(delete(ip_names).where(ip_names.c.ts < (now or time.time()) - IP_NAMES_DAYS * 86400)).rowcount
        return {"alerts_redacted": redacted, "reports_deleted": reports, "labels_deleted": labels,
                "site_visits_deleted": sites, "ip_names_deleted": names}

    PURGE_BATCH = 500

    def _redact_old_alerts(self, cutoff):
        """يمسح المحتوى الحساس من الإنذارات الأقدم من cutoff، بس اللي ما انفحصت بالمرة اللي فاتت:
        - ts >= علامة الوقت السابقة: كانت جديدة وقتها، وهسه صارت قديمة
        - id > علامة الرقم السابقة: انكتبت بعد آخر تنظيف (حتى لو وقتها قديم، مثل إعادة إرسال سجلات)
        الباقي انفحص قبل، فما نرجع نفك تشفيره. دفعات صغيرة، كل دفعة بمعاملة لحالها حتى ما نمسك أقفال طويلة.
        العلامات تتحدث بس بعد ما يخلص الكل، فلو انقطع بالنص يعيد من نفس المكان (المسح يتكرر بأمان)."""
        mark_ts = float(self.get_setting("purge_alerts_ts", "0"))
        mark_id = int(self.get_setting("purge_alerts_id", "0"))
        with self.engine.connect() as c:
            top_id = c.execute(select(func.max(alerts.c.id))).scalar() or 0
        pending = (alerts.c.ts < cutoff, alerts.c.detail.is_not(None),
                   or_(alerts.c.ts >= mark_ts, alerts.c.id > mark_id))
        redacted, last_id = 0, 0
        while True:
            with self.engine.begin() as c:
                rows = c.execute(select(alerts.c.id, alerts.c.detail).where(*pending, alerts.c.id > last_id)
                                 .order_by(alerts.c.id).limit(self.PURGE_BATCH)).all()
                for row in rows:
                    detail = json.loads(fog_crypto.decrypt(row.detail))
                    if isinstance(detail, dict) and any(k in detail for k in SENSITIVE_DETAIL):
                        clean = {k: v for k, v in detail.items() if k not in SENSITIVE_DETAIL}
                        clean["redacted"] = True
                        c.execute(update(alerts).where(alerts.c.id == row.id).values(
                            detail=fog_crypto.encrypt(json.dumps(clean, ensure_ascii=False, default=str))))
                        redacted += 1
            if len(rows) < self.PURGE_BATCH:
                break
            last_id = rows[-1].id
        self.set_setting("purge_alerts_ts", cutoff)
        self.set_setting("purge_alerts_id", top_id)
        return redacted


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
