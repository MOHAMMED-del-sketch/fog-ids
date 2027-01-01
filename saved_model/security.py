# -*- coding: utf-8 -*-
"""
حماية الـ API نفسه (مو الموديل).

الصلاحيات (كل وحدة تشمل اللي قبلها):
  viewer   يشوف الإنذارات والحوادث، ويبلّغ عن رسالة تصيد
  analyst  يفحص (predict / chat / scan)، يقترح تصنيف إنذار (يحتاج موافقة)، يغيّر حالة الحادثة
  admin    يوافق على التصنيفات، يدير المستخدمين، يدرّب خط الأساس، يشوف التدقيق، زر الطوارئ
           وكل عمليات admin تحتاج تحقق ثنائي (MFA) افتراضياً: FOG_REQUIRE_MFA=0 يلغيه (مو منصوح)

الرفض الافتراضي (fail-closed): اذا ماكو اي مستخدم، السيرفر ما ينفتح للكل. يطبع بالـ console توكن تأسيس
لمرة وحدة ينتهي بعد 15 دقيقة، ويصلح بس لإنشاء أول admin:
  curl -X POST /users -H "X-API-Key: <bootstrap>" -d '{"name": "admin", "role": "admin"}'
او من سطر الأوامر على السيرفر: python manage.py create-user admin admin
وضع التطوير المفتوح يحتاج طلب صريح: FOG_DEV_MODE=1 (ممنوع بالإنتاج).

طرق الدخول:
  1) مفتاح API لكل مستخدم (X-API-Key او Authorization: Bearer). ينتهي بعد FOG_KEY_TTL_DAYS (90 يوم).
  2) توكن قصير (15 دقيقة): POST /auth/token بالمفتاح + كود TOTP. هذا الوحيد اللي يفتح عمليات admin.
  3) SSO عبر OIDC (Azure AD / Okta / Keycloak): FOG_OIDC_ISSUER, FOG_OIDC_AUDIENCE, FOG_OIDC_JWKS_URL,
     FOG_OIDC_ROLE_CLAIM. يعتبر MFA اذا مزود الهوية حط "mfa" بـ amr.
  4) FOG_API_KEY (القديم): مفتاح واحد بدون MFA، فما يفتح عمليات admin الا اذا FOG_REQUIRE_MFA=0.
زر الطوارئ: POST /keys/revoke-all او python manage.py revoke-all، يبطل كل المفاتيح والتوكنات.

باقي الإعدادات:
  FOG_RATE_LIMIT  طلبات POST بالدقيقة لكل مستخدم/IP (الافتراضي 60، و 0 يلغي الحد)
  FOG_INGEST_RATE_LIMIT  حد منفصل للجامعات (Zeek / Suricata) على أبواب الدفعات بس، بمفتاح analyst صحيح
                  (الافتراضي 240: المواقع كل ثانية + الاتصالات والتواقيع كل ثانيتين). الباقي يبقى على FOG_RATE_LIMIT.
                  0 = الجامع ياخذ الحد العادي مثل الكل
  FOG_REDIS_URL   عداد الطلبات ومحاولات الدخول الفاشلة بـ Redis: يشتغل صح على اكثر من سيرفر ويبقى بعد إعادة التشغيل

ضد التخمين (دائماً شغال، حتى ويا FOG_RATE_LIMIT=0):
  - /auth/*: خمس محاولات فاشلة بالدقيقة لكل IP، وبعدها 429 (الدخول الناجح ما ينحسب)
  - كود MFA: خمس محاولات لكل مستخدم = قفل 15 دقيقة، من اي IP كان
  - إنذار brute_force_auth / brute_force_keys / recon_api_docs بلوحة المحلل (المصدر: api)
"""
import hmac
import os
import queue
import secrets
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

import fog_crypto
import storage

if fog_crypto.PRODUCTION:  # هنا مو بس run_server: حتى لو احد شغّل uvicorn مباشرة، ما يشتغل بدون المفاتيح
    fog_crypto.require_keys()

API_KEY = os.getenv("FOG_API_KEY", "")
RATE_LIMIT = int(os.getenv("FOG_RATE_LIMIT", "60"))
INGEST_RATE_LIMIT = int(os.getenv("FOG_INGEST_RATE_LIMIT", "240"))
INGEST_PATHS = {"/predict/batch", "/sites/batch", "/signatures/batch"}  # الأبواب اللي يستعملها الجامع
DEV_MODE = os.getenv("FOG_DEV_MODE", "") == "1"
REQUIRE_MFA = os.getenv("FOG_REQUIRE_MFA", "1") != "0"
BOOTSTRAP_TTL_SECONDS = 15 * 60
MFA_MAX_FAILURES, MFA_LOCK_SECONDS = 5, 15 * 60
AUTH_MAX_FAILURES, AUTH_WINDOW_SECONDS = 5, 60  # محاولات دخول فاشلة لكل IP على /auth/*
BAD_KEYS_ALERT = 10  # مفاتيح غلط *مختلفة* من نفس الـ IP بالدقيقة = تخمين (شاشة توكنها منتهي تعيد نفس المفتاح، فما تنحسب)
EVENT_COOLDOWN_SECONDS = 5 * 60  # إنذار واحد لكل (نوع، IP) كل 5 دقايق
DOCS_PATHS = {"/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"}
MAX_BODY_BYTES = 512 * 1024
WINDOW_SECONDS = 60
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}
OIDC = {k: os.getenv(f"FOG_OIDC_{k.upper()}", "") for k in ("issuer", "audience", "jwks_url")}
OIDC_ROLE_CLAIM = os.getenv("FOG_OIDC_ROLE_CLAIM", "fog_role")
# /changes: اللوحة تسأله كل ثانيتين (رقمين بس)، لو ينسجل يغرق سجل التدقيق بـ 40 ألف سطر باليوم لكل شاشة
UNAUDITED = {"/", "/health", "/ui", "/soc", "/favicon.ico", "/metrics", "/changes"}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    # بدون unsafe-inline لا للسكربت ولا للستايل: كلشي بملفات ui/*.js و ui/*.css. هذا أقوى من nonce (ماكو inline أصلاً)
    # والصفحات تبقى ملفات ثابتة. اللون المتغير ينحط من JS بـ element.style (مسموح)، مو بـ style="..." (ممنوع)
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
        "style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    ),
}


# ========== عداد الطلبات ==========
class MemoryLimiter:
    """بالذاكرة: يكفي لسيرفر واحد، ويتصفر مع إعادة التشغيل."""

    def __init__(self, limit, window=WINDOW_SECONDS):
        self.limit, self.window = limit, window
        self.recent = defaultdict(deque)

    def allow(self, who):
        now = time.monotonic()
        times = self.recent[who]
        while times and now - times[0] > self.window:
            times.popleft()
        if len(times) >= self.limit:
            return False
        times.append(now)
        return True


class RedisLimiter:
    """عداد مشترك بين كل السيرفرات: sliding window بـ sorted set (بدون قفزة الضعف عند حدود الدقيقة)."""

    def __init__(self, client, limit, window=WINDOW_SECONDS):
        self.client, self.limit, self.window = client, limit, window
        self.fallback = MemoryLimiter(limit, window)

    def allow(self, who):
        try:
            return self._allow(who)
        except Exception as error:  # Redis وكع: الحد يبقى شغال بذاكرة العملية بدل ما كل طلب يرجع 500
            print(f"WARNING: Redis rate limiter failed ({error}), using in-memory limit.", flush=True)
            return self.fallback.allow(who)

    def _allow(self, who):
        key, now = f"fog:rate:{who}", time.time()
        pipe = self.client.pipeline()
        pipe.zremrangebyscore(key, 0, now - self.window)
        pipe.zcard(key)
        _, count = pipe.execute()
        if count >= self.limit:
            return False
        pipe = self.client.pipeline()
        pipe.zadd(key, {f"{now}:{secrets.token_hex(4)}": now})
        pipe.expire(key, self.window * 2)
        pipe.execute()
        return True


def redis_client():
    url = os.getenv("FOG_REDIS_URL", "")
    if not url:
        return None
    try:
        import redis
        client = redis.Redis.from_url(url, socket_connect_timeout=2, socket_timeout=2)
        client.ping()
        return client
    except Exception as error:
        print(f"WARNING: Redis unavailable ({error}), falling back to in-memory state.", flush=True)
        return None


def make_limiter(limit):
    if limit <= 0:
        return None
    client = redis_client()
    return RedisLimiter(client, limit) if client else MemoryLimiter(limit)


# ========== عداد المحاولات الفاشلة (مشترك بـ Redis) ==========
class FailureTracker:
    """نافذة متحركة لكل مفتاح: {عنصر: وقته}. بـ Redis لو موجود (مشترك بين العمليات ويبقى بعد إعادة التشغيل)،
    وإلا بالذاكرة. اذا Redis وكع أثناء الشغل نكمل بالذاكرة: القفل يضعف (لكل عملية) بس ما يختفي."""
    MAX_KEYS = 50_000

    def __init__(self, client=None):
        self.client = client
        self.memory = {}  # key -> {member: ينتهي وقته}
        self.lock = threading.Lock()

    def _redis(self, action):
        if self.client is None:
            return None
        try:
            return action(self.client)
        except Exception as error:
            print(f"WARNING: Redis failure counter unavailable ({error}), using in-memory state.", flush=True)
            return None

    def add(self, key, member, window):
        """يضيف ويرجع العدد ويا الجديد، بخطوة ذرّية: مئة طلب متزامن كل واحد ياخذ رقم مختلف."""
        now = time.time()

        def action(r):
            k = f"fog:fail:{key}"
            pipe = r.pipeline()
            pipe.zremrangebyscore(k, "-inf", now - window)
            pipe.zadd(k, {member: now})
            pipe.zcard(k)
            pipe.expire(k, int(window) + 1)
            return pipe.execute()[2]

        count = self._redis(action)
        if count is not None:
            return count
        with self.lock:
            if len(self.memory) >= self.MAX_KEYS:  # ما يكبر للأبد: نمسح المنتهي بس، مو الأقفال الشغالة
                self.memory = {k: m for k, m in self.memory.items() if max(m.values(), default=0) > now}
            members = {m: end for m, end in self.memory.get(key, {}).items() if end > now}
            members[member] = now + window
            self.memory[key] = members
            return len(members)

    def discard(self, key, member):
        self._redis(lambda r: r.zrem(f"fog:fail:{key}", member))
        with self.lock:
            members = self.memory.get(key)
            if members:
                members.pop(member, None)
                if not members:
                    del self.memory[key]

    def clear(self, key):
        self._redis(lambda r: r.delete(f"fog:fail:{key}"))
        with self.lock:
            self.memory.pop(key, None)

    def reserve(self, key, limit, window):
        """يحجز محاولة *قبل* التحقق، حتى الطلبات المتزامنة ما تعبر الحد سوا. يرجع (رمز المحاولة، رقمها)،
        او (None، الرقم) اذا الحد خلص. المرفوضة ما تنحسب، فالمهاجم ما يقدر يمدد القفل على صاحب الحساب."""
        attempt = secrets.token_hex(8)
        count = self.add(key, attempt, window)
        if count > limit:
            self.discard(key, attempt)
            return None, count
        return attempt, count


FAILURES = FailureTracker()  # install() يربطه بـ Redis


def mfa_attempt(name):
    """رقم المحاولة (1..5)، او None اذا المستخدم مقفول. تنادى قبل فحص الكود."""
    attempt, count = FAILURES.reserve(f"mfa:{name}", MFA_MAX_FAILURES, MFA_LOCK_SECONDS)
    return count if attempt else None


def mfa_succeeded(name):
    FAILURES.clear(f"mfa:{name}")


# ========== إنذارات الهجوم على الـ API نفسه ==========
def security_event(kind, severity, ip, detail):
    """إنذار بلوحة المحلل (المصدر "api"). فشل التسجيل ما يأثر على الطلب."""
    if FAILURES.reserve(f"event:{kind}:{ip}", 1, EVENT_COOLDOWN_SECONDS)[0] is None:
        return
    try:
        storage.get_store().record_alert("api", kind, severity, ip, detail)
    except Exception as error:
        print(f"WARNING: security alert {kind} not recorded: {error}", flush=True)


def docs_config():
    """FastAPI(**docs_config()): خريطة الـ API (/docs، /redoc، /openapi.json) ما تنعرض بالإنتاج."""
    return {"docs_url": None, "redoc_url": None, "openapi_url": None} if fog_crypto.PRODUCTION else {}


# ========== توكن التأسيس (مرة وحدة) ==========
_bootstrap = {"token": None, "expires": 0.0}
# التوكن ينكتب بملف صلاحياته لصاحب العملية بس، مو بالـ logs (اللي يقراها docker logs او اي نظام تجميع سجلات)
BOOTSTRAP_FILE = os.getenv("FOG_BOOTSTRAP_FILE", os.path.join(fog_crypto.SECRETS_DIR, "bootstrap.token"))


def _remove_bootstrap_file():
    try:
        os.remove(BOOTSTRAP_FILE)
    except FileNotFoundError:
        pass


def new_bootstrap_token():
    _bootstrap["token"] = "boot_" + secrets.token_urlsafe(24)
    _bootstrap["expires"] = time.time() + BOOTSTRAP_TTL_SECONDS
    os.makedirs(os.path.dirname(BOOTSTRAP_FILE), exist_ok=True)
    fd = os.open(BOOTSTRAP_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(_bootstrap["token"] + "\n")
    return _bootstrap["token"]


def _bootstrap_valid(key, store):
    if _bootstrap["token"] and time.time() >= _bootstrap["expires"]:
        consume_bootstrap()  # انتهى: نمسحه من الذاكرة والقرص
    return bool(_bootstrap["token"] and key and hmac.compare_digest(key, _bootstrap["token"]) and not store.has_users())


def consume_bootstrap():
    _bootstrap["token"] = None
    _remove_bootstrap_file()


# ========== الهوية ==========
_jwks_client = None


def _oidc_user(token):
    """يتحقق من JWT صادر من مزود الهوية (التوقيع، المُصدر، الجمهور، الصلاحية الزمنية)."""
    global _jwks_client
    if not (OIDC["issuer"] and OIDC["jwks_url"]) or token.count(".") != 2:
        return None
    import jwt
    try:
        if _jwks_client is None:
            _jwks_client = jwt.PyJWKClient(OIDC["jwks_url"])
        key = _jwks_client.get_signing_key_from_jwt(token).key
        claims = jwt.decode(token, key, algorithms=["RS256", "ES256"], issuer=OIDC["issuer"],
                            audience=OIDC["audience"] or None,
                            options={"verify_aud": bool(OIDC["audience"]), "require": ["exp", "iss"]})
    except Exception:
        return None
    role = claims.get(OIDC_ROLE_CLAIM)
    if isinstance(role, list):  # بعض المزودين يرجعون قائمة أدوار
        role = max((r for r in role if r in ROLE_RANK), key=ROLE_RANK.get, default=None)
    if role not in ROLE_RANK:
        return None
    return {"name": claims.get("preferred_username") or claims.get("email") or claims.get("sub"), "role": role,
            "via": "oidc", "mfa": "mfa" in (claims.get("amr") or [])}


def _fog_token_user(token, store):
    claims = fog_crypto.read_token(token) if token.count(".") == 2 else None
    if not claims or claims.get("epoch") != store.security_epoch():
        return None
    user = store.get_user(claims["sub"])
    if not user or not user["active"] or user["role"] != claims["role"]:
        return None  # المستخدم تعطّل او تغيّرت صلاحيته بعد ما اخذ التوكن
    return {"name": claims["sub"], "role": claims["role"], "via": "token", "mfa": bool(claims.get("mfa"))}


def credential(request):
    key = request.headers.get("x-api-key", "")
    auth = request.headers.get("authorization", "")
    if not key and auth.lower().startswith("bearer "):
        key = auth[7:].strip()
    return key


def auth_configured(store):
    return bool(API_KEY or OIDC["issuer"] or store.has_users())


def identify(request):
    store = storage.get_store()
    key = credential(request)
    # compare_digest حتى ما يقدر يخمّن المفتاح حرف حرف من زمن الرد
    if API_KEY and key and hmac.compare_digest(key, API_KEY):
        return {"name": "env-admin", "role": "admin", "via": "FOG_API_KEY", "mfa": False}
    user = store.user_for_key(key)
    if user:
        return {"name": user["name"], "role": user["role"], "via": "api-key", "mfa": False,
                "mfa_enrolled": user["mfa_enrolled"]}
    user = (_fog_token_user(key, store) if key else None) or (_oidc_user(key) if key else None)
    if user:
        return user
    if _bootstrap_valid(key, store):
        return {"name": "bootstrap", "role": "admin", "via": "bootstrap", "mfa": True, "bootstrap": True}
    if DEV_MODE and not auth_configured(store):
        return {"name": "anonymous", "role": "admin", "via": "dev-mode", "mfa": True}
    return None


def require(role, allow_bootstrap=False, need_mfa=None):
    """FastAPI dependency: Depends(require("analyst")). عمليات admin تحتاج MFA افتراضياً."""
    need_mfa = (role == "admin" and REQUIRE_MFA) if need_mfa is None else need_mfa

    def check(request: Request):
        user = identify(request)
        if user is None:
            raise HTTPException(status_code=401, detail="Missing, expired or wrong API key / token.")
        request.state.user = user  # قبل فحص الصلاحية، حتى محاولة الوصول المرفوضة تنسجل باسم صاحبها
        if user.get("bootstrap") and not allow_bootstrap:
            raise HTTPException(status_code=403, detail="The bootstrap token can only create the first admin.")
        if ROLE_RANK[user["role"]] < ROLE_RANK[role]:
            raise HTTPException(status_code=403, detail=f"This action needs the '{role}' role.")
        if need_mfa and not user.get("mfa"):
            raise HTTPException(status_code=403, detail="This action needs MFA: get a short token from /auth/token "
                                                        "with your API key and authenticator code.")
        return user

    return check


# ========== سجل التدقيق خارج مسار الطلب ==========
_audit_queue = queue.Queue(maxsize=10000)


def _audit_worker():
    """يجمع السطور دفعات (لحد 500 او 0.5 ثانية) ويكتبها بمعاملة وحدة بدل معاملة لكل طلب."""
    while True:
        batch = [_audit_queue.get()]
        deadline = time.monotonic() + 0.5
        while len(batch) < 500:
            try:
                batch.append(_audit_queue.get(timeout=max(0.0, deadline - time.monotonic())))
            except queue.Empty:
                break
        try:
            storage.get_store().audit_many(batch)
        except Exception as error:  # فشل السجل ما يوقف الخدمة، بس ينطبع
            print(f"WARNING: audit log write failed ({len(batch)} lines): {error}", flush=True)
        finally:
            for _ in batch:
                _audit_queue.task_done()


threading.Thread(target=_audit_worker, daemon=True, name="fog-audit").start()


def flush_audit():
    """ينتظر لحد ما كل سطور التدقيق تنكتب (للاختبارات وعند الإطفاء)."""
    _audit_queue.join()


# ========== الـ middleware ==========
def _is_collector(user):
    """مفتاح صحيح بصلاحية analyst او أعلى. مفتاح مزيف او ناقص يرجع للحد العادي."""
    return bool(user and not user.get("bootstrap") and ROLE_RANK[user["role"]] >= ROLE_RANK["analyst"])


def install(app):
    limiter = make_limiter(RATE_LIMIT)
    ingest_limiter = make_limiter(INGEST_RATE_LIMIT)
    FAILURES.client = redis_client()

    def secure_headers(request, response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    @app.middleware("http")
    async def protect(request, call_next):
        t0 = time.perf_counter()
        # العنوان الحقيقي: uvicorn يقرأ X-Forwarded-For من FOG_TRUSTED_PROXIES بس (run_server.py)
        ip = request.client.host if request.client else "unknown"
        path = request.url.path
        login, login_key = None, f"auth:{ip}"

        def reject(status, detail):
            return secure_headers(request, JSONResponse({"detail": detail}, status_code=status))

        if request.method == "POST":
            try:
                length = int(request.headers.get("content-length", ""))
            except ValueError:
                return reject(411, "Content-Length is required.")
            if length > MAX_BODY_BYTES:
                return reject(413, "Request body is too large.")
            # العداد على المفتاح لو *صحيح* (حتى مستخدمين ورا نفس الـ NAT ما يأثرون على بعض) وإلا على الـ IP:
            # لو نحسب على اي مفتاح ينرسل، المهاجم يبدل مفتاح وهمي بكل طلب وياخذ عداد جديد كل مرة
            cred = credential(request)
            user = await run_in_threadpool(identify, request) if limiter and cred else None
            who = storage.hash_key(cred)[:16] if user else ip
            # الجامع يرسل المواقع كل ثانية: ياخذ عداد خاص بيه على أبواب الدفعات بس، والكل يبقون على الحد العادي
            if limiter and ingest_limiter and path in INGEST_PATHS and _is_collector(user):
                if not await run_in_threadpool(ingest_limiter.allow, "ingest:" + who):
                    return reject(429, "Too many requests, try again in a minute.")
            elif limiter and not await run_in_threadpool(limiter.allow, who):
                return reject(429, "Too many requests, try again in a minute.")
            if path.startswith("/auth/"):
                login, _ = await run_in_threadpool(FAILURES.reserve, login_key, AUTH_MAX_FAILURES, AUTH_WINDOW_SECONDS)
                if login is None:
                    await run_in_threadpool(security_event, "brute_force_auth", "high", ip,
                                            {"path": path, "failed_attempts": AUTH_MAX_FAILURES,
                                             "window_seconds": AUTH_WINDOW_SECONDS})
                    return reject(429, "Too many failed logins, try again in a minute.")
        response = await call_next(request)
        if login and response.status_code != 401:
            await run_in_threadpool(FAILURES.discard, login_key, login)  # مو محاولة فاشلة: ما تنحسب
        if response.status_code == 401 and (bad_key := credential(request)):
            bad = await run_in_threadpool(FAILURES.add, f"keys:{ip}", storage.hash_key(bad_key)[:16], WINDOW_SECONDS)
            if bad >= BAD_KEYS_ALERT:
                await run_in_threadpool(security_event, "brute_force_keys", "high", ip,
                                        {"path": path, "distinct_bad_keys": bad, "window_seconds": WINDOW_SECONDS})
        if fog_crypto.PRODUCTION and path.rstrip("/") in DOCS_PATHS:
            await run_in_threadpool(security_event, "recon_api_docs", "medium", ip,
                                    {"path": path, "user_agent": request.headers.get("user-agent", "")[:200]})
        secure_headers(request, response)
        if path in ("/ui", "/soc") or path.startswith("/static/"):
            # المتصفح يتأكد من النسخة كل مرة (ETag، رد صغير 304 لو ما تغيرت): بعد التحديث ما يخلط صفحة قديمة ويا سكربت جديد
            response.headers.setdefault("Cache-Control", "no-cache")
        if path not in UNAUDITED:
            user = getattr(request.state, "user", None) or {}
            try:
                _audit_queue.put_nowait((user.get("name"), user.get("role"), request.method, path,
                                         response.status_code, ip, (time.perf_counter() - t0) * 1000, time.time()))
            except queue.Full:
                print("WARNING: audit queue full - audit line dropped", flush=True)
        return response

    store = storage.get_store()
    if DEV_MODE and not auth_configured(store):
        print("WARNING: FOG_DEV_MODE=1 and no users - the API is OPEN. Never use this in production.", flush=True)
    elif not auth_configured(store):
        if not (_bootstrap["token"] and time.time() < _bootstrap["expires"]):
            new_bootstrap_token()
        print("=" * 72 + "\nNo users yet - every request is rejected until you create an admin.\n"
              f"One-time bootstrap token (valid 15 minutes, only for POST /users) is in:\n  {BOOTSTRAP_FILE}\n"
              "(readable only by this account; deleted when used or expired)\n"
              "or on this server:  python manage.py create-user admin admin\n" + "=" * 72, flush=True)
