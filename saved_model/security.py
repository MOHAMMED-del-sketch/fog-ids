# -*- coding: utf-8 -*-
"""
حماية الـ API نفسه (مو الموديل).

من وجهة نظر الهكر، اي endpoint مفتوح بدون حدود ممكن:
  - يتجرب عليه آلاف الصياغات بالدقيقة لحد ما يلگى وحدة تعدّي الـ Guard (brute force للـ prompt)
  - ينضرب بطلبات ضخمة تستهلك الذاكرة والـ CPU (DoS)
  - ينفتح داخل iframe بموقع ثاني (clickjacking)
ومن وجهة نظر الشركة: لازم نعرف منو سوّى شنو (سجل تدقيق)، وكل شخص يشوف ويسوي بس اللي يخصه (صلاحيات).

الصلاحيات (كل وحدة تشمل اللي قبلها):
  viewer   يشوف الإنذارات والحوادث
  analyst  يفحص (predict / chat / scan)، يعلّم الإنذار صح او كاذب، يغيّر حالة الحادثة
  admin    يدير المستخدمين، يشوف سجل التدقيق، يدرّب خط الأساس

طرق الدخول:
  1) مفتاح لكل مستخدم:  python manage.py create-user ahmed analyst  -> هيدر X-API-Key او Authorization: Bearer
  2) SSO عبر OIDC (Azure AD / Okta / Keycloak / Google): يقبل JWT موقّع من مزود الهوية
       FOG_OIDC_ISSUER, FOG_OIDC_AUDIENCE, FOG_OIDC_JWKS_URL, FOG_OIDC_ROLE_CLAIM (الافتراضي fog_role)
  3) FOG_API_KEY (القديم): مفتاح واحد بصلاحية admin، باقي للتوافق
اذا ماكو اي طريقة مضبوطة، الـ API يشتغل مفتوح (وضع التطوير) وينبّه بالـ log. FOG_REQUIRE_AUTH=1 يمنع هذا.

باقي الإعدادات:
  FOG_RATE_LIMIT  طلبات POST بالدقيقة لكل مستخدم/IP (الافتراضي 60، و 0 يلغي الحد؛ مثلاً وقت فحص garak)
  FOG_REDIS_URL   لو انضبط، عداد الطلبات ينحفظ بـ Redis فيشتغل صح على اكثر من سيرفر ويبقى بعد إعادة التشغيل
"""
import hmac
import os
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

import storage

API_KEY = os.getenv("FOG_API_KEY", "")
RATE_LIMIT = int(os.getenv("FOG_RATE_LIMIT", "60"))
REQUIRE_AUTH = os.getenv("FOG_REQUIRE_AUTH", "") == "1"
MAX_BODY_BYTES = 512 * 1024
WINDOW_SECONDS = 60
ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}
OIDC = {k: os.getenv(f"FOG_OIDC_{k.upper()}", "") for k in ("issuer", "audience", "jwks_url")}
OIDC_ROLE_CLAIM = os.getenv("FOG_OIDC_ROLE_CLAIM", "fog_role")
UNAUDITED = {"/", "/ui", "/favicon.ico"}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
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
    """عداد مشترك بين كل السيرفرات (fixed window بـ INCR + EXPIRE)."""

    def __init__(self, url, limit, window=WINDOW_SECONDS):
        import redis
        self.client = redis.Redis.from_url(url)
        self.limit, self.window = limit, window

    def allow(self, who):
        key = f"fog:rate:{who}:{int(time.time() // self.window)}"
        count = self.client.incr(key)
        if count == 1:
            self.client.expire(key, self.window * 2)
        return count <= self.limit


def make_limiter(limit):
    if limit <= 0:
        return None
    url = os.getenv("FOG_REDIS_URL", "")
    if url:
        try:
            limiter = RedisLimiter(url, limit)
            limiter.client.ping()
            return limiter
        except Exception as error:
            print(f"WARNING: Redis unavailable ({error}), rate limit falls back to memory.", flush=True)
    return MemoryLimiter(limit)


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
            "via": "oidc"}


def _credential(request):
    key = request.headers.get("x-api-key", "")
    auth = request.headers.get("authorization", "")
    if not key and auth.lower().startswith("bearer "):
        key = auth[7:].strip()
    return key


def auth_configured(store):
    return bool(API_KEY or OIDC["issuer"] or store.has_users())


def identify(request):
    """يرجع المستخدم او None. وضع التطوير (ماكو اي طريقة دخول مضبوطة) يرجع مستخدم مجهول بصلاحية admin."""
    store = storage.get_store()
    key = _credential(request)
    # compare_digest حتى ما يقدر يخمّن المفتاح حرف حرف من زمن الرد
    if API_KEY and key and hmac.compare_digest(key, API_KEY):
        return {"name": "env-admin", "role": "admin", "via": "FOG_API_KEY"}
    user = store.user_for_key(key) or _oidc_user(key)
    if user:
        return user
    if not REQUIRE_AUTH and not auth_configured(store):
        return {"name": "anonymous", "role": "admin", "via": "dev-mode"}
    return None


def require(role):
    """FastAPI dependency: Depends(require("analyst"))."""

    def check(request: Request):
        user = identify(request)
        if user is None:
            raise HTTPException(status_code=401, detail="Missing or wrong API key / token.")
        request.state.user = user  # قبل فحص الصلاحية، حتى محاولة الوصول المرفوضة تنسجل باسم صاحبها
        if ROLE_RANK[user["role"]] < ROLE_RANK[role]:
            raise HTTPException(status_code=403, detail=f"This action needs the '{role}' role.")
        return user

    return check


# ========== الـ middleware ==========
def install(app):
    limiter = make_limiter(RATE_LIMIT)

    def reject(status, detail):
        return JSONResponse({"detail": detail}, status_code=status, headers=SECURITY_HEADERS)

    @app.middleware("http")
    async def protect(request, call_next):
        t0 = time.perf_counter()
        ip = request.client.host if request.client else "unknown"
        if request.method == "POST":
            try:
                length = int(request.headers.get("content-length", ""))
            except ValueError:
                return reject(411, "Content-Length is required.")
            if length > MAX_BODY_BYTES:
                return reject(413, "Request body is too large.")
            # العداد على المفتاح لو موجود (حتى مستخدمين ورا نفس الـ NAT ما يأثرون على بعض) وإلا على الـ IP
            who = storage.hash_key(_credential(request))[:16] if _credential(request) else ip
            if limiter and not await run_in_threadpool(limiter.allow, who):
                return reject(429, "Too many requests, try again in a minute.")
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if request.url.path not in UNAUDITED:
            user = getattr(request.state, "user", None) or {}
            try:
                await run_in_threadpool(storage.get_store().audit, user.get("name"), user.get("role"),
                                        request.method, request.url.path, response.status_code, ip,
                                        (time.perf_counter() - t0) * 1000)
            except Exception as error:  # فشل السجل ما يوقف الخدمة، بس ينطبع
                print(f"WARNING: audit log write failed: {error}", flush=True)
        return response

    if not auth_configured(storage.get_store()):
        msg = "no users, FOG_API_KEY or OIDC configured"
        if REQUIRE_AUTH:
            print(f"WARNING: {msg} and FOG_REQUIRE_AUTH=1 - every protected request will be rejected.", flush=True)
        else:
            print(f"WARNING: {msg} - DEV MODE, the API is open. Create a user: python manage.py create-user NAME admin",
                  flush=True)
