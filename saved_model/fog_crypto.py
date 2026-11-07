# -*- coding: utf-8 -*-
"""
التشفير المشترك:
  - تشفير الحقول الحساسة بقاعدة البيانات (نصوص الإيميلات، رسائل المحادثة، أسرار MFA) بـ AES-256-GCM.
    المفتاح من FOG_DATA_KEY (32 بايت base64). بدونه ينولد مفتاح ويتخزن بـ secrets/data.key (للتطوير فقط؛
    بالإنتاج حطه بمدير أسرار مثل Vault / AWS KMS / Azure Key Vault، لأن اللي يسرق القاعدة والمفتاح سوا يقرأ كلشي).
  - TOTP (RFC 6238) للتحقق الثنائي: نفس تطبيقات Google Authenticator / Microsoft Authenticator.
  - توكنات دخول قصيرة (JWT، 15 دقيقة): المفتاح الطويل ينبدل بتوكن قصير، فالمسروق ينتهي بسرعة.
"""
import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading
import time
import urllib.parse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
SECRETS_DIR = os.getenv("FOG_SECRETS_DIR", os.path.join(HERE, "secrets"))
PREFIX = "enc1:"
_lock = threading.Lock()
_keys = {}


PRODUCTION = os.getenv("FOG_ENV", "") == "production"


_vault_cache = {}


def _read_file(path):
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def _vault_request(addr, path, token=None, body=None):
    import json
    import ssl
    import urllib.request
    cafile = os.getenv("VAULT_CACERT", "")
    context = ssl.create_default_context(cafile=cafile or None)  # شهادة Vault من CA داخلي: نثق بيه هو بس
    headers = {"X-Vault-Token": token} if token else {}
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{addr.rstrip('/')}/v1/{path.strip('/')}", data=data, headers=headers)
    https = addr.startswith("https://")
    with urllib.request.urlopen(req, timeout=10, context=context if https else None) as r:  # nosec B310 - https او localhost بس
        raw = r.read()
        return json.loads(raw) if raw.strip() else {}  # Vault يرد 204 بدون محتوى على اغلب الكتابات


def _vault_token(addr):
    """الدخول للـ Vault، بالترتيب:
    AppRole (VAULT_ROLE_ID + VAULT_SECRET_ID_FILE): الطريقة المعتمدة للخدمات. التوكن قصير وينسحب، وصلاحيته قراءة
                 مسار FOG IDS بس. والـ secret_id بملف مو بمتغير بيئة (المتغيرات تبين بـ docker inspect و /proc).
    VAULT_TOKEN_FILE او VAULT_TOKEN: توكن ثابت (للتجربة)."""
    role_id = os.getenv("VAULT_ROLE_ID", "") or (os.getenv("VAULT_ROLE_ID_FILE") and _read_file(os.environ["VAULT_ROLE_ID_FILE"]))
    if role_id:
        secret_id = _read_file(os.environ["VAULT_SECRET_ID_FILE"])
        return _vault_request(addr, "auth/approle/login", body={"role_id": role_id, "secret_id": secret_id})["auth"]["client_token"]
    if os.getenv("VAULT_TOKEN_FILE"):
        return _read_file(os.environ["VAULT_TOKEN_FILE"])
    return os.getenv("VAULT_TOKEN", "")


def vault_configured():
    return bool(os.getenv("VAULT_ADDR") and os.getenv("FOG_VAULT_PATH"))


def _vault_secret(name):
    """HashiCorp Vault (KV v2) بدون مكتبات: VAULT_ADDR, FOG_VAULT_PATH (مثل secret/data/fog-ids) + طريقة دخول فوق.
    المفتاح بالـ Vault بنفس اسم المتغير (FOG_DATA_KEY ...). بهيج المفاتيح مو على نفس السيرفر ويا القاعدة.
    تنقرأ كلها بطلب واحد وتبقى بذاكرة العملية بس (ما تنكتب على القرص). اذا الـ Vault مقفول (sealed) او ما يرد
    او الدخول فشل: خطأ، فالخادم بالإنتاج ما يشتغل (require_keys)."""
    if not vault_configured():
        return None
    addr, path = os.environ["VAULT_ADDR"], os.environ["FOG_VAULT_PATH"]
    if not addr.startswith("https://") and not addr.startswith(("http://127.0.0.1", "http://localhost")):
        raise ValueError("VAULT_ADDR must be https://")
    if "data" not in _vault_cache:
        token = _vault_token(addr)
        if not token:
            raise RuntimeError("VAULT_ADDR is set but no Vault login (VAULT_ROLE_ID + VAULT_SECRET_ID_FILE, or VAULT_TOKEN_FILE)")
        data = _vault_request(addr, path, token=token)["data"]
        _vault_cache["data"] = data.get("data", data)
    return _vault_cache["data"].get(name)


def _load_key(env, filename):
    """مفتاح 32 بايت، بالترتيب: متغير البيئة -> Vault -> ملف محلي (التطوير فقط؛ بالإنتاج FOG_ENV=production يرفض)."""
    with _lock:
        if env in _keys:
            return _keys[env]
        value = os.getenv(env, "") or _vault_secret(env)
        if value:
            key = base64.b64decode(value)
        elif PRODUCTION:
            raise RuntimeError(f"{env} is missing: in production set it in the environment or in Vault "
                               "(FOG_ENV=production never stores keys next to the database)")
        else:
            path = os.path.join(SECRETS_DIR, filename)
            if os.path.exists(path):
                with open(path, "rb") as f:
                    key = base64.b64decode(f.read().strip())
            else:
                key = secrets.token_bytes(32)
                os.makedirs(SECRETS_DIR, exist_ok=True)
                with open(path, "wb") as f:
                    f.write(base64.b64encode(key))
                print(f"WARNING: {env} not set - generated {path}. In production keep it in a secret manager.", flush=True)
        if len(key) != 32:
            raise ValueError(f"{env} must be 32 bytes (base64)")
        _keys[env] = key
        return key


REQUIRED_KEYS = {"FOG_DATA_KEY": "data.key", "FOG_JWT_KEY": "jwt.key", "FOG_AUDIT_KEY": "audit.key"}


def key_problems():
    """يحمّل كل المفاتيح هسه ويرجّع قائمة المشاكل (فاضية = كلشي تمام).
    بدون هذا الفحص الخادم بالإنتاج يشتغل عادي ويخدم الطلبات وسجل التدقيق يضيع بصمت لحد ما ينطلب المفتاح."""
    problems = []
    for env, filename in REQUIRED_KEYS.items():
        try:
            _load_key(env, filename)
        except Exception as error:  # ناقص، مو base64، طوله غلط، او Vault ما يرد
            problems.append(f"{env}: {error}")
    return problems


def require_keys():
    """بالإنتاج: الخادم ما يشتغل اذا اي مفتاح ناقص او غلط (fail-closed)."""
    problems = key_problems()
    if problems:
        raise SystemExit("refusing to start - encryption keys are not usable:\n  " + "\n  ".join(problems))


def encrypt(text):
    if text is None:
        return None
    nonce = secrets.token_bytes(12)
    data = AESGCM(_load_key("FOG_DATA_KEY", "data.key")).encrypt(nonce, str(text).encode("utf-8"), None)
    return PREFIX + base64.b64encode(nonce + data).decode("ascii")


def decrypt(value):
    """القيم القديمة (قبل التشفير) ترجع مثل ما هي. اي تلاعب بالنص المشفر يفشل (GCM يتحقق من السلامة)."""
    if value is None or not str(value).startswith(PREFIX):
        return value
    raw = base64.b64decode(value[len(PREFIX):])
    return AESGCM(_load_key("FOG_DATA_KEY", "data.key")).decrypt(raw[:12], raw[12:], None).decode("utf-8")


def audit_mac(data):
    """HMAC-SHA256 بمفتاح سري (FOG_AUDIT_KEY): اللي عنده القاعدة بدون المفتاح ما يقدر يعيد حساب سلسلة التدقيق."""
    return hmac.new(_load_key("FOG_AUDIT_KEY", "audit.key"), data, hashlib.sha256).hexdigest()


# ========== TOTP ==========
def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp(secret, at=None, step=30, digits=6):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((at if at is not None else time.time()) // step)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** digits
    return str(code).zfill(digits)


def verify_totp(secret, code, window=1):
    """يقبل الكود الحالي ± 30 ثانية (فرق ساعة الموبايل)."""
    if not secret or not code or not str(code).isdigit():
        return False
    now = time.time()
    return any(hmac.compare_digest(totp(secret, now + i * 30), str(code)) for i in range(-window, window + 1))


def totp_uri(secret, name, issuer="FOG IDS"):
    label = urllib.parse.quote(f"{issuer}:{name}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={urllib.parse.quote(issuer)}"


# ========== توكنات الدخول القصيرة ==========
TOKEN_TTL_SECONDS = int(os.getenv("FOG_TOKEN_TTL_SECONDS", "900"))
ISSUER = "fog-ids"


def issue_token(name, role, mfa, epoch):
    import jwt
    now = int(time.time())
    claims = {"iss": ISSUER, "sub": name, "role": role, "mfa": bool(mfa), "iat": now, "exp": now + TOKEN_TTL_SECONDS,
              "epoch": epoch}  # epoch: زر الطوارئ يرفعه فكل التوكنات القديمة تبطل
    return jwt.encode(claims, _load_key("FOG_JWT_KEY", "jwt.key"), algorithm="HS256")


def read_token(token):
    import jwt
    try:
        return jwt.decode(token, _load_key("FOG_JWT_KEY", "jwt.key"), algorithms=["HS256"], issuer=ISSUER,
                          options={"require": ["exp", "iat", "sub", "role"]})
    except Exception:
        return None
