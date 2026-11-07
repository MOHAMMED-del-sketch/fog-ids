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


def _vault_secret(name):
    """HashiCorp Vault (KV v2) بدون مكتبات: VAULT_ADDR, VAULT_TOKEN, FOG_VAULT_PATH (مثل secret/data/fog-ids).
    المفتاح بالـ Vault بنفس اسم المتغير (FOG_DATA_KEY ...). بهيج المفاتيح مو على نفس السيرفر ويا القاعدة."""
    addr, token, path = os.getenv("VAULT_ADDR", ""), os.getenv("VAULT_TOKEN", ""), os.getenv("FOG_VAULT_PATH", "")
    if not (addr and token and path):
        return None
    if not addr.startswith("https://") and not addr.startswith(("http://127.0.0.1", "http://localhost")):
        raise ValueError("VAULT_ADDR must be https://")
    import json
    import urllib.request
    req = urllib.request.Request(f"{addr.rstrip('/')}/v1/{path.strip('/')}", headers={"X-Vault-Token": token})
    with urllib.request.urlopen(req, timeout=10) as r:  # nosec B310 - محصور بـ https فوق
        data = json.loads(r.read())["data"]
    return data.get("data", data).get(name)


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
