# -*- coding: utf-8 -*-
"""
جدار حماية HTTP (WAF) قدام مسارات FOG. كل طلب يمر بطبقتين قبل ما يوصل للمسار:
  1) قواعد: regex واحد مجمّع لهجمات معروفة (SQLi، XSS، path traversal، command injection، Log4Shell، SSTI،
     SSRF، أدوات الفحص، ومسارات الاستطلاع مثل /.env و /wp-admin). تطابق = حظر فوري.
  2) ML: موديل char n-gram + Logistic Regression (train_waf_model.py) على الـ URL (المسار + query)، للهجمات
     اللي ما تطابق قاعدة. الجسم ما يدخل الموديل (تدرب على URLs بس)، تحميه القواعد.
       p >= FOG_WAF_ML_BLOCK              -> حظر
       FOG_WAF_ML_REVIEW <= p < BLOCK     -> يمر، وينسجل إنذار low للمراجعة
     الموديل ينحسب بـ Python مباشرة (قاموس أوزان) بدل sklearn: نفس النتيجة، بس عشرات الميكروثانية بدل مئات.

شنو ينفحص:
  - المسار والـ query string (بعد فك الترميز لحد 3 مرات: %2527 -> %27 -> ')
  - User-Agent بكل القواعد، وباقي الهيدرات بقواعد Log4Shell و Shellshock بس (ماكو Authorization/Cookie)
  - جسم الطلب (قيم JSON النصية)، الا المسارات اللي جسمها بيانات تنحلل: /predict فيه سجلات هجمات، و /scan و /chat
    فيهن نصوص ممكن تكون هجوم بقصد. هذني نفحص مسارهن وهيدراتهن بس (FOG_WAF_BODY_EXEMPT).

FOG_ENFORCEMENT_MODE=monitor: نسجل كل شي بس ما نحظر. الحظر ينسجل بـ /alerts كمصدر "waf".
"""
import functools
import html
import json
import math
import os
import re
import threading
import time
from urllib.parse import unquote_plus

import joblib
from starlette.concurrency import run_in_threadpool

import storage
from mlops import METRICS

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.getenv("FOG_WAF_MODEL", os.path.join(HERE, "waf_model.pkl"))
ENFORCEMENT_MODE = os.getenv("FOG_ENFORCEMENT_MODE", "strict").strip().lower()
BODY_EXEMPT = tuple(p.strip() for p in os.getenv(
    "FOG_WAF_BODY_EXEMPT", "/predict,/scan,/chat,/alerts/,/labels/").split(",") if p.strip())
MAX_INSPECT_CHARS = 16 * 1024  # الهجوم الحقيقي بأول الجسم؛ نص ضخم يبطّئ الـ regex بلا فايدة
ML_MAX_CHARS = 1000
ALERT_COOLDOWN = 30.0  # نفس الجهاز ونفس نوع الهجوم: إنذار واحد كل 30 ثانية (فيضان طلبات ما يغرق قاعدة البيانات)
SECRET_HEADERS = {"authorization", "cookie", "x-api-key", "proxy-authorization"}

_WS = re.compile(r"\s+")


def normalize(text):
    """نفس المعالجة بالتدريب والتشغيل. فك ترميز URL متكرر (المهاجم يرمّز مرتين حتى يعبر الفلاتر) ثم HTML.
    كل خطوة تنتخطى اذا رمزها مو موجود: اغلب الطلبات ما بيها % ولا & فتكلف ميكروثانية بس."""
    for _ in range(3):
        if "%" not in text and "+" not in text:
            break
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    if "&" in text:
        text = html.unescape(text)
    return _WS.sub(" ", text).lower()


# ========== الطبقة 1: القواعد ==========
# كل قاعدة = (regex, نصوص لازم وحدة منها تكون موجودة). فحص "in" بـ C اسرع بكثير من regex على كل حرف، فالـ regex
# يشتغل بس لو مفتاحه موجود. بدون هذا: جسم 8KB كان ياخذ 7ms، وبيه اقل من 0.2ms
_CMD_STRONG = r"whoami|uname|wget|curl|netcat|ncat|nc|bash|zsh|powershell|cmd(?:\.exe)?|chmod|nslookup"
_CMD_WEAK = r"id|ls|cat|echo|ping|sleep|rm|sh|pwd|python\d?|perl|php|ruby"
_QUOTES = ("'", '"')
_SEPARATORS = (";", "|", "&", "`", "$(")
RULES = {
    "sqli": [
        (r"\bunion\b[\s(/*]+(?:all\b[\s(]+)?(?:distinct\b[\s(]+)?select\b", ("union",)),
        (r"['\"]\s*\)?\s*(?:or|and|xor)\s+\(?['\"]?\w+['\"]?\s*(?:=|<|>|\blike\b)\s*\(?['\"]?\w+", _QUOTES),
        (r"['\"]\s*\)?\s*(?:--|#|/\*)", _QUOTES),
        (r";\s*(?:drop|delete|truncate|insert|update|alter|create|exec|execute|shutdown|declare)\b\s+\w", (";",)),
        (r"\b(?:pg_)?sleep\s*\(\s*\d|\bbenchmark\s*\(\s*\d|\bwaitfor\s+delay\s+['\"]|dbms_pipe\.receive_message",
         ("sleep", "benchmark", "waitfor", "dbms_pipe")),
        (r"\binformation_schema\b|\bsysobjects\b|\bxp_cmdshell\b|\bload_file\s*\(|\binto\s+(?:out|dump)file\b"
         r"|@@version\b|\bextractvalue\s*\(|\bupdatexml\s*\(",
         ("information_schema", "sysobjects", "xp_cmdshell", "load_file", "file", "@@version", "extractvalue",
          "updatexml")),
    ],
    "xss": [
        (r"<\s*/?\s*script\b", ("script",)),
        (r"\b(?:java|vb)script\s*:", ("script",)),
        (r"<[^<>]{0,300}?\bon[a-z]{3,}\s*=", ("<",)),
        (r"<\s*(?:iframe|object|embed|svg|math|base|meta|link|form|body|img)\b[^<>]{0,300}?"
         r"(?:src|href|data|action)\s*=", ("<",)),
        (r"\bsrcdoc\s*=|document\.(?:cookie|domain|write)\b|\bstring\.fromcharcode\b|\bexpression\s*\(",
         ("srcdoc", "document.", "fromcharcode", "expression")),
    ],
    "path_traversal": [
        (r"\.\.[/\\]", ("../", "..\\")),
        (r"/etc/(?:passwd|shadow|hosts|group)\b|/proc/self/|\bc:\\windows\\|\b(?:boot|win)\.ini\b",
         ("/etc/", "/proc/", "c:\\", ".ini")),
        (r"\x00", ("\x00",)),
        (r"\b(?:php|file|expect|zip|phar|gopher|dict|jar)://", ("://",)),
    ],
    "command_injection": [
        (rf"(?:[;|&`]|\$\()\s*(?:{_CMD_STRONG})\b", _SEPARATORS),
        (rf"(?:[;|`]|&&|\$\()\s*(?:{_CMD_WEAK})\b(?:\s|$|[;|&)`])", _SEPARATORS),
        (r"\$\{?ifs|/bin/(?:ba)?sh\b|\bcmd(?:\.exe)?\s+/c\b", ("ifs", "/bin/", "cmd")),  # $IFS بدل المسافة
        (r"\(\s*\)\s*\{\s*:\s*;\s*\}", ("(",)),  # Shellshock
    ],
    "code_injection": [
        (r"\$\{\s*(?:jndi|lower|upper|env|sys|java)\s*:", ("${",)),  # Log4Shell
        (r"\{\{[^}]{0,60}(?:\d\s*\*\s*\d|__class__|config|self\.|request\.)[^}]{0,60}\}\}", ("{{",)),  # SSTI
        (r"\{%\s*(?:import|include|exec)\b|__(?:class|globals|builtins|subclasses|mro|import)__", ("{%", "__")),
        (r"<!entity\b|<!doctype[^<>]{0,300}?\[", ("<!",)),  # XXE
    ],
    "ssrf": [(r"169\.254\.169\.254|metadata\.google\.internal|\b100\.100\.100\.200\b",
              ("169.254", "metadata.google", "100.100.100"))],
}
COMPILED = [(cat, re.compile(rx), triggers) for cat, rules in RULES.items() for rx, triggers in rules]
HEADER_RULES = [r for r in COMPILED if r[2] in (("${",), ("(",))]  # Log4Shell و Shellshock


def _trigger_index(rules):
    """مفتاح -> القواعد اللي تحتاجه. نفحص كل مفتاح مرة وحدة بدل مرة لكل قاعدة."""
    index = {}
    for i, (_, _, triggers) in enumerate(rules):
        for t in triggers:
            index.setdefault(t, []).append(i)
    return list(index.items())


TRIGGERS = {id(COMPILED): _trigger_index(COMPILED), id(HEADER_RULES): _trigger_index(HEADER_RULES)}
# بس على المسار: FOG ما بيه PHP ولا WordPress ولا ملفات تنفيذية، فهذني دايماً استطلاع (Nikto وامثاله)
RECON_PATH = re.compile(r"/\.(?:env|git|svn|hg|htaccess|htpasswd|ds_store|aws)\b|/wp-(?:admin|login|content|includes)"
                        r"|/phpmyadmin|/cgi-bin/|/actuator\b|/server-status"
                        r"|\.(?:php\d?|asp|aspx|jsp|cgi|pl|exe|dll|sh|bat|cmd|ini|bak|old|sql|swp|cfm|nsf)$")
PLAIN_PATH = re.compile(r"[a-z0-9/_.\-]*")
SCANNER_UA = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|openvas|wpscan|dirbuster|gobuster|ffuf"
                        r"|wfuzz|nuclei|hydra|havij|netsparker|arachni|w3af|commix|xsstrike|jaeles")


def match_rules(text, rules=COMPILED):
    candidates = {i for t, ids in TRIGGERS[id(rules)] if t in text for i in ids}
    for i in sorted(candidates):  # بنفس ترتيب RULES حتى السبب يطلع ثابت
        if rules[i][1].search(text):
            return rules[i][0]
    return None


# User-Agent وباقي الهيدرات تتكرر بين الطلبات (نفس المتصفح، نفس العميل): نحسبها مرة
@functools.lru_cache(maxsize=4096)
def _header_attack(raw):
    # Log4Shell يحتاج "${" و Shellshock يحتاج "(": هيدر بدونهم ما يحتاج معالجة اصلاً
    return ("$" in raw or "(" in raw) and match_rules(normalize(raw), HEADER_RULES) is not None


@functools.lru_cache(maxsize=4096)
def _check_user_agent(raw):
    ua = normalize(raw)
    if SCANNER_UA.search(ua):
        return "scanner"
    if _header_attack(raw):
        return "header_injection"
    return match_rules(ua)


# ========== الطبقة 2: ML ==========
def ngrams(text, sizes=(1, 2, 3)):
    """نفس الـ analyzer بالتدريب. الطول محدود حتى الزمن يبقى ثابت."""
    text = text[:ML_MAX_CHARS]
    return {text[i:i + n] for n in sizes for i in range(len(text) - n + 1)}


class Scorer:
    """Logistic Regression على متجه binary بتطبيع L2 = intercept + (مجموع أوزان الـ n-grams الموجودة) / جذر عددها."""

    def __init__(self, bundle):
        self.weights, self.bias = bundle["weights"], bundle["bias"]
        self.sizes = tuple(bundle["ngram_sizes"])
        self.review, self.block = bundle["review_threshold"], bundle["block_threshold"]

    def score(self, text):
        hits = [w for g in ngrams(text, self.sizes) if (w := self.weights.get(g)) is not None]
        z = self.bias + (sum(hits) / math.sqrt(len(hits)) if hits else 0.0)
        return 1.0 / (1.0 + math.exp(-z))


def load_scorer(path=MODEL_PATH):
    if not os.path.exists(path):
        print(f"WARNING: {path} missing - WAF runs rules only (train it: python train_waf_model.py)", flush=True)
        return None
    try:
        scorer = Scorer(joblib.load(path))
    except Exception as error:  # ملف تالف = قواعد بس، مو سيرفر واكف
        print(f"WARNING: WAF model not loaded ({error}) - WAF runs rules only", flush=True)
        return None
    scorer.review = float(os.getenv("FOG_WAF_ML_REVIEW", scorer.review))
    scorer.block = float(os.getenv("FOG_WAF_ML_BLOCK", scorer.block))
    return scorer


SCORER = load_scorer()


# ========== القرار ==========
def _body_strings(body, content_type):
    """قيم JSON النصية (المفاتيح ويا القيم). JSON يرمّز < و ' احياناً (\\u003c)، فنحلله بدل ما نقرأ النص الخام."""
    text = body[:MAX_INSPECT_CHARS * 4].decode("utf-8", errors="replace")
    if "json" in content_type:
        try:
            out = []
            stack = [json.loads(text)]
            while stack:
                v = stack.pop()
                if isinstance(v, dict):
                    out.extend(k for k in v if isinstance(k, str))
                    stack.extend(v.values())
                elif isinstance(v, list):
                    stack.extend(v)
                elif isinstance(v, str):
                    out.append(v)
            return "\n".join(out)[:MAX_INSPECT_CHARS]
        except ValueError:
            pass
    return text[:MAX_INSPECT_CHARS]


def inspect(path, query, headers, body_text=""):
    """يرجع (category, ml_probability). category = None يعني ماكو قاعدة طابقت."""
    clean_path = normalize(path)
    if RECON_PATH.search(clean_path):
        return "recon", None
    url = (clean_path + "?" + normalize(query))[:MAX_INSPECT_CHARS] if query else clean_path
    if ua_hit := _check_user_agent(headers.get("user-agent", "")[:1000]):
        return ua_hit, None
    for name, value in headers.items():
        if name not in SECRET_HEADERS and name != "user-agent" and _header_attack(value[:2000]):
            return "header_injection", None
    for text in (url, normalize(body_text) if body_text else ""):
        if text and (category := match_rules(text)):
            return category, None
    # الموديل تدرب على URLs (تبدي بـ /). قيم الجسم القصيرة ("code", "123456") برة اللي يعرفه ونتيجته عشوائية
    # (جربناها: 0.92 على كود MFA سليم)، فالجسم تحميه القواعد بس.
    # مسارات FOG كلها حروف وارقام و / بس: مسار عادي بدون query ما يحتاج الموديل (يبقى الطلب ~5µs).
    # بيانات الهجمات بيها 9 آلاف هجوم بالمسار نفسه (/<meta ...>، %7cecho$ifs...) فأي رمز غريب يدخل الموديل
    if SCORER is None or (not query and PLAIN_PATH.fullmatch(clean_path)):
        return None, None
    return None, SCORER.score(url)


_last_alert = {}
_alert_lock = threading.Lock()


def _record(ip, kind, severity, detail):
    key, now = (ip, kind), time.monotonic()
    with _alert_lock:
        if now - _last_alert.get(key, -ALERT_COOLDOWN) < ALERT_COOLDOWN:
            return
        _last_alert[key] = now
        if len(_last_alert) > 50_000:  # ما يكبر للأبد مع عناوين مزوّرة
            _last_alert.clear()
    try:
        storage.get_store().record_alert("waf", kind, severity, ip, detail)
    except Exception as error:  # فشل التسجيل ما يفتح الباب ولا يوقف الحظر
        print(f"WARNING: WAF alert not recorded: {error}", flush=True)


async def _send_json(send, status, payload):
    body = json.dumps(payload).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
    await send({"type": "http.response.body", "body": body})


class WAFMiddleware:
    """ASGI خام بدل @app.middleware: اسرع، ونقدر نقرأ الجسم ونرجعه للمسار بدون ما ينقرأ مرتين من الشبكة."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        t0 = time.perf_counter()
        path = scope["path"]
        query = scope.get("query_string", b"").decode("latin-1")
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        body_text, replay = "", receive
        if scope["method"] in ("POST", "PUT", "PATCH") and not path.startswith(BODY_EXEMPT):
            messages, chunks, size = [], [], 0
            while True:
                message = await receive()
                messages.append(message)
                if message["type"] != "http.request":
                    break
                chunks.append(message.get("body", b""))
                size += len(chunks[-1])
                if not message.get("more_body") or size > MAX_INSPECT_CHARS * 4:
                    break
            body_text = _body_strings(b"".join(chunks), headers.get("content-type", ""))
            pending = iter(messages)

            async def replay():
                return next(pending, None) or await receive()

        category, p = inspect(path, query, headers, body_text)
        if category is None and p is not None and p >= SCORER.block:
            category = "ml_detected"
        decision = "block" if category else "review" if p is not None and p >= SCORER.review else "allow"
        METRICS.inc("fog_waf_requests_total", {"decision": decision, "layer": "ml" if category == "ml_detected"
                                               else "rules" if category else "none"})
        METRICS.inc("fog_waf_inspect_seconds_total", value=time.perf_counter() - t0)
        if decision != "allow":
            ip = scope["client"][0] if scope.get("client") else "unknown"
            detail = {"method": scope["method"], "path": path[:300], "query": query[:500],
                      "user_agent": headers.get("user-agent", "")[:200],
                      "ml_probability": None if p is None else round(p, 4), "mode": ENFORCEMENT_MODE}
            await run_in_threadpool(_record, ip, category or "ml_suspicious",
                                    "high" if category else "low", detail)
            if decision == "block" and ENFORCEMENT_MODE == "strict":
                return await _send_json(send, 403, {"detail": "Request blocked by FOG WAF.", "reason": category})
        await self.app(scope, replay, send)


def install(app):
    """ينادى قبل security.install: هيچ حد الطلبات وحجم الجسم يشتغلون اول، وبعدها الـ WAF، وبعدها المسار."""
    app.add_middleware(WAFMiddleware)
