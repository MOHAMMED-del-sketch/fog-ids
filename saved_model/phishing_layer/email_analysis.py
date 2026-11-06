# -*- coding: utf-8 -*-
"""
تحليل الإيميل الكامل (مو بس النص): الترويسات، المرسل، الروابط، المرفقات.

الموديل النصي يقرأ الكلام فقط، والمهاجم الذكي يكتب كلام عادي جداً. الأدلة الأقوى غالباً برة النص:
  - SPF / DKIM / DMARC فشلت       -> الإيميل ما طالع من السيرفر اللي يدعيه
  - اسم المرسل "PayPal" والعنوان @gmail.com
  - دومين يشبه دومين معروف: paypa1.com, rnicrosoft.com, аpple.com (a كيريلية), zaincash-iq.com
  - رابط مكتوب عليه bank.com وهو يودي لدومين ثاني
  - مرفق تنفيذي او بامتداد مزدوج (invoice.pdf.exe)
  - Reply-To لدومين غير دومين المرسل (الرد يروح للمهاجم)

كل دليل بوزن، وتنجمع بـ noisy-OR مثل الـ LLM Guard.
"""
import email
import email.policy
import html
import ipaddress
import re
import urllib.parse
from email.utils import getaddresses, parseaddr

# العلامات التجارية الأكثر انتحالاً عالمياً، ومعها البنوك والخدمات بالعراق والخليج
BRANDS = {
    "paypal": ["paypal.com"], "apple": ["apple.com", "icloud.com"], "microsoft": ["microsoft.com", "office.com",
    "outlook.com", "live.com", "office365.com", "microsoftonline.com"], "google": ["google.com", "gmail.com",
    "youtube.com"], "amazon": ["amazon.com", "amazonaws.com"], "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "facebookmail.com", "meta.com"], "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"], "linkedin": ["linkedin.com"], "dhl": ["dhl.com"], "fedex": ["fedex.com"],
    "docusign": ["docusign.com", "docusign.net"], "dropbox": ["dropbox.com"], "adobe": ["adobe.com"],
    "binance": ["binance.com"], "coinbase": ["coinbase.com"], "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"],
    "bankofamerica": ["bankofamerica.com"], "hsbc": ["hsbc.com"], "aramex": ["aramex.com"],
    # العراق
    "zaincash": ["zaincash.iq"], "asiacell": ["asiacell.com"], "zain": ["iq.zain.com", "zain.com"],
    "rafidain": ["rafidain-bank.gov.iq", "rafidain-bank.iq"], "rasheed": ["rasheedbank.gov.iq"], "qicard": ["qi.iq"],
    "fib": ["fib.iq"],
    # الخليج
    "alrajhi": ["alrajhibank.com.sa"], "stcpay": ["stcpay.com.sa"], "stc": ["stc.com.sa"], "absher": ["absher.sa"],
    "alahli": ["alahli.com", "snb.com"], "emiratesnbd": ["emiratesnbd.com"], "etisalat": ["etisalat.ae", "eand.com"],
}
# الاسم اللي يظهر بخانة المرسل (عربي او إنكليزي) -> العلامة
DISPLAY_NAMES = {
    "paypal": "paypal", "apple": "apple", "icloud": "apple", "microsoft": "microsoft", "office 365": "microsoft",
    "outlook": "microsoft", "google": "google", "gmail": "google", "amazon": "amazon", "netflix": "netflix",
    "facebook": "facebook", "instagram": "instagram", "whatsapp": "whatsapp", "linkedin": "linkedin", "dhl": "dhl",
    "fedex": "fedex", "docusign": "docusign", "dropbox": "dropbox", "binance": "binance", "coinbase": "coinbase",
    "aramex": "aramex", "zain cash": "zaincash", "zaincash": "zaincash", "asiacell": "asiacell",
    "زين كاش": "zaincash", "زين": "zain", "آسياسيل": "asiacell", "اسياسيل": "asiacell", "مصرف الرافدين": "rafidain",
    "مصرف الرشيد": "rasheed", "كي كارد": "qicard", "كي كي": "qicard", "مصرف الراجحي": "alrajhi", "الراجحي": "alrajhi",
    "stc pay": "stcpay", "أبشر": "absher", "ابشر": "absher", "البنك الأهلي": "alahli", "ارامكس": "aramex",
    "أرامكس": "aramex", "واتساب": "whatsapp", "فيسبوك": "facebook", "أمازون": "amazon", "امازون": "amazon",
}
# أحرف تشبه بعضها بالشكل (homoglyphs): كيريلي، يوناني، أرقام، والأرقام العربية
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "һ": "h",
    "ԁ": "d", "ɡ": "g", "ո": "n", "ν": "v", "ο": "o", "α": "a", "ρ": "p", "τ": "t", "ι": "i", "κ": "k",
    "0": "o", "1": "l", "3": "e", "5": "s", "7": "t", "4": "a", "8": "b", "|": "l",
    "٠": "0", "١": "1", "٢": "2", "٣": "3", "٤": "4", "٥": "5", "٦": "6", "٧": "7", "٨": "8", "٩": "9",
})
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "t.ly",
              "shorturl.at", "rebrand.ly", "s.id"}
RISKY_TLDS = {"zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "icu", "click", "country", "kim", "work",
              "rest", "fit", "cam", "support", "live", "buzz", "monster"}
RISKY_EXT = {"exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd", "ps1", "msi", "jar", "iso", "img",
             "lnk", "html", "htm", "shtml", "svg", "docm", "xlsm", "pptm", "one", "cab", "apk"}
SECOND_LEVEL = {"com", "co", "gov", "org", "net", "edu", "ac", "mil"}
URL = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
ANCHOR = re.compile(r"<a\s[^>]*href\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.IGNORECASE | re.DOTALL)
TAG = re.compile(r"<[^>]+>")
DOMAIN_IN_TEXT = re.compile(r"\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", re.IGNORECASE)


def registrable(domain):
    """evil.paypal.com.attacker.co.uk -> attacker.co.uk (تقريب بدون قائمة PSL كاملة)."""
    parts = (domain or "").lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _label(domain):
    return registrable(domain).split(".")[0]


def skeleton(text):
    try:
        if "xn--" in text:
            text = text.encode("ascii").decode("idna")
    except Exception:
        pass
    t = text.lower().translate(CONFUSABLES)
    return t.replace("rn", "m").replace("vv", "w").replace("-", "").replace("_", "")


def _distance(a, b):
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_official(domain, brand):
    domain = domain.lower().strip(".")
    reg = registrable(domain)
    for official in BRANDS[brand]:
        if domain == official or domain.endswith("." + official) or reg == registrable(official):
            return True
    # نفس الاسم بدومين دولة (amazon.co.uk, apple.com.sa) نعتبره رسمي
    suffix = reg.split(".", 1)[1] if "." in reg else ""
    return _label(domain) == brand and (len(suffix) == 2 or suffix.split(".")[0] in SECOND_LEVEL)


def lookalike(domain):
    """يرجع (العلامة, السبب) لو الدومين ينتحل علامة معروفة وهو مو دومينها."""
    if not domain:
        return None
    domain = domain.lower().strip(".")
    label = _label(domain)
    sk = skeleton(label)
    for brand in BRANDS:
        if is_official(domain, brand):
            return None
    for brand in BRANDS:
        b = skeleton(brand)
        if len(b) < 4:
            continue  # أسماء قصيرة مثل stc/fib تطابق كلمات عادية كثيرة
        if sk == b:
            return brand, "homoglyph/typo of the brand name"
        if len(b) >= 5 and _distance(sk, b) <= (2 if len(b) >= 8 else 1):
            return brand, "one or two letters away from the brand name"
        if b in sk:
            return brand, "brand name inside another domain"
        if b in skeleton(domain.rsplit(".", 1)[0]).replace(".", ""):
            return brand, "brand name used as a subdomain"
    return None


def _host(url):
    if not re.match(r"^[a-z]+://", url, re.I):
        url = "http://" + url
    try:
        parsed = urllib.parse.urlsplit(url)
        return (parsed.hostname or "").lower(), parsed
    except ValueError:
        return "", None


def _brand_in_display(name):
    n = (name or "").lower()
    for key, brand in DISPLAY_NAMES.items():
        if re.search(r"(?<![\w])" + re.escape(key) + r"(?![\w])", n):
            return brand
    return None


def _body_text(msg):
    plain, htmls, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if filename or part.get_content_disposition() == "attachment":
            attachments.append(filename or "")
            continue
        try:
            content = part.get_content()
        except Exception:
            continue
        if not isinstance(content, str):
            continue
        (htmls if part.get_content_type() == "text/html" else plain).append(content)
    return "\n".join(plain), "\n".join(htmls), attachments


def analyze(subject="", body="", sender="", raw=None, intel=None):
    """يرجع {"subject","body","indicators":[{indicator, weight, detail}], "score"}.
    raw: نص الإيميل الكامل (.eml) بالترويسات. بدونه نحلل subject/body/sender بس."""
    indicators = []

    def add(name, weight, detail):
        indicators.append({"indicator": name, "weight": weight, "detail": detail})

    html_body, attachments, headers = "", [], {}
    if raw:
        msg = email.message_from_string(raw, policy=email.policy.default)
        subject = str(msg.get("subject", subject) or "")
        sender = str(msg.get("from", sender) or "")
        plain, html_body, attachments = _body_text(msg)
        body = plain or html.unescape(TAG.sub(" ", html_body))
        headers = {k.lower(): str(v) for k, v in msg.items()}

    # ---------- المصادقة ----------
    auth = " ".join(v for k, v in headers.items() if k in ("authentication-results", "arc-authentication-results"))
    auth += " " + headers.get("received-spf", "")
    auth = auth.lower()
    for proto, weight in (("spf", 0.35), ("dkim", 0.35), ("dmarc", 0.5)):
        m = re.search(proto + r"\s*=\s*(fail|softfail|permerror|none)", auth)
        if m:
            add(f"{proto}_{m.group(1)}", weight if m.group(1) in ("fail", "permerror") else weight / 2,
                f"{proto.upper()} result: {m.group(1)}")
    if raw and headers.get("received-spf", "").lower().startswith("fail"):
        if not any(i["indicator"].startswith("spf_") for i in indicators):
            add("spf_fail", 0.35, "Received-SPF: fail")

    # ---------- المرسل ----------
    name, address = parseaddr(sender)
    sender_domain = address.rsplit("@", 1)[-1].lower() if "@" in address else ""
    brand = _brand_in_display(name)
    if brand and sender_domain and not is_official(sender_domain, brand):
        add("display_name_spoof", 0.6, f"sender name says '{name}' but the address is @{sender_domain}")
    look = lookalike(sender_domain)
    if look:
        add("lookalike_sender_domain", 0.7, f"@{sender_domain} imitates {look[0]} ({look[1]})")
    if intel and sender_domain and intel.match_domain(sender_domain):
        add("sender_domain_blocklisted", 0.9, f"@{sender_domain} is on a threat-intel list")
    reply_to = [a for _, a in getaddresses([headers.get("reply-to", "")]) if "@" in a]
    if reply_to and sender_domain:
        rdom = reply_to[0].rsplit("@", 1)[-1].lower()
        if registrable(rdom) != registrable(sender_domain):
            add("reply_to_mismatch", 0.3, f"replies go to @{rdom}, not @{sender_domain}")

    # ---------- الروابط ----------
    urls = URL.findall(body or "") + URL.findall(subject or "")
    for href, text in ANCHOR.findall(html_body):
        urls.append(href)
        href_host, _ = _host(href)
        shown = DOMAIN_IN_TEXT.search(TAG.sub("", html.unescape(text)))
        if href_host and shown and registrable(shown.group(1)) != registrable(href_host) \
                and "." in shown.group(1) and not shown.group(1).lower().endswith((".png", ".jpg", ".pdf")):
            add("link_text_mismatch", 0.6, f"link shows {shown.group(1)} but goes to {href_host}")
    seen = set()
    for url in urls[:50]:
        host, parsed = _host(url)
        if not host or host in seen:
            continue
        seen.add(host)
        try:
            ipaddress.ip_address(host)
            add("ip_address_link", 0.5, f"link to a raw IP address: {host}")
            continue
        except ValueError:
            pass
        if "xn--" in host:
            add("punycode_link", 0.4, f"internationalized (punycode) domain: {host}")
        look = lookalike(host)
        if look:
            add("lookalike_link_domain", 0.7, f"{host} imitates {look[0]} ({look[1]})")
        if intel and intel.match_domain(host):
            add("link_domain_blocklisted", 0.9, f"{host} is on a threat-intel list")
        if host in SHORTENERS:
            add("url_shortener", 0.2, f"shortened link hides the destination: {host}")
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            add("risky_tld", 0.2, f".{host.rsplit('.', 1)[-1]} is a top-level domain heavily used for abuse")
        if parsed is not None and "@" in (parsed.netloc or ""):
            add("userinfo_in_link", 0.4, "link contains '@' to hide the real host")

    # ---------- المرفقات ----------
    for filename in attachments:
        parts = filename.lower().rsplit(".", 2)
        ext = parts[-1] if len(parts) > 1 else ""
        if len(parts) == 3 and parts[1] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt") and ext in RISKY_EXT:
            add("double_extension_attachment", 0.7, f"'{filename}' pretends to be .{parts[1]}")
        elif ext in RISKY_EXT:
            add("risky_attachment", 0.6, f"'{filename}' can run code when opened")

    # نفس المؤشر ممكن يتكرر لعدة روابط: ناخذ كل نوع مرة وحدة بالمجموع
    best = {}
    for i in indicators:
        if i["weight"] > best.get(i["indicator"], 0):
            best[i["indicator"]] = i["weight"]
    p = 1.0
    for w in best.values():
        p *= 1 - w
    return {"subject": subject, "body": body, "sender": sender, "indicators": indicators,
            "score": round(1 - p, 4)}
