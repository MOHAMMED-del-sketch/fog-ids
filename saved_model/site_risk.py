# -*- coding: utf-8 -*-
"""
خطورة المواقع اللي تفتحها الأجهزة: اسم الموقع (من DNS و TLS SNI و HTTP Host بسجلات Zeek) -> درجة وأسباب.

  - بقائمة المواقع الخبيثة (threat_intel/: URLhaus، OpenPhish، او قوائمك) = high، دليل مؤكد، وينسجل إنذار.
  - علامات التصيد بالاسم نفسه (مو دليل، تخمين): حروف مشابهة (punycode)، اسم شركة معروفة على دومين ثاني
    (paypal-login.xyz)، امتدادات رخيصة يكثر بيها التصيد، كلمات مثل login/verify ويا شخطات، اسم عشوائي يشبه
    البرامج الخبيثة (DGA). الدرجة 50 وفوك = medium (مشبوه)، 20-49 = low (انتباه).

الفحص يشوف الاسم بس، مو محتوى الصفحة (الترافيك مشفر). فـ "ماكو مؤشر" ما يعني الموقع آمن أكيد.
"""
import ipaddress
import math
import re
from collections import Counter

LOCAL_SUFFIXES = (".arpa", ".local", ".lan", ".home", ".internal", ".localdomain", ".home.arpa", ".localhost")
# بنية تحتية معروفة: أسماء طويلة وعشوائية بطبيعتها (CDN)، فعلامات الاسم تعطي إنذار كاذب. القوائم الخبيثة تبقى تنفحص
KNOWN_INFRA = {
    "google.com", "googleapis.com", "google-analytics.com", "googletagmanager.com", "googleadservices.com",
    "microsoftonline.com", "msftauth.net", "msauth.net", "office365.com", "outlook.com",
    "gstatic.com", "googlevideo.com", "gvt1.com", "gvt2.com", "youtube.com",
    "ytimg.com", "googleusercontent.com", "doubleclick.net", "googlesyndication.com", "app-measurement.com",
    "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "aaplimg.com", "cdn-apple.com",
    # دومينات حقيقية للشركات بيها شخطة واسم الشركة (قاعدة "اسم شركة على دومين ثاني" كانت تأشرها غلط)
    "icloud-content.com", "apple-cloudkit.com", "apple-mapkit.com", "apple-livephotoskit.com",
    "amazon-adsystem.com", "media-amazon.com", "ssl-images-amazon.com", "paypal-objects.com",
    "tiktokcdn-us.com", "tiktokcdn-eu.com", "cdn-telegram.org", "steam-chat.com",
    "microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office.net", "msn.com",
    "bing.com", "azure.com", "azureedge.net", "msedge.net", "trafficmanager.net", "skype.com",
    "facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com", "whatsapp.net", "whatsapp.com",
    "amazonaws.com", "cloudfront.net", "amazon.com", "akamai.net", "akamaiedge.net", "akamaihd.net",
    "akadns.net", "edgekey.net", "edgesuite.net", "cloudflare.com", "cloudflare.net", "fastly.net",
    "tiktokcdn.com", "tiktokv.com", "byteoversea.com", "snapchat.com", "sc-cdn.net", "telegram.org",
    "twitter.com", "twimg.com", "x.com", "netflix.com", "nflxvideo.net", "spotify.com", "scdn.co",
    "samsung.com", "samsungcloud.com", "xiaomi.com", "miui.com", "github.com", "githubusercontent.com",
}
# استضافة مشتركة: أي أحد (حتى المهاجم) يقدر يحط موقعه عليها، فمو دليل إن الاتصال للشركة نفسها
SHARED_HOSTING = {
    "amazonaws.com", "cloudfront.net", "googleusercontent.com", "githubusercontent.com", "github.com",
    "azureedge.net", "trafficmanager.net", "akamai.net", "akamaiedge.net", "akamaihd.net", "akadns.net",
    "edgekey.net", "edgesuite.net", "cloudflare.com", "cloudflare.net", "fastly.net",
}
# خدمات الشركة نفسها (Apple، Google، Microsoft، Meta...): تخمين موديل الشبكة لوحده عليها ينزل لـ low
FIRST_PARTY = KNOWN_INFRA - SHARED_HOSTING


def first_party(name):
    """الموقع تابع لشركة كبيرة نفسها، مو استضافة مشتركة. name من normalize()."""
    return bool(name) and registered_domain(name) in FIRST_PARTY


# شركات يقلدها التصيد. 6 حروف وفوك تنفحص كجزء من الاسم (paypalsecure)، والأقصر لازم تكون كلمة كاملة
BRANDS = ("paypal", "apple", "icloud", "microsoft", "office365", "outlook", "google", "gmail", "facebook",
          "instagram", "whatsapp", "netflix", "amazon", "binance", "coinbase", "metamask", "telegram", "tiktok",
          "snapchat", "steam", "roblox", "dhl", "fedex", "aramex", "visa", "mastercard", "zaincash", "asiacell",
          "rafidain", "qicard")
CHEAP_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "kim", "work", "rest",
              "cam", "icu", "buzz", "sbs", "cfd", "lol", "monster", "quest", "support", "live", "shop"}
LURE_WORDS = ("login", "signin", "verify", "verification", "secure", "account", "update", "wallet", "confirm",
              "unlock", "recover", "support", "billing", "password", "auth")
SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go"}
NAME = re.compile(r"^(?=.{1,253}$)([a-z0-9_-]{1,63}\.)*[a-z0-9-]{2,63}$")


def normalize(name):
    """اسم موقع نظيف بحروف صغيرة، او None لو مو اسم موقع حقيقي (عنوان IP، اسم محلي، استعلام عكسي)."""
    name = str(name or "").strip().lower().rstrip(".")
    if not name or name == "-" or "." not in name or not NAME.match(name):
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        pass
    if name.endswith(LOCAL_SUFFIXES) or name == "localhost":
        return None
    return name


def registered_domain(name):
    """الجزء اللي ينشرى (login.paypal.com -> paypal.com، bbc.co.uk -> bbc.co.uk). تقريب بدون قائمة PSL كاملة."""
    labels = name.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# ========== اسم التطبيق والموقع الأصلي (للعرض بس، الفحص يبقى على كل اسم) ==========
# لما تفتح موقع، الموبايل يتصل بعشرات الأسماء: الموقع نفسه، سيرفرات صوره، الإعلانات، وخدمات الآيفون بالخلفية.
# هنا نسمّي التطبيقات المشهورة من أسماء سيرفراتها، ونأشر الخلفية حتى اللوحة تخفيها افتراضياً.
# المفتاح ينطابق على آخر الاسم (i.instagram.com -> instagram.com)، والأطول يغلب (youtubei.googleapis.com).
APPS = {
    "instagram.com": "Instagram", "cdninstagram.com": "Instagram", "ig.me": "Instagram",
    "facebook.com": "Facebook", "fb.com": "Facebook", "fbcdn.net": "Facebook / Instagram", "fbsbx.com": "Facebook",
    "messenger.com": "Messenger", "threads.net": "Threads", "threads.com": "Threads",
    "whatsapp.com": "WhatsApp", "whatsapp.net": "WhatsApp", "wa.me": "WhatsApp",
    "snapchat.com": "Snapchat", "sc-cdn.net": "Snapchat", "snap.com": "Snapchat", "sc-static.net": "Snapchat",
    "snapkit.com": "Snapchat",
    "tiktok.com": "TikTok", "tiktokv.com": "TikTok", "tiktokcdn.com": "TikTok", "tiktokcdn-us.com": "TikTok",
    "tiktokcdn-eu.com": "TikTok", "byteoversea.com": "TikTok", "ibytedtos.com": "TikTok", "musical.ly": "TikTok",
    "youtube.com": "YouTube", "ytimg.com": "YouTube", "googlevideo.com": "YouTube", "youtu.be": "YouTube",
    "youtubei.googleapis.com": "YouTube", "youtube.googleapis.com": "YouTube",
    "telegram.org": "Telegram", "t.me": "Telegram", "telegram.me": "Telegram", "cdn-telegram.org": "Telegram",
    "twitter.com": "X (Twitter)", "x.com": "X (Twitter)", "twimg.com": "X (Twitter)", "t.co": "X (Twitter)",
    "netflix.com": "Netflix", "nflxvideo.net": "Netflix", "nflximg.net": "Netflix", "nflxext.com": "Netflix",
    "spotify.com": "Spotify", "scdn.co": "Spotify", "spotifycdn.com": "Spotify",
    "gmail.com": "Gmail", "mail.google.com": "Gmail", "google.com": "Google",
    "viber.com": "Viber", "discord.com": "Discord", "discord.gg": "Discord", "discordapp.com": "Discord",
    "discordapp.net": "Discord", "pubgmobile.com": "PUBG", "igamecj.com": "PUBG", "linkedin.com": "LinkedIn",
    "licdn.com": "LinkedIn", "pinterest.com": "Pinterest", "pinimg.com": "Pinterest", "reddit.com": "Reddit",
    "redd.it": "Reddit", "redditmedia.com": "Reddit", "chatgpt.com": "ChatGPT", "openai.com": "ChatGPT",
    "claude.ai": "Claude",
}
APPLE_SYSTEM, ADS, CDN = "خدمات الآيفون (Apple)", "إعلانات وتتبع", "سيرفرات توزيع (CDN)"
BACKGROUND = {
    **dict.fromkeys(("apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "aaplimg.com", "cdn-apple.com",
                     "icloud-content.com", "apple-cloudkit.com", "apple-mapkit.com", "apple-livephotoskit.com",
                     "apple.news", "itunes.com"), APPLE_SYSTEM),
    **dict.fromkeys(("googleapis.com", "gstatic.com", "gvt1.com", "gvt2.com", "google-analytics.com",
                     "googletagmanager.com", "googleadservices.com", "doubleclick.net", "googlesyndication.com",
                     "app-measurement.com", "crashlytics.com", "firebaseio.com", "firebaseinstallations.googleapis.com",
                     "facebook.net", "adnxs.com", "amazon-adsystem.com", "scorecardresearch.com", "criteo.com",
                     "criteo.net", "taboola.com", "outbrain.com", "branch.io", "adjust.com", "appsflyer.com",
                     "appsflyersdk.com", "onesignal.com", "hotjar.com", "chartbeat.net", "chartbeat.com",
                     "newrelic.com", "nr-data.net", "sentry.io", "segment.io", "mixpanel.com", "amplitude.com",
                     "pubmatic.com", "rubiconproject.com", "casalemedia.com", "moatads.com", "adsrvr.org"), ADS),
    **dict.fromkeys(("akamai.net", "akamaiedge.net", "akamaihd.net", "akadns.net", "edgekey.net", "edgesuite.net",
                     "cloudfront.net", "amazonaws.com", "fastly.net", "fastly-edge.com", "cloudflare.com",
                     "cloudflare.net", "azureedge.net", "trafficmanager.net", "googleusercontent.com"), CDN),
}


def _suffixes(name):
    labels = name.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]  # من الأطول للأقصر


def describe(name):
    """{'site': الموقع الأصلي, 'app': اسم التطبيق او نوع الخلفية او None, 'background': هل تنخفي افتراضياً}.
    www.apple.com او apple.com نفسه مو خلفية (فتحه بيده)، بس gsp-ssl.ls.apple.com خلفية.
    موقع إعلانات او CDN = خلفية دائماً، حتى ويا www."""
    suffixes = _suffixes(name)
    app_at = next((i for i, s in enumerate(suffixes) if s in APPS), None)
    bg_at = next((i for i, s in enumerate(suffixes) if s in BACKGROUND), None)
    site = registered_domain(name)
    background = bg_at is not None and (app_at is None or bg_at <= app_at)
    # apple.com او www.apple.com = فتحه بيده. بس www.googletagmanager.com يبقى إعلانات
    if background and BACKGROUND[suffixes[bg_at]] == APPLE_SYSTEM and name in (site, "www." + site):
        background = False
    if background:
        return {"site": site, "app": BACKGROUND[suffixes[bg_at]], "background": True}
    return {"site": site, "app": APPS[suffixes[app_at]] if app_at is not None else None, "background": False}


def _entropy(s):
    counts = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def _random_looking(label):
    letters = [c for c in label if c.isalpha()]
    if len(label) < 12 or not letters:
        return False
    vowels = sum(c in "aeiou" for c in letters) / len(letters)
    return _entropy(label) >= 3.5 and vowels < 0.3


def assess(name, intel=None):
    """{'risk': high/medium/low/none, 'score': 0-100, 'reasons': [...]}. name لازم يكون من normalize()."""
    reasons, score = [], 0
    listed = intel.match_domain(name) if intel is not None else None
    if listed:
        return {"risk": "high", "score": 100, "reasons": [f"بقائمة المواقع الخبيثة ({listed})"]}
    base = registered_domain(name)
    if base in KNOWN_INFRA:
        return {"risk": "none", "score": 0, "reasons": []}
    labels = name.split(".")
    owner = base.split(".")[0]
    if any(label.startswith("xn--") for label in labels):
        # مو دليل لوحده: الدومينات العربية هم تنكتب هيج، بس هي نفسها حيلة تقليد (аpple بحرف روسي)
        score += 30
        reasons.append("الاسم بحروف غير إنگليزية (punycode)، تنستخدم احياناً لتقليد مواقع معروفة")
    sub_words = re.split(r"[.\-_]", name[:-len(base)].strip(".")) if name != base else []
    owner_words = owner.split("-") if "-" in owner else []  # googleadservices (بدون شخطة) غالباً للشركة نفسها
    for brand in BRANDS:
        if owner == brand:
            continue  # الموقع الحقيقي للشركة
        hit = (lambda w: brand in w) if len(brand) >= 6 else (lambda w: brand == w)
        if any(map(hit, sub_words)) or any(map(hit, owner_words)):
            score += 45
            reasons.append(f"فيه اسم {brand} بس الموقع مو تابع إلها ({base})")
            break
    tld = labels[-1]
    if tld in CHEAP_TLDS:
        score += 20
        reasons.append(f"امتداد .{tld} يكثر بيه التصيد والمواقع المؤقتة")
    lure = [w for w in LURE_WORDS if w in name]
    if lure and ("-" in name or len(labels) >= 4):
        score += 20
        reasons.append(f"كلمات استدراج بالاسم ({', '.join(lure[:3])})")
    if name.count("-") >= 3:
        score += 10
        reasons.append("شخطات كثيرة بالاسم")
    if len(labels) >= 5:
        score += 10
        reasons.append("أقسام كثيرة بالاسم (حيلة لإخفاء الدومين الحقيقي)")
    if any(_random_looking(label) for label in labels[:-1]):
        score += 30
        reasons.append("اسم عشوائي يشبه أسماء البرامج الخبيثة (DGA)")
    score = min(score, 95)  # 100 محجوزة للدليل المؤكد (القوائم)
    risk = "medium" if score >= 50 else "low" if score >= 20 else "none"
    return {"risk": risk, "score": score, "reasons": reasons}
