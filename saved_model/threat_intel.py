# -*- coding: utf-8 -*-
"""
قوائم العناوين والدومينات الخبيثة (Threat Intelligence).

الموديل يحكم على شكل الاتصال، لكن C&C يرد بسرعة ويتصل قليل يبين طبيعي. هنا القوائم العامة تكمل:
اذا الجهاز يتصل بعنوان معروف إنه سيرفر بوتنت، هذا دليل مؤكد بغض النظر عن شكل الاتصال.

الملفات: threat_intel/*.txt، سطر لكل عنوان IP او دومين (# للتعليقات). تقدر تضيف قوائمك الخاصة بنفس الشكل.
التحديث من مصادر مجانية بدون مفتاح (abuse.ch):
  python threat_intel.py update
والـ API يحدّثها لحاله كل FOG_INTEL_REFRESH_HOURS ساعة (الافتراضي 24، و 0 يطفيه).
"""
import glob
import ipaddress
import os
import re
import sys
import threading
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.getenv("FOG_THREAT_INTEL_DIR", os.path.join(HERE, "threat_intel"))
FEEDS = {
    # سيرفرات C&C لبوتنتات (Dridex, Emotet, QakBot...) المؤكدة
    "feodo_ips.txt": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    # دومينات توزع برامج خبيثة
    "urlhaus_domains.txt": "https://urlhaus.abuse.ch/downloads/hostfile/",
    # روابط تصيد نشطة (تتحدث كل ساعات)؛ نخزن الدومين بس
    "openphish_domains.txt": "https://openphish.com/feed.txt",
}
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
SHARED_HOSTING = {"google.com", "googleusercontent.com", "github.io", "githubusercontent.com", "microsoft.com",
                  "sharepoint.com", "office.com", "live.com", "dropbox.com", "amazonaws.com", "cloudfront.net",
                  "azureedge.net", "web.app", "firebaseapp.com", "netlify.app", "vercel.app", "pages.dev",
                  "workers.dev", "weebly.com", "wixsite.com", "blogspot.com", "glitch.me", "000webhostapp.com",
                  "ipfs.io", "docs.google.com", "forms.gle", "notion.site", "canva.site", "godaddysites.com"}
MAX_FEED_BYTES = 50 * 1024 * 1024


def _parse_line(line):
    line = line.split("#", 1)[0].strip().lower()
    if not line:
        return None, None
    parts = line.split()
    value = parts[-1]  # hostfile: "127.0.0.1  evil.com"
    if "://" in value:  # OpenPhish: رابط كامل -> الدومين
        value = (urllib.parse.urlsplit(value).hostname or "").lower()
        # مواقع استضافة مشتركة (مثل sites.google.com): ما نحظر الدومين كله بسبب صفحة وحدة
        if value in SHARED_HOSTING or any(value.endswith("." + h) for h in SHARED_HOSTING):
            return None, None
    try:
        return "ip", str(ipaddress.ip_address(value))
    except ValueError:
        pass
    if DOMAIN.match(value):
        return "domain", value
    return None, None


class ThreatIntel:
    def __init__(self, folder=FOLDER):
        self.folder = folder
        self.ips, self.domains = set(), set()
        self._mtimes = None
        self._lock = threading.Lock()
        self.reload()

    def _files(self):
        return sorted(glob.glob(os.path.join(self.folder, "*.txt")))

    def reload(self):
        mtimes = {p: os.path.getmtime(p) for p in self._files()}
        if mtimes == self._mtimes:
            return
        ips, domains = set(), set()
        for path in mtimes:
            with open(path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    kind, value = _parse_line(line)
                    if kind == "ip":
                        ips.add(value)
                    elif kind == "domain":
                        domains.add(value)
        with self._lock:
            self.ips, self.domains, self._mtimes = ips, domains, mtimes

    def match_ip(self, *ips):
        self.reload()  # رخيص: يقرا الملفات بس اذا تغير وقت تعديلها
        return [ip for ip in ips if ip and ip in self.ips]

    def match_domain(self, domain):
        """يطابق الدومين او اي دومين أب له (a.b.evil.com يطابق evil.com)."""
        self.reload()
        parts = (domain or "").lower().strip(".").split(".")
        for i in range(len(parts) - 1):
            if ".".join(parts[i:]) in self.domains:
                return ".".join(parts[i:])
        return None

    def stats(self):
        return {"ips": len(self.ips), "domains": len(self.domains), "files": [os.path.basename(p) for p in self._files()],
                "updated_at": last_update(self.folder)}


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "fog-ids-threat-intel/1.0"})
    with urllib.request.urlopen(req, timeout=60) as r:  # nosec B310 - روابط https ثابتة بالكود (FEEDS)
        return r.read(MAX_FEED_BYTES + 1)


def update(folder=None, fetch=_fetch):
    """ينزّل كل قائمة ويرجع {الملف: عدد القيم، او "error: ..."}.
    فشل قائمة وحدة ما يوقف الباقي، والقائمة القديمة تبقى زي ما هي (ماكو ملف نصه فارغ)."""
    folder = folder or FOLDER
    os.makedirs(folder, exist_ok=True)
    results = {}
    for name, url in FEEDS.items():
        try:
            raw = fetch(url)
            if len(raw) > MAX_FEED_BYTES:
                raise ValueError(f"feed larger than {MAX_FEED_BYTES} bytes")
            # نخزن بس القيم الصالحة (IP او دومين)، حتى لو الملف المحمل فيه شي غريب
            values = sorted({v for _, v in map(_parse_line, raw.decode("utf-8", errors="replace").splitlines()) if v})
            if not values:
                raise ValueError("feed returned no valid entries")
            # نكتب بملف مؤقت وبعدين نبدّله مرة وحدة، حتى الـ API ما يقرا ملف نصه مكتوب
            path = os.path.join(folder, name)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(f"# source: {url}\n" + "\n".join(values) + "\n")
            os.replace(tmp, path)
            results[name] = len(values)
        except Exception as error:  # الشبكة، الصلاحيات، او محتوى غلط: نسجّل ونكمل
            results[name] = f"error: {error}"
    return results


def last_update(folder=None):
    """وقت أقدم قائمة تنزّلت (None اذا وحدة منها ناقصة): نعرف منه اذا صار وقت التحديث."""
    folder = folder or FOLDER
    paths = [os.path.join(folder, name) for name in FEEDS]
    if not all(os.path.exists(p) for p in paths):
        return None
    return min(os.path.getmtime(p) for p in paths)


def refresh_if_due(hours, folder=None, now=None, fetch=_fetch):
    """يحدّث القوائم اذا صار لها اكثر من `hours` ساعة (0 = التحديث التلقائي طافي). يرجع النتيجة او None."""
    if hours <= 0:
        return None
    oldest = last_update(folder)
    now = time.time() if now is None else now
    if oldest is not None and now - oldest < hours * 3600:
        return None
    return update(folder, fetch)


if __name__ == "__main__":
    if sys.argv[1:] == ["update"]:
        for feed, result in update().items():
            print(f"{feed}: {result}")
    else:
        print(ThreatIntel().stats())
