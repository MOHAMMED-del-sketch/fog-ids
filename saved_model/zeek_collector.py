# -*- coding: utf-8 -*-
"""
جامع سجلات Zeek: يقرأ conn.log وهو يتكتب (مثل tail -f) ويرسل الاتصالات للـ API على دفعات.
هيج النظام يشتغل لحاله على الشبكة بدل ما أحد يرسل الاتصالات وحدة وحدة.

  python zeek_collector.py /opt/zeek/logs/current/conn.log --url https://ids.company.local:8000 --key fog_xxx
  python zeek_collector.py old_conn.log --once        يقرأ ملف كامل مرة وحدة ويطلع (لتحليل سجل قديم)

يفهم صيغتين: Zeek TSV (الافتراضي، بسطر #fields) و JSON (LogAscii::use_json=T).
تدوير الملف (log rotation): لما Zeek يبدل الملف كل ساعة، الجامع يحس (الحجم صغر او الملف تبدل) ويبدي من أوله.
لو الـ API واكف: يعيد المحاولة بانتظار يتضاعف (لحد دقيقة) وما يضيّع الدفعة.
المفتاح: --key او FOG_COLLECTOR_KEY (مستخدم بصلاحية analyst مخصص للجامع).
أسماء المواقع: يتابع هم dns.log و ssl.log و http.log و quic.log بنفس المجلد ويرسلها لـ /sites/batch (تبويب "المواقع" باللوحة).
--no-sites يطفي هذا.
مجلد السجلات انحذف وانخلق من جديد (zeekctl يسويها لما يرجع يشتغل بعد إعادة تشغيل الجهاز): داخل Docker الجامع
يبقى يشوف المجلد القديم المحذوف وما يوصله ولا سطر. فيطلع برسالة، وDocker يعيد تشغيله (restart: unless-stopped)
ويربطه بالمجلد الجديد.
"""
import argparse
import ipaddress
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request

FIELD_MAP = {
    "id.orig_h": "src_ip", "id.resp_h": "dst_ip", "id.orig_p": "src_port", "id.resp_p": "dst_port",
    "orig_bytes": "src_bytes", "resp_bytes": "dst_bytes", "orig_pkts": "src_pkts", "resp_pkts": "dst_pkts",
    "orig_ip_bytes": "src_ip_bytes", "resp_ip_bytes": "dst_ip_bytes",
    "proto": "proto", "service": "service", "duration": "duration", "conn_state": "conn_state",
    "missed_bytes": "missed_bytes", "ts": "ts",
}
INTS = {"src_port", "dst_port", "src_bytes", "dst_bytes", "src_pkts", "dst_pkts", "src_ip_bytes", "dst_ip_bytes",
        "missed_bytes"}
FLOATS = {"duration", "ts"}


def to_connection(record):
    conn = {}
    for zeek, ours in FIELD_MAP.items():
        value = record.get(zeek, "-")
        if ours in INTS:
            conn[ours] = int(float(value)) if value not in ("-", "", None) else 0
        elif ours in FLOATS:
            conn[ours] = float(value) if value not in ("-", "", None) else 0.0
        else:
            conn[ours] = str(value) if value not in ("", None) else "-"
    return conn if conn["dst_port"] or conn["proto"] != "-" else None


class Parser:
    def __init__(self, convert=to_connection):
        self.fields = None
        self.convert = convert

    def line(self, raw):
        raw = raw.rstrip("\n")
        if not raw:
            return None
        if raw.startswith("{"):
            return self.convert(json.loads(raw))
        if raw.startswith("#fields"):
            self.fields = raw.split("\t")[1:]
            return None
        if raw.startswith("#") or not self.fields:
            return None
        values = raw.split("\t")
        return self.convert(dict(zip(self.fields, values))) if len(values) >= len(self.fields) else None


# ========== أسماء المواقع (dns.log، ssl.log، http.log بنفس مجلد conn.log) -> /sites/batch ==========
# quic.log: إنستغرام وفيسبوك وجوجل ويوتيوب يستعملون QUIC (HTTP/3 على UDP) هواية، واسم الموقع يبين بيه مثل TLS.
# Zeek 6.1 وفوك يكتبه؛ النسخ الأقدم ما تسوي الملف والجامع يكمل عادي
SITE_LOGS = {"dns.log": ("query", "dns"), "ssl.log": ("server_name", "tls"), "http.log": ("host", "http"),
             "quic.log": ("server_name", "quic")}
SITE_REPEAT_SECONDS = 300  # نفس الجهاز ونفس الموقع خلال 5 دقايق = زيارة وحدة (الموبايل يسأل DNS كل شوية)


def _ip_list(value, limit=10):
    """عناوين IP بس: answers بـ dns.log بيها هم أسماء CNAME، وبـ TSV تجي مفصولة بفارزة وبـ JSON قائمة."""
    items = value if isinstance(value, list) else str(value or "").split(",")
    out = []
    for item in items:
        try:
            out.append(str(ipaddress.ip_address(str(item).strip())))
        except ValueError:
            continue
    return out[:limit]


def site_converter(field, source):
    def convert(record):
        name, ip = record.get(field), record.get("id.orig_h")
        if name in (None, "", "-") or ip in (None, "", "-"):
            return None
        if source == "dns" and record.get("qtype_name") == "PTR":
            return None
        try:
            ts = float(record.get("ts"))
        except (TypeError, ValueError):
            ts = time.time()
        # العنوان اللي راح له الجهاز: جواب DNS، او الطرف الثاني لاتصال TLS/HTTP. إنذارات الشبكة تعرف بيه اسم الموقع
        ips = _ip_list(record.get("answers")) if source == "dns" else _ip_list(record.get("id.resp_h"), 1)
        return {"ts": ts, "src_ip": str(ip)[:64], "domain": str(name).split(":")[0][:253], "source": source,
                "ips": ips}
    return convert


def run_sites(folder, sender, once=False, flush_seconds=1.0, batch_size=500, offsets=None):
    """يتابع سجلات المواقع سوا، ويرسل كل ثانية لو اكو جديد حتى الموقع يبين باللوحة فوراً
    (الجامع عنده حد طلبات خاص بأبواب الدفعات: FOG_INGEST_RATE_LIMIT)."""
    offsets = offsets or Offsets()
    readers = [(follow(os.path.join(folder, name), once, offsets=offsets), Parser(site_converter(*spec)))
               for name, spec in SITE_LOGS.items()]
    seen, batch, last, totals = {}, [], time.time(), {"sent": 0, "alerts": 0}

    def flush():
        nonlocal batch, last
        if batch:
            result = sender.send(batch)
            offsets.save()
            totals["sent"] += len(batch)
            totals["alerts"] += result.get("alerts", 0)
            for r in result.get("results", []):
                print(f"[HIGH] malicious site incident={r.get('incident_id')}", flush=True)
        batch, last = [], time.time()

    while readers:
        for reader in list(readers):
            lines, parser = reader
            while True:
                try:
                    line = next(lines)
                except StopIteration:
                    readers.remove(reader)
                    break
                if line is None:
                    break  # خلص الجديد بهذا الملف، نروح للي بعده
                visit = parser.line(line)
                if not visit:
                    continue
                key = (visit["src_ip"], visit["domain"].lower())
                last_ts, known_ips = seen.get(key, (float("-inf"), frozenset()))
                if visit["ts"] - last_ts < SITE_REPEAT_SECONDS:
                    new_ips = [i for i in visit["ips"] if i not in known_ips]
                    if not new_ips:
                        continue
                    # نفس الزيارة بس عنوان جديد (CDN يبدّل): نرسل العنوان بس، بدون ما تنحسب زيارة ثانية
                    seen[key] = (last_ts, known_ips | set(new_ips))
                    batch.append({**visit, "ips": new_ips, "repeat": True})
                else:
                    seen[key] = (visit["ts"], frozenset(visit["ips"]))
                    batch.append(visit)
                if len(batch) >= batch_size:
                    flush()
        if len(seen) > 100_000:  # ذاكرة محدودة
            cutoff = max(v[0] for v in seen.values()) - SITE_REPEAT_SECONDS
            seen = {k: v for k, v in seen.items() if v[0] >= cutoff}
        if batch and (once or time.time() - last >= flush_seconds):
            flush()
    flush()
    return totals


class Sender:
    def __init__(self, url, key, cacert=None, path="/predict/batch", field="connections"):
        if not url.startswith(("http://", "https://")):
            raise SystemExit("--url must start with http:// or https://")
        if url.startswith("http://") and not url.startswith(("http://127.0.0.1", "http://localhost", "http://api:")):
            print("WARNING: sending to the API over plain HTTP - the API key travels unencrypted", flush=True)
        self.url = url.rstrip("/") + path
        self.field = field  # suricata_collector يرسل {"alerts": [...]} لـ /signatures/batch
        self.key = key
        # شهادة ذاتية التوقيع: نثق بيها هي بالذات (--cacert) بدل ما نطفي التحقق كلياً
        self.ctx = ssl.create_default_context(cafile=cacert) if cacert else None

    def send(self, batch):
        body = json.dumps({self.field: batch}).encode("utf-8")
        delay = 1
        while True:
            req = urllib.request.Request(self.url, data=body, method="POST", headers={
                "Content-Type": "application/json", "X-API-Key": self.key})
            try:
                with urllib.request.urlopen(req, timeout=120, context=self.ctx) as r:  # nosec B310 - http/https بس
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                if e.code in (401, 403, 413, 422):
                    raise SystemExit(f"API refused the batch ({e.code}): {e.read()[:300]!r}")
                print(f"API error {e.code}, retrying in {delay}s", flush=True)
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                print(f"API unreachable ({e}), retrying in {delay}s", flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 60)


class Offsets:
    """وين وصلت القراءة بكل ملف (رقم الملف + الموقع)، بملف صغير بمجلد يبقى بعد إعادة التشغيل (FOG_COLLECTOR_STATE_DIR).
    قبل: كل ما الجامع يعيد تشغيله يقرا سجل الساعة من أوله ويرسل نفس الاتصالات مرة ثانية (إنذارات مكررة).
    ينحفظ بعد كل دفعة توصل للـ API، فلو الجامع وقف قبل الإرسال يعيد الدفعة بس، ما يضيّعها."""

    def __init__(self, file=None):
        self.file, self.pos, self.warned = file, {}, False
        if file:
            try:
                with open(file, encoding="utf-8") as f:
                    self.pos = {k: tuple(v) for k, v in json.load(f).items()}
            except (OSError, ValueError, TypeError):
                self.pos = {}  # اول مرة، او الملف تالف: نبدي من أول السجل مثل قبل

    def get(self, path):
        return self.pos.get(path)

    def set(self, path, identity, position):
        self.pos[path] = (identity[0], identity[1], position)

    def save(self):
        if not self.file:
            return
        try:
            tmp = self.file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.pos, f)
            os.replace(tmp, self.file)  # ملف كامل او القديم، ابداً نص ملف
        except OSError as error:
            if not self.warned:
                print(f"WARNING: cannot save read position to {self.file} ({error})", flush=True)
                self.warned = True


def offsets_for(name, once=False):
    """ملف الموقع لهذا الجامع، او بدون حفظ (--once، او المجلد مو موجود او ما ينكتب)."""
    folder = os.getenv("FOG_COLLECTOR_STATE_DIR", "/data")
    if once or not os.path.isdir(folder) or not os.access(folder, os.W_OK):
        return Offsets()
    return Offsets(os.path.join(folder, f"offsets-{name}.json"))


def follow(path, once=False, poll=1.0, offsets=None):
    """يرجع الأسطر الجديدة، ويرجع لأول الملف لو تبدل (تدوير). offsets: يكمّل من وين وقف قبل إعادة التشغيل."""
    position, identity = 0, None
    while True:
        try:
            stat = os.stat(path)
        except FileNotFoundError:
            if once:
                return
            yield None  # الملف بعده ما انخلق (مثلاً http.log بساعة ماكو بيها HTTP): اللي يتابع ملفات ثانية ما يتعلق
            time.sleep(poll)
            continue
        current = (stat.st_ino, stat.st_dev) if stat.st_ino else None
        if identity is None and current and offsets is not None:
            saved = offsets.get(path)
            # نفس الملف (مو ملف جديد بعد التدوير او بعد ما Zeek بدّل المجلد) وبعده بنفس الحجم او أكبر
            if saved and (saved[0], saved[1]) == current and stat.st_size >= saved[2]:
                position = saved[2]
                # صيغة TSV: أسماء الأعمدة (#fields) بأول الملف، فنقراها قبل ما نكمّل من النص
                with open(path, encoding="utf-8", errors="replace") as f:
                    for line in iter(f.readline, ""):
                        if not line.startswith("#") or f.tell() > position:
                            break
                        yield line
        if identity is not None and (current != identity or stat.st_size < position):
            position = 0  # Zeek بدل الملف
        identity = current
        with open(path, encoding="utf-8", errors="replace") as f:
            f.seek(position)
            while True:
                line = f.readline()
                if not line or not line.endswith("\n"):
                    break  # سطر ناقص: Zeek بعده يكتبه
                position = f.tell()
                if offsets is not None and current:
                    offsets.set(path, current, position)
                yield line
        if once:
            return
        yield None  # فرصة للإرسال حتى لو الدفعة مو كاملة
        time.sleep(poll)


def run(path, sender, batch_size=500, flush_seconds=2.0, once=False, offsets=None):
    parser, batch, last, totals = Parser(), [], time.time(), {"sent": 0, "alerts": 0}
    offsets = offsets or Offsets()
    for line in follow(path, once, offsets=offsets):
        conn = parser.line(line) if line is not None else None
        if conn:
            batch.append(conn)
        if batch and (len(batch) >= batch_size or time.time() - last >= flush_seconds):
            result = sender.send(batch)
            offsets.save()  # بعد ما الدفعة وصلت: إعادة التشغيل تكمّل من هنا
            totals["sent"] += len(batch)
            totals["alerts"] += result.get("alerts", 0)
            for r in result.get("results", []):
                if r.get("is_attack"):
                    print(f"[{r['severity'].upper()}] {r['prediction']} incident={r.get('incident_id')}", flush=True)
            batch, last = [], time.time()
    if batch:
        result = sender.send(batch)
        offsets.save()
        totals["sent"] += len(batch)
        totals["alerts"] += result.get("alerts", 0)
    return totals


def folder_gone(folder):
    """المجلد انحذف. داخل Docker المسار يبقى يأشر على المجلد القديم المحذوف، وهذا يبين بـ st_nlink = 0."""
    try:
        return os.stat(folder).st_nlink == 0
    except FileNotFoundError:
        return True


def watch_folder(folder, interval=10.0, stop=os._exit):
    """كل 10 ثواني: لو مجلد السجلات انحذف، نطلع حتى Docker يعيد التشغيل ويربطنا بالمجلد الجديد.
    os._exit لأن sys.exit من thread ما يطلّع البرنامج."""
    while True:
        time.sleep(interval)
        if folder_gone(folder):
            print(f"log folder {folder} was replaced (Zeek restarted): exiting so Docker restarts the collector "
                  "on the new folder", flush=True)
            stop(1)
            return


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("conn_log")
    ap.add_argument("--url", default=os.getenv("FOG_API_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--key", default=os.getenv("FOG_COLLECTOR_KEY", ""))
    ap.add_argument("--batch", type=int, default=500)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--cacert", help="trust this certificate (e.g. certs/cert.pem from manage.py make-cert)")
    ap.add_argument("--no-sites", action="store_true",
                    help="do not send site names from dns.log / ssl.log / http.log (next to conn.log)")
    args = ap.parse_args(argv)
    if not args.key:
        sys.exit("give an analyst API key with --key or FOG_COLLECTOR_KEY")
    folder = os.path.dirname(os.path.abspath(args.conn_log))
    if not args.once and os.path.isdir(folder):
        threading.Thread(target=watch_folder, args=(folder,), daemon=True, name="folder-watch").start()
    site_sender = Sender(args.url, args.key, args.cacert, path="/sites/batch", field="visits")
    if not args.no_sites and not args.once:
        def sites_forever():
            while True:
                try:
                    run_sites(folder, site_sender, offsets=offsets_for("sites"))
                except SystemExit as error:  # الـ API رفض (مفتاح، نسخة قديمة): conn.log يكمل، ونرجع نحاول بعد دقيقة
                    print(f"site names stopped: {error} - retrying in 60s", flush=True)
                    time.sleep(60)
        threading.Thread(target=sites_forever, daemon=True, name="sites").start()
    totals = run(args.conn_log, Sender(args.url, args.key, args.cacert), args.batch, once=args.once,
                 offsets=offsets_for("conn", args.once))
    print(f"done: {totals['sent']} connections sent, {totals['alerts']} alerts", flush=True)
    if not args.no_sites and args.once:
        sites = run_sites(folder, site_sender, once=True)
        print(f"done: {sites['sent']} site visits sent, {sites['alerts']} malicious", flush=True)


if __name__ == "__main__":
    main()
