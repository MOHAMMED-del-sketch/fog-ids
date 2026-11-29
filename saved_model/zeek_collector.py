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
"""
import argparse
import json
import os
import ssl
import sys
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
    def __init__(self):
        self.fields = None

    def line(self, raw):
        raw = raw.rstrip("\n")
        if not raw:
            return None
        if raw.startswith("{"):
            return to_connection(json.loads(raw))
        if raw.startswith("#fields"):
            self.fields = raw.split("\t")[1:]
            return None
        if raw.startswith("#") or not self.fields:
            return None
        values = raw.split("\t")
        return to_connection(dict(zip(self.fields, values))) if len(values) >= len(self.fields) else None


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


def follow(path, once=False, poll=1.0):
    """يرجع الأسطر الجديدة، ويرجع لأول الملف لو تبدل (تدوير)."""
    position, identity = 0, None
    while True:
        try:
            stat = os.stat(path)
        except FileNotFoundError:
            if once:
                return
            time.sleep(poll)
            continue
        current = (stat.st_ino, stat.st_dev) if stat.st_ino else None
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
                yield line
        if once:
            return
        yield None  # فرصة للإرسال حتى لو الدفعة مو كاملة
        time.sleep(poll)


def run(path, sender, batch_size=500, flush_seconds=2.0, once=False):
    parser, batch, last, totals = Parser(), [], time.time(), {"sent": 0, "alerts": 0}
    for line in follow(path, once):
        conn = parser.line(line) if line is not None else None
        if conn:
            batch.append(conn)
        if batch and (len(batch) >= batch_size or time.time() - last >= flush_seconds):
            result = sender.send(batch)
            totals["sent"] += len(batch)
            totals["alerts"] += result.get("alerts", 0)
            for r in result.get("results", []):
                if r.get("is_attack"):
                    print(f"[{r['severity'].upper()}] {r['prediction']} incident={r.get('incident_id')}", flush=True)
            batch, last = [], time.time()
    if batch:
        result = sender.send(batch)
        totals["sent"] += len(batch)
        totals["alerts"] += result.get("alerts", 0)
    return totals


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("conn_log")
    ap.add_argument("--url", default=os.getenv("FOG_API_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--key", default=os.getenv("FOG_COLLECTOR_KEY", ""))
    ap.add_argument("--batch", type=int, default=500)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--cacert", help="trust this certificate (e.g. certs/cert.pem from manage.py make-cert)")
    args = ap.parse_args(argv)
    if not args.key:
        sys.exit("give an analyst API key with --key or FOG_COLLECTOR_KEY")
    totals = run(args.conn_log, Sender(args.url, args.key, args.cacert), args.batch, once=args.once)
    print(f"done: {totals['sent']} connections sent, {totals['alerts']} alerts", flush=True)


if __name__ == "__main__":
    main()
