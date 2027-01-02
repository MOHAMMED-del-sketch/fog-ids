# -*- coding: utf-8 -*-
"""
جامع إنذارات Suricata: يقرأ eve.json وهو يتكتب ويرسل الإنذارات (event_type=alert بس) لـ /signatures/batch.
نفس جامع Zeek: يتحمل تدوير الملف، ويعيد المحاولة لو الـ API واكف بدون ما يضيّع الدفعة.

  python suricata_collector.py /var/log/suricata/eve.json --url https://ids.company.local --key fog_xxx
  python suricata_collector.py old_eve.json --once         يقرأ ملف كامل ويطلع

Suricata يشتغل على نفس نسخة الترافيك اللي يستلمها Zeek (منفذ الـ mirror): sudo suricata -i eth1
وحدّث القواعد: sudo suricata-update (Emerging Threats Open، مجانية).
المفتاح: --key او FOG_COLLECTOR_KEY (مستخدم analyst، نفس مفتاح جامع Zeek يصير).
"""
import argparse
import os
import sys
import time

from signatures import parse_eve
from zeek_collector import Offsets, Sender, follow, offsets_for


def run(path, sender, batch_size=500, flush_seconds=1.0, once=False, offsets=None):
    """offsets: يكمّل من وين وقف بعد إعادة التشغيل. eve.json ما يتدوّر كل ساعة، فبدونه كل إعادة تشغيل
    ترسل كل إنذارات اليوم مرة ثانية."""
    batch, last, totals = [], time.time(), {"sent": 0, "recorded": 0}
    offsets = offsets or Offsets()
    for line in follow(path, once, poll=0.5, offsets=offsets):
        alert = parse_eve(line) if line is not None else None
        if alert:
            batch.append(alert)
        if batch and (len(batch) >= batch_size or time.time() - last >= flush_seconds):
            result = sender.send(batch)
            offsets.save()
            totals["sent"] += len(batch)
            totals["recorded"] += result.get("recorded", 0)
            batch, last = [], time.time()
    if batch:
        result = sender.send(batch)
        offsets.save()
        totals["sent"] += len(batch)
        totals["recorded"] += result.get("recorded", 0)
    return totals


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("eve_json")
    ap.add_argument("--url", default=os.getenv("FOG_API_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--key", default=os.getenv("FOG_COLLECTOR_KEY", ""))
    ap.add_argument("--batch", type=int, default=500)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--cacert", help="trust this certificate (e.g. certs/cert.pem from manage.py make-cert)")
    args = ap.parse_args(argv)
    if not args.key:
        sys.exit("give an analyst API key with --key or FOG_COLLECTOR_KEY")
    sender = Sender(args.url, args.key, args.cacert, path="/signatures/batch", field="alerts")
    totals = run(args.eve_json, sender, args.batch, once=args.once, offsets=offsets_for("suricata", args.once))
    print(f"done: {totals['sent']} Suricata alerts sent, {totals['recorded']} recorded", flush=True)


if __name__ == "__main__":
    main()
