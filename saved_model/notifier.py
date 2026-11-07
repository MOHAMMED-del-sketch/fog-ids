# -*- coding: utf-8 -*-
"""
تنبيهات فورية للعمليات الحساسة: زر الطوارئ، موافقة رغم رفض الفحص الآلي، موافقة admin وحيد (قفل زمني)،
إنشاء admin، قفل MFA، تلاعب بسجل التدقيق، انحراف الموديل، وأوامر manage.py الخطيرة.
الفكرة: لو حساب admin انخرق، صاحبه الحقيقي يعرف فوراً ويلحق يلغي.

  FOG_ALERT_WEBHOOK   رابط https يستقبل JSON فيه "text" (Slack / Microsoft Teams / Telegram:
                      https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>)
  FOG_SMTP_HOST, FOG_SMTP_PORT (587), FOG_SMTP_USER, FOG_SMTP_PASSWORD, FOG_ALERT_EMAIL_TO, FOG_ALERT_EMAIL_FROM
كل تنبيه ينكتب كمان بسجل التدقيق (سلسلة HMAC)، فحتى لو التنبيه ما وصل يبقى أثره.
الإرسال بـ thread منفصل وما يرمي استثناء: فشل التنبيه ما يوقف العملية.
"""
import json
import os
import smtplib
import socket
import threading
import time
import urllib.request
from email.message import EmailMessage

SENT = []  # آخر التنبيهات (للاختبارات ولـ /alerts/security)


def _webhook(url, payload):
    if not url.startswith("https://") and not url.startswith(("http://127.0.0.1", "http://localhost")):
        print("WARNING: FOG_ALERT_WEBHOOK must be https:// - alert not sent", flush=True)
        return
    req = urllib.request.Request(url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10):  # nosec B310 - محصور بـ https (او localhost للتجربة)
        pass


def _email(subject, body):
    msg = EmailMessage()
    msg["Subject"], msg["To"] = subject, os.environ["FOG_ALERT_EMAIL_TO"]
    msg["From"] = os.getenv("FOG_ALERT_EMAIL_FROM", os.getenv("FOG_SMTP_USER", "fog-ids@localhost"))
    msg.set_content(body)
    with smtplib.SMTP(os.environ["FOG_SMTP_HOST"], int(os.getenv("FOG_SMTP_PORT", "587")), timeout=15) as s:
        s.starttls()  # ما نرسل كلمة السر بدون تشفير
        if os.getenv("FOG_SMTP_USER"):
            s.login(os.environ["FOG_SMTP_USER"], os.environ["FOG_SMTP_PASSWORD"])
        s.send_message(msg)


def _deliver(event, text, detail):
    payload = {"text": text, "event": event, "detail": detail, "host": socket.gethostname()}
    if os.getenv("FOG_ALERT_WEBHOOK"):
        try:
            _webhook(os.environ["FOG_ALERT_WEBHOOK"], payload)
        except Exception as error:
            print(f"WARNING: alert webhook failed: {error}", flush=True)
    if os.getenv("FOG_SMTP_HOST") and os.getenv("FOG_ALERT_EMAIL_TO"):
        try:
            _email(f"[FOG IDS] {event}", text + "\n\n" + json.dumps(detail, ensure_ascii=False, indent=2))
        except Exception as error:
            print(f"WARNING: alert email failed: {error}", flush=True)


def notify(event, text, detail=None, user=None, wait=False):
    """event: اسم قصير (kill_switch, override_approval...). wait=True للاختبارات و manage.py."""
    detail = detail or {}
    SENT.append({"ts": time.time(), "event": event, "text": text, "detail": detail, "user": user})
    del SENT[:-200]
    print(f"SECURITY ALERT [{event}] {text}", flush=True)
    try:
        import storage
        storage.get_store().audit(user, None, "EVENT", f"security:{event}", 200, "-", 0.0)
    except Exception as error:
        print(f"WARNING: could not write security event to audit log: {error}", flush=True)
    t = threading.Thread(target=_deliver, args=(event, text, detail), daemon=True)
    t.start()
    if wait:
        t.join(20)
