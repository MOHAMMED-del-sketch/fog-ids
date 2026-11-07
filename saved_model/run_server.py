# -*- coding: utf-8 -*-
"""
تشغيل السيرفر، مع HTTPS لو انضبطت الشهادة:
  python run_server.py                 -> api:app على المنفذ 8000
  python run_server.py phishing        -> phishing_api:app على المنفذ 8001

  FOG_SSL_CERT / FOG_SSL_KEY   مسار الشهادة والمفتاح (python manage.py make-cert يسويهم للتجربة)
  FOG_HOST / FOG_PORT          الافتراضي 127.0.0.1 (بالـ Docker يصير 0.0.0.0)
  FOG_WORKERS                  عدد العمليات (الافتراضي 1). اختبار التحمّل: عملية وحدة ~15-18 طلب/ثانية لـ /predict
                               المفرد مهما زاد التزامن، فللحمل العالي زيد العمليات او استخدم /predict/batch
                               (~2,500 اتصال/ثانية). اكثر من عملية يحتاج PostgreSQL و Redis: سلسلة التدقيق ومراقب
                               السلوك وحد الطلبات لازم يتشاركون بين العمليات.
"""
import os
import sys

import uvicorn

HERE = os.path.dirname(os.path.abspath(__file__))
APPS = {"api": ("api:app", HERE, 8000),
        "phishing": ("phishing_api:app", os.path.join(HERE, "phishing_layer"), 8001)}

if __name__ == "__main__":
    target, app_dir, port = APPS[sys.argv[1] if len(sys.argv) > 1 else "api"]
    cert, key = os.getenv("FOG_SSL_CERT"), os.getenv("FOG_SSL_KEY")
    if bool(cert) != bool(key):
        sys.exit("set both FOG_SSL_CERT and FOG_SSL_KEY, or neither")
    if not cert:
        print("WARNING: HTTPS is off (FOG_SSL_CERT not set) - API keys travel in clear text over the network.", flush=True)
    workers = int(os.getenv("FOG_WORKERS", "1"))
    if workers > 1 and not (os.getenv("FOG_DATABASE_URL", "").startswith("postgresql") and os.getenv("FOG_REDIS_URL")):
        sys.exit("FOG_WORKERS > 1 needs FOG_DATABASE_URL=postgresql+psycopg://... and FOG_REDIS_URL "
                 "(SQLite and in-memory state cannot be shared safely between processes)")
    sys.path.insert(0, HERE)
    import fog_crypto
    if fog_crypto.PRODUCTION:
        fog_crypto.require_keys()  # رسالة واضحة قبل ما يبدي uvicorn
    uvicorn.run(target, app_dir=app_dir, host=os.getenv("FOG_HOST", "127.0.0.1"), workers=workers,
                port=int(os.getenv("FOG_PORT", port)), ssl_certfile=cert, ssl_keyfile=key,
                proxy_headers=True, forwarded_allow_ips=os.getenv("FOG_TRUSTED_PROXIES", "127.0.0.1"))
