# -*- coding: utf-8 -*-
"""
حماية الـ API نفسه (مو الموديل): من وجهة نظر الهكر، اي endpoint مفتوح بدون حدود ممكن:
  - يتجرب عليه آلاف الصياغات بالدقيقة لحد ما يلگى وحدة تعدّي الـ Guard (brute force للـ prompt)
  - ينضرب بطلبات ضخمة تستهلك الذاكرة والـ CPU (DoS)
  - ينفتح داخل iframe بموقع ثاني (clickjacking)

الإعدادات بمتغيرات البيئة:
  FOG_API_KEY     لو انضبط، كل طلب POST لازم يجي بهيدر X-API-Key بنفس القيمة
  FOG_RATE_LIMIT  عدد طلبات POST بالدقيقة لكل IP (الافتراضي 60، و 0 يلغي الحد؛ مثلاً وقت فحص garak)
"""
import hmac
import os
import time
from collections import defaultdict, deque

from fastapi.responses import JSONResponse

API_KEY = os.getenv("FOG_API_KEY", "")
RATE_LIMIT = int(os.getenv("FOG_RATE_LIMIT", "60"))
MAX_BODY_BYTES = 512 * 1024
WINDOW_SECONDS = 60

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; "
        "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    ),
}


def install(app):
    recent = defaultdict(deque)  # IP -> اوقات طلباته بآخر دقيقة

    def reject(status, detail):
        return JSONResponse({"detail": detail}, status_code=status, headers=SECURITY_HEADERS)

    @app.middleware("http")
    async def protect(request, call_next):
        if request.method == "POST":
            try:
                length = int(request.headers.get("content-length", ""))
            except ValueError:
                return reject(411, "Content-Length is required.")
            if length > MAX_BODY_BYTES:
                return reject(413, "Request body is too large.")
            # compare_digest حتى ما يقدر يخمّن المفتاح حرف حرف من زمن الرد
            if API_KEY and not hmac.compare_digest(request.headers.get("x-api-key", ""), API_KEY):
                return reject(401, "Missing or wrong X-API-Key.")
            if RATE_LIMIT > 0:
                now = time.monotonic()
                times = recent[request.client.host if request.client else "unknown"]
                while times and now - times[0] > WINDOW_SECONDS:
                    times.popleft()
                if len(times) >= RATE_LIMIT:
                    return reject(429, "Too many requests, try again in a minute.")
                times.append(now)
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    if not API_KEY:
        print("WARNING: FOG_API_KEY is not set - the API accepts requests without a key.", flush=True)
