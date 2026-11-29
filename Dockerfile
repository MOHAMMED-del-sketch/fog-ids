# صورة وحدة للخدمتين (api و phishing)، والاختيار بأمر التشغيل بـ docker-compose.yml
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONIOENCODING=utf-8 \
    FOG_HOST=0.0.0.0

WORKDIR /app
COPY saved_model/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY saved_model /app
# مستخدم بدون صلاحيات root: لو انخرق السيرفر، المهاجم ما يملك الحاوية
RUN useradd --create-home --uid 10001 fog && mkdir -p /data && chown -R fog /app /data
USER fog

EXPOSE 8000 8001
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import os,urllib.request,ssl;p=os.getenv('FOG_PORT','8000');h=os.getenv('FOG_HEALTH_PATH','/');s='https' if os.getenv('FOG_SSL_CERT') else 'http';urllib.request.urlopen(f'{s}://127.0.0.1:{p}{h}',context=ssl._create_unverified_context(),timeout=4)"
CMD ["python", "run_server.py", "api"]
