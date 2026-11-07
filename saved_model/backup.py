# -*- coding: utf-8 -*-
"""
نسخ احتياطي مشفر: قاعدة البيانات + سجل الموديلات + خط الأساس + المراسي، مضغوطة ومشفرة بـ AES-256-GCM.

  python backup.py create              ينسخ لـ FOG_BACKUP_DIR (مجلد على جهاز ثاني / قرص شبكة / bucket مركّب)
  python backup.py restore FILE DIR    يفك نسخة لمجلد (للاسترجاع او للتأكد إن النسخ تشتغل)

  FOG_BACKUP_KEY   مفتاح منفصل عن FOG_DATA_KEY (32 بايت base64)، ومكانه مو جنب النسخ: اللي يوصل للنسخ ما يقراها
  FOG_BACKUP_DIR   وين تنحفظ (الافتراضي backups/ بنفس المجلد: للتجربة بس، النسخة لازم تطلع برة السيرفر)
  FOG_BACKUP_KEEP  كم نسخة نخلي (الافتراضي 14)

يومياً: لينكس (crontab -e):  0 3 * * * cd /app && python backup.py create
        ويندوز:  schtasks /create /sc daily /st 03:00 /tn fog-backup /tr "python C:\\path\\backup.py create"
PostgreSQL يحتاج pg_dump بنفس الجهاز. كل نسخة تنفك وتنفحص مباشرة بعد ما تنكتب.
"""
import base64
import datetime
import glob
import io
import os
import secrets
import sqlite3
import subprocess  # nosec B404 - pg_dump بس، بدون shell
import sys
import tarfile
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import fog_crypto
import storage

HERE = os.path.dirname(os.path.abspath(__file__))
BACKUP_DIR = os.getenv("FOG_BACKUP_DIR", os.path.join(HERE, "backups"))
KEEP = int(os.getenv("FOG_BACKUP_KEEP", "14"))
MAGIC = b"FOGBAK1"
EXTRA_FILES = ["models/registry.json", "network_baseline.pkl"]


def _key():
    return fog_crypto._load_key("FOG_BACKUP_KEY", "backup.key")


def _dump_database(workdir):
    url = os.getenv("FOG_DATABASE_URL", storage.DEFAULT_URL)
    if url.startswith("sqlite:///"):
        src, dst = url[len("sqlite:///"):], os.path.join(workdir, "fog.db")
        with sqlite3.connect(src) as a, sqlite3.connect(dst) as b:
            a.backup(b)  # نسخة متسقة حتى والسيرفر شغال
        b.close()
        return dst
    if url.startswith("postgresql"):
        dst = os.path.join(workdir, "fog.pgdump")
        dsn = url.replace("postgresql+psycopg://", "postgresql://")
        subprocess.run(["pg_dump", "--format=custom", "--file", dst, dsn], check=True)  # nosec B603 B607
        return dst
    raise SystemExit(f"unsupported database URL for backup: {url.split(':')[0]}")


def create():
    with tempfile.TemporaryDirectory() as work:
        files = [_dump_database(work)]
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            tar.add(files[0], arcname=os.path.basename(files[0]))
            for rel in EXTRA_FILES + ([os.path.relpath(storage.ANCHOR_PATH, HERE)] if storage.ANCHOR_PATH else []):
                path = os.path.join(HERE, rel)
                if os.path.exists(path):
                    tar.add(path, arcname=rel)
    nonce = secrets.token_bytes(12)
    blob = MAGIC + nonce + AESGCM(_key()).encrypt(nonce, buf.getvalue(), MAGIC)
    os.makedirs(BACKUP_DIR, exist_ok=True)
    name = os.path.join(BACKUP_DIR, f"fog-{datetime.datetime.now():%Y%m%d-%H%M%S}.fogbak")
    with open(name, "wb") as f:
        f.write(blob)
    _decrypt(name)  # نتأكد إن النسخة تنفك فعلاً قبل ما نمسح القديمة
    for old in sorted(glob.glob(os.path.join(BACKUP_DIR, "fog-*.fogbak")))[:-KEEP]:
        os.remove(old)
    print(f"backup written and verified: {name} ({len(blob) / 1e6:.1f} MB)")
    return name


def _decrypt(path):
    with open(path, "rb") as f:
        blob = f.read()
    if not blob.startswith(MAGIC):
        raise SystemExit("not a FOG backup file")
    return AESGCM(_key()).decrypt(blob[len(MAGIC):len(MAGIC) + 12], blob[len(MAGIC) + 12:], MAGIC)


def restore(path, target):
    data = _decrypt(path)
    os.makedirs(target, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        tar.extractall(target, filter="data")  # filter=data يمنع مسارات خبيثة (../) داخل الأرشيف
    print(f"restored into {target}: {os.listdir(target)}")


if __name__ == "__main__":
    if sys.argv[1:2] == ["create"]:
        create()
    elif len(sys.argv) == 4 and sys.argv[1] == "restore":
        restore(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
