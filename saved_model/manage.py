# -*- coding: utf-8 -*-
"""
أوامر الإدارة:
  python manage.py create-user NAME ROLE     ROLE = viewer / analyst / admin. يطبع المفتاح مرة وحدة بس
  python manage.py list-users
  python manage.py disable-user NAME
  python manage.py rotate-key NAME           مفتاح جديد (القديم يبطل فوراً)
  python manage.py enroll-mfa NAME           يطبع رابط otpauth لتطبيق المصادقة (Google/Microsoft Authenticator)
  python manage.py revoke-all                زر الطوارئ: كل المفاتيح والتوكنات تبطل
  python manage.py verify-audit              يتأكد إن سجل التدقيق ما انلعب بيه (سلسلة hash)
  python manage.py purge                     يطبق مدة الاحتفاظ (FOG_RETENTION_DAYS) الآن
  python manage.py close-incidents [SOURCE]  يسكّر كل الحوادث المفتوحة (او network / phishing / llm بس).
                                             الإنذارات تبقى محفوظة؛ بس العداد يبدي من الصفر
  python manage.py models                    نسخ الموديلات بالسجل
  python manage.py rollback NAME VERSION     يرجّع موديل لنسخة سابقة (يتحقق من hash الملف)
  python manage.py make-cert [HOST ...]      شهادة HTTPS ذاتية التوقيع بمجلد certs/ (للتجربة والشبكة الداخلية؛
                                             بالإنتاج استخدم Caddy بـ docker-compose او Let's Encrypt)
هذي الأوامر تشتغل على قاعدة البيانات مباشرة، فهي طريق الطوارئ لمن عنده وصول للسيرفر نفسه.
"""
import datetime
import ipaddress
import json
import os
import sys

import storage

HERE = os.path.dirname(os.path.abspath(__file__))
CERT_DIR = os.path.join(HERE, "certs")


def make_cert(hosts):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    hosts = hosts or ["localhost", "127.0.0.1"]
    key = ec.generate_private_key(ec.SECP256R1())
    names = []
    for h in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            names.append(x509.DNSName(h))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "FOG IDS")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .sign(key, hashes.SHA256()))
    os.makedirs(CERT_DIR, exist_ok=True)
    with open(os.path.join(CERT_DIR, "key.pem"), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(os.path.join(CERT_DIR, "cert.pem"), "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"wrote {CERT_DIR}\\cert.pem and key.pem for {', '.join(hosts)} (valid 1 year)")
    print("run with:  set FOG_SSL_CERT=certs\\cert.pem & set FOG_SSL_KEY=certs\\key.pem & python run_server.py")


# close-incidents خطير هم: يقدر يخفي هجوم شغال، فيحتاج root بالإنتاج وينسجل وينبّه مثل البقية
DANGEROUS = {"create-user", "disable-user", "rotate-key", "enroll-mfa", "revoke-all", "purge", "rollback",
             "close-incidents"}


def elevated():
    """root بلينكس / Administrator بويندوز."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def guard(command):
    """هذي الأوامر تتجاوز الدخول و MFA، فبالإنتاج تحتاج صلاحيات root/Administrator، وكلها تنبّه وتنسجل."""
    if command not in DANGEROUS:
        return
    if os.getenv("FOG_ENV", "") == "production" and not elevated():
        sys.exit(f"'{command}' bypasses API authentication: in production run it as root/Administrator "
                 "(sudo python manage.py ...)")
    import getpass
    import notifier
    who = f"cli:{getpass.getuser()}"
    notifier.notify(f"cli_{command.replace('-', '_')}", f"manage.py {command} run on the server by {who}",
                    {"command": command, "args": sys.argv[2:3]}, who, wait=True)


def main(args):
    if args:
        guard(args[0])
    store = storage.get_store()
    if len(args) == 3 and args[0] == "create-user":
        key = store.add_user(args[1], args[2])
        print(f"user '{args[1]}' ({args[2]}) created.\nAPI key (shown ONCE, save it now): {key}")
    elif args == ["list-users"]:
        for u in store.list_users():
            print(f"{u['name']:20} {u['role']:8} {'active' if u['active'] else 'disabled'}")
    elif len(args) == 2 and args[0] == "disable-user":
        print("disabled" if store.set_user_active(args[1], False) else "user not found")
    elif len(args) == 2 and args[0] == "rotate-key":
        key = store.rotate_key(args[1])
        print(f"new API key (shown ONCE): {key}" if key else "user not found")
    elif len(args) == 2 and args[0] == "enroll-mfa":
        import fog_crypto
        if not store.get_user(args[1]):
            sys.exit("user not found")
        secret = fog_crypto.new_totp_secret()
        store.set_totp(args[1], secret)
        print(f"scan or paste into your authenticator app:\n  {fog_crypto.totp_uri(secret, args[1])}\n"
              f"current code (check it matches the app): {fog_crypto.totp(secret)}")
    elif args == ["revoke-all"]:
        print("revoked keys for:", ", ".join(store.revoke_all_keys()) or "(nobody)")
        print("all short tokens are invalid too. Give users new keys: python manage.py rotate-key NAME")
    elif args == ["verify-audit"]:
        print(store.verify_audit())
    elif args == ["purge"]:
        print(store.purge())
    elif args and args[0] == "close-incidents" and len(args) <= 2:
        source = args[1] if len(args) == 2 else None
        if source not in (None, "network", "phishing", "llm"):
            sys.exit("SOURCE must be network, phishing or llm")
        print(f"closed {store.close_incidents(source)} incident(s)")
    elif args == ["models"]:
        import mlops
        for name, versions in mlops.load_registry().items():
            for v in versions:
                print(f"{name:18} v{v['version']:<3} {'ACTIVE' if v['active'] else '      '} {v['trained_at'][:19]} "
                      f"{json.dumps(v['metrics'])}")
    elif len(args) == 3 and args[0] == "rollback":
        import mlops
        target = mlops.rollback(args[1], args[2])
        print(f"{args[1]} restored to v{target['version']} - restart the API to load it")
    elif args and args[0] == "make-cert":
        make_cert(args[1:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
