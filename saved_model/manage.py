# -*- coding: utf-8 -*-
"""
أوامر الإدارة:
  python manage.py create-user NAME ROLE     ROLE = viewer / analyst / admin. يطبع المفتاح مرة وحدة بس
  python manage.py list-users
  python manage.py disable-user NAME
  python manage.py make-cert [HOST ...]      شهادة HTTPS ذاتية التوقيع بمجلد certs/ (للتجربة والشبكة الداخلية؛
                                             بالإنتاج استخدم شهادة من جهة موثوقة مثل Let's Encrypt)
"""
import datetime
import ipaddress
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


def main(args):
    store = storage.get_store()
    if len(args) == 3 and args[0] == "create-user":
        key = store.add_user(args[1], args[2])
        print(f"user '{args[1]}' ({args[2]}) created.\nAPI key (shown ONCE, save it now): {key}")
    elif args == ["list-users"]:
        for u in store.list_users():
            print(f"{u['name']:20} {u['role']:8} {'active' if u['active'] else 'disabled'}")
    elif len(args) == 2 and args[0] == "disable-user":
        print("disabled" if store.set_user_active(args[1], False) else "user not found")
    elif args and args[0] == "make-cert":
        make_cert(args[1:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
