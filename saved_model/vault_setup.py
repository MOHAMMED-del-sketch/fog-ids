# -*- coding: utf-8 -*-
"""
نقل مفاتيح التشفير من ملف .env الى HashiCorp Vault، حتى ما تبقى المفاتيح بملف على نفس السيرفر ويا القاعدة.

بالـ Docker (docker-compose.vault.yml):
  V="docker compose -f docker-compose.yml -f docker-compose.vault.yml"
  $V run --rm vault-setup certs        1) CA داخلي + شهادة TLS للـ Vault
  $V up -d vault                       2) تشغيل الـ Vault
  $V run --rm vault-setup init         3) تهيئة + فتح + AppRole + نقل المفاتيح (مرة وحدة)
  احذف FOG_DATA_KEY / FOG_JWT_KEY / FOG_AUDIT_KEY / FOG_BACKUP_KEY من .env
  $V up -d                             4) كل النظام، والمفاتيح من الـ Vault

بعد كل إعادة تشغيل للـ Vault يرجع مقفول (sealed)، وخدمات FOG ما تشتغل لحد ما تفتحه:
  $V run --rm vault-setup unseal       يطلب 3 من مفاتيح الفتح الخمسة (ما تنطبع على الشاشة)
  $V run --rm vault-setup status

شنو يسوي init:
  - Vault جديد: 5 مفاتيح فتح (Shamir، يحتاج 3 منها) + root token. تنطبع مرة وحدة: وزّعها على 5 أشخاص، اوفلاين.
  - KV v2 بمسار secret/، وسياسة fog-ids تقرأ secret/data/fog-ids بس (ما تكتب، وما تقرأ غيره).
  - AppRole fog-ids: توكن ساعة وحدة. role_id و secret_id بملفات يقراها مستخدم fog بس.
  - المفاتيح: الموجودة بالبيئة (.env) تنتقل كما هي (البيانات المشفرة تبقى تنقرأ)، والناقصة تتولد.
    مفتاح موجود بالـ Vault ما ينكتب فوقه ابداً (لو انكتب، كل البيانات المشفرة تضيع).
  - بالنهاية الـ root token ينسحب. لو احتجته: vault operator generate-root بمفاتيح الفتح.
"""
import argparse
import base64
import datetime
import getpass
import json
import os
import shutil
import sys
import urllib.error

import fog_crypto

KEY_NAMES = ["FOG_DATA_KEY", "FOG_JWT_KEY", "FOG_AUDIT_KEY", "FOG_BACKUP_KEY"]
SHARES, THRESHOLD = 5, 3
POLICY = "fog-ids"
ROLE = "fog-ids"


def vault(path, token=None, body=None):
    return fog_crypto._vault_request(os.environ["VAULT_ADDR"], path, token=token, body=body)


def kv_path():
    path = os.environ["FOG_VAULT_PATH"].strip("/")  # secret/data/fog-ids
    mount, kind, rest = path.split("/", 2)
    if kind != "data":
        sys.exit("FOG_VAULT_PATH must be a KV v2 path like secret/data/fog-ids")
    return mount, rest


# ---------- الشهادات ----------
def make_certs(out_dir, hosts):
    """CA داخلي (يوقّع بس) + شهادة سيرفر للـ Vault موقعة منه. الخدمات تثق بالـ CA هذا بس، مو بكل CA بالعالم."""
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FOG IDS internal CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now)
          .not_valid_after(now + datetime.timedelta(days=3650))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))

    key = ec.generate_private_key(ec.SECP256R1())
    names = []
    for h in hosts:
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            names.append(x509.DNSName(h))
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hosts[0])]))
            .issuer_name(ca_name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=True,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))

    os.makedirs(out_dir, exist_ok=True)
    pem = serialization.Encoding.PEM
    private = (serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    _write(os.path.join(out_dir, "ca.crt"), ca.public_bytes(pem), 0o644)
    _write(os.path.join(out_dir, "vault.crt"), cert.public_bytes(pem) + ca.public_bytes(pem), 0o644)
    _write(os.path.join(out_dir, "vault.key"), key.private_bytes(pem, *private), 0o600)
    # مفتاح الـ CA ما ينحفظ: ما نحتاجه بعد، ولو انسرق يوقّع شهادة Vault مزيفة. شهادة جديدة = certs من جديد
    print(f"wrote {out_dir}/ca.crt, vault.crt, vault.key for {', '.join(hosts)}")


def _write(path, data, mode, owner=None):
    if isinstance(data, str):
        data = data.encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, mode)
    if owner and hasattr(os, "chown"):
        try:
            shutil.chown(path, owner, owner)
        except (LookupError, PermissionError) as error:
            print(f"WARNING: could not give {path} to {owner}: {error}")


# ---------- التهيئة ----------
def status():
    s = vault("sys/seal-status")
    print(json.dumps({k: s.get(k) for k in ("initialized", "sealed", "t", "n", "progress", "version")}))
    return s


def unseal_with(keys):
    for k in keys:
        if not vault("sys/unseal", body={"key": k})["sealed"]:
            return True
    return False


def init(creds_dir, owner, keys_file):
    s = vault("sys/seal-status")
    if s["initialized"]:
        sys.exit("Vault is already initialized. To add FOG keys to it, ask its admin for a token with write access "
                 "and run: vault_setup.py init-existing (needs VAULT_TOKEN)")
    result = vault("sys/init", body={"secret_shares": SHARES, "secret_threshold": THRESHOLD})
    unseal_keys, root = result["keys_base64"], result["root_token"]
    secret = {"unseal_keys": unseal_keys, "threshold": THRESHOLD,
              "note": "give each key to a different person and keep them offline. "
                      f"Any {THRESHOLD} of them open Vault after every restart; losing more than "
                      f"{SHARES - THRESHOLD} means the FOG keys (and all encrypted data) are gone."}
    if keys_file:
        _write(keys_file, json.dumps(secret, indent=2), 0o600)
        print(f"unseal keys written to {keys_file} (0600) - move them offline and delete the file")
    else:
        print("=" * 72)
        print(f"UNSEAL KEYS - shown once. Any {THRESHOLD} of {SHARES} open Vault after a restart.")
        for i, k in enumerate(unseal_keys, 1):
            print(f"  {i}: {k}")
        print("Give each to a different person, offline. Lose more than "
              f"{SHARES - THRESHOLD} and the encrypted data is gone for good.")
        print("=" * 72)
    if not unseal_with(unseal_keys[:THRESHOLD]):
        sys.exit("Vault did not unseal")
    configure(root, creds_dir, owner)
    vault("auth/token/revoke-self", token=root, body={})
    print("root token revoked (regenerate with `vault operator generate-root` and the unseal keys if ever needed)")


def init_existing(creds_dir, owner):
    """Vault موجود عند الشركة: يحتاج توكن admin بـ VAULT_TOKEN (يتسحب منه بس اللي نحتاجه)."""
    token = os.getenv("VAULT_TOKEN") or getpass.getpass("Vault admin token: ")
    configure(token, creds_dir, owner)


def configure(token, creds_dir, owner):
    mount, name = kv_path()
    mounts = vault("sys/mounts", token=token)
    mounts = mounts.get("data", mounts)
    if f"{mount}/" not in mounts:
        vault(f"sys/mounts/{mount}", token=token, body={"type": "kv", "options": {"version": "2"}})
    auths = vault("sys/auth", token=token)
    auths = auths.get("data", auths)
    if "approle/" not in auths:
        vault("sys/auth/approle", token=token, body={"type": "approle"})
    # قراءة مسار FOG بس: لو انسرق الـ secret_id، ما يوصل لأسرار ثانية بالـ Vault ولا يقدر يغيّر المفاتيح
    vault(f"sys/policies/acl/{POLICY}", token=token,
          body={"policy": f'path "{mount}/data/{name}" {{\n  capabilities = ["read"]\n}}\n'})
    vault(f"auth/approle/role/{ROLE}", token=token,
          body={"token_policies": [POLICY], "token_ttl": "1h", "token_max_ttl": "4h", "token_no_default_policy": True})

    existing = {}
    try:
        existing = vault(f"{mount}/data/{name}", token=token)["data"]["data"]
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
    keys, moved, made = dict(existing), [], []
    for k in KEY_NAMES:
        if k in existing:
            continue  # ما نكتب فوق مفتاح موجود: البيانات المشفرة بيه تضيع
        value = os.getenv(k, "")
        if value:
            if len(base64.b64decode(value)) != 32:
                sys.exit(f"{k} in the environment is not 32 bytes (base64)")
            moved.append(k)
        else:
            value = base64.b64encode(os.urandom(32)).decode()
            made.append(k)
        keys[k] = value
    if moved or made:
        vault(f"{mount}/data/{name}", token=token, body={"data": keys})
    print(f"keys in Vault at {mount}/data/{name}: kept {sorted(existing) or '-'}, "
          f"moved from .env {moved or '-'}, generated {made or '-'}")

    role_id = vault(f"auth/approle/role/{ROLE}/role-id", token=token)["data"]["role_id"]
    secret_id = vault(f"auth/approle/role/{ROLE}/secret-id", token=token, body={})["data"]["secret_id"]
    os.makedirs(creds_dir, exist_ok=True)
    _write(os.path.join(creds_dir, "role_id"), role_id, 0o400, owner)
    _write(os.path.join(creds_dir, "secret_id"), secret_id, 0o400, owner)
    print(f"AppRole credentials written to {creds_dir} (readable by {owner or 'this user'} only)")
    if moved:
        print(f"NOW delete {', '.join(moved)} from .env - while they stay there they are used instead of Vault")


def unseal_interactive():
    s = vault("sys/seal-status")
    while s["sealed"]:
        key = getpass.getpass(f"unseal key ({s['progress']}/{s['t']}): ").strip()
        s = vault("sys/unseal", body={"key": key})
    print("Vault is unsealed")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["certs", "init", "init-existing", "unseal", "status"])
    ap.add_argument("--tls-dir", default=os.getenv("VAULT_TLS_DIR", "/vault-tls"))
    ap.add_argument("--creds-dir", default=os.getenv("VAULT_CREDS_DIR", "/vault-creds"))
    ap.add_argument("--owner", default=os.getenv("FOG_SERVICE_USER", "fog"), help="user the FOG services run as")
    ap.add_argument("--hosts", nargs="+", default=["vault", "localhost", "127.0.0.1"])
    ap.add_argument("--keys-file", help="write the unseal keys to this 0600 file instead of the screen")
    a = ap.parse_args(argv)
    if a.command == "certs":
        make_certs(a.tls_dir, a.hosts)
    elif a.command == "status":
        status()
    elif a.command == "unseal":
        unseal_interactive()
    elif a.command == "init":
        init(a.creds_dir, a.owner, a.keys_file)
    else:
        init_existing(a.creds_dir, a.owner)


if __name__ == "__main__":
    main()
