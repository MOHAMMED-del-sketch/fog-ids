# HashiCorp Vault لمفاتيح FOG IDS (docker-compose.vault.yml)
# التخزين ملف على volume، و TLS بشهادة من CA داخلي (vault_setup.py certs).
# لشركة بيها Vault جاهز: ما تحتاج هذا الملف؛ استخدم vault_setup.py init-existing.

storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address         = "0.0.0.0:8200"
  tls_cert_file   = "/vault/config/tls/vault.crt"
  tls_key_file    = "/vault/config/tls/vault.key"
  tls_min_version = "tls12"
}

api_addr     = "https://vault:8200"
ui           = false
log_level    = "warn"
