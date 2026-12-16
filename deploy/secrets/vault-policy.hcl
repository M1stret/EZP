# Политика Vault: только чтение одного секрета — ключа подписи.
#   vault policy write openesign deploy/secrets/vault-policy.hcl
path "secret/data/openesign" {
  capabilities = ["read"]
}

# Метаданные нужны клиенту KV v2, чтобы понять версию секрета.
path "secret/metadata/openesign" {
  capabilities = ["read"]
}
