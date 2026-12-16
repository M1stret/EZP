#!/usr/bin/env bash
# Однократная настройка Vault для Kubernetes-аутентификации.
#
#   VAULT_ADDR=https://vault.example.com VAULT_TOKEN=<root> ./deploy/secrets/vault-auth-setup.sh
#
# Требуется vault CLI и доступ к API кластера (kubectl).
# Скрипт ничего не пишет в репозиторий: токены только в переменных окружения.

set -euo pipefail

: "${VAULT_ADDR:?нужен VAULT_ADDR}"
: "${VAULT_TOKEN:?нужен VAULT_TOKEN (root или с правами на auth/ и policy/)}"

ROLE="${ROLE:-openesign}"
SA_NAMESPACE="${SA_NAMESPACE:-openesign}"
SA_NAME="${SA_NAME:-openesign}"
POLICY="${POLICY:-openesign}"

echo "==> включаем auth/kubernetes (повторный запуск не ломает)"
vault auth enable kubernetes 2>/dev/null || true

# Токен ревьюера и CA берём из кластера.
K8S_HOST="${K8S_HOST:-https://kubernetes.default.svc}"
TOKEN_REVIEWER_JWT="$(kubectl create token -n kube-system vault-auth --duration=8760h 2>/dev/null || true)"
if [ -z "${TOKEN_REVIEWER_JWT}" ]; then
  echo "нет ServiceAccount vault-auth в kube-system — создайте его и повторите:" >&2
  echo "  kubectl -n kube-system create sa vault-auth" >&2
  echo "  kubectl create clusterrolebinding vault-auth-delegator \\" >&2
  echo "    --clusterrole=system:auth-delegator --serviceaccount=kube-system:vault-auth" >&2
  exit 1
fi
CA_CERT="$(kubectl config view --raw --minify --flatten -o jsonpath='{.clusters[0].cluster.certificate-authority-data}')"

vault write auth/kubernetes/config \
  kubernetes_host="${K8S_HOST}" \
  token_reviewer_jwt="${TOKEN_REVIEWER_JWT}" \
  kubernetes_ca_cert="@<(echo "${CA_CERT}" | base64 -d)"

echo "==> политика ${POLICY}"
vault policy write "${POLICY}" deploy/secrets/vault-policy.hcl

echo "==> роль ${ROLE} для ${SA_NAMESPACE}/${SA_NAME}"
vault write "auth/kubernetes/role/${ROLE}" \
  bound_service_account_names="${SA_NAME}" \
  bound_service_account_namespaces="${SA_NAMESPACE}" \
  policies="${POLICY}" \
  ttl=1h

echo "готово: поды ${SA_NAMESPACE}/${SA_NAME} могут читать секрет ключа"
