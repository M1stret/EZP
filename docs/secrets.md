# Секреты: Vault, External Secrets, Agent Injector

Ключ подписи и пароль к нему — единственные настоящие секреты сервиса.
В репозитории их нет ни в каком виде: ни `.pfx`, ни base64, ни в `values.yaml`,
ни в примерах. Сервис умеет получать ключ двумя способами.

## Как сервис читает ключ

| Способ | Переменные | Когда использовать |
|---|---|---|
| Vault KV v2 | `VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_SECRET_PATH` | ключ живёт в Vault, ротация централизована |
| Файл | `OPENESIGN_KEY_PATH` (+ `OPENESIGN_KEY_PASSWORD`) | локальный запуск, docker compose, тесты |

Если заданы `VAULT_ADDR` и `VAULT_TOKEN`, сервис идёт в Vault; иначе — в файл.
Секрет в Vault: путь `secret/data/openesign`, поле `key` — **base64 от `.pfx`**.

```bash
base64 -w0 key.pfx > key.b64
vault kv put secret/openesign key=@key.b64
```

Пароль ключа (`OPENESIGN_KEY_PASSWORD`) сервис никогда не логирует и не пишет
на диск; для продакшена его тоже стоит держать в Vault.

## Вариант A: External Secrets Operator (ESO)

ESO синхронизирует секрет Vault в обычный Secret Kubernetes. Плюс: приложение
остаётся «глупым», секрет обновляется по расписанию.

```bash
# 1. Установить ESO
helm repo add external-secrets https://charts.external-secrets.io
helm upgrade --install external-secrets external-secrets/external-secrets \
  --namespace external-secrets --create-namespace

# 2. Один раз настроить Vault (kubernetes-auth, политика, роль)
kubectl -n kube-system create sa vault-auth
kubectl create clusterrolebinding vault-auth-delegator \
  --clusterrole=system:auth-delegator --serviceaccount=kube-system:vault-auth
VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root ./deploy/secrets/vault-auth-setup.sh

# 3. Подключение и сами секреты
kubectl apply -f deploy/secrets/cluster-secret-store.yaml
kubectl apply -f deploy/secrets/external-secret.yaml          # -> Secret openesign-key
kubectl apply -f deploy/secrets/external-secret-token.yaml    # -> Secret openesign-vault-token

# 4. Проверить
kubectl -n openesign get externalsecret
kubectl -n openesign get secret openesign-key -o jsonpath='{.data.key\.pfx}' | head -c 32
```

Манифесты в `deploy/secrets/`:

| Файл | Что делает |
|---|---|
| `cluster-secret-store.yaml` | `ClusterSecretStore vault-backend`: Vault KV v2 + kubernetes-auth |
| `external-secret.yaml` | `Secret openesign-key` (поле `key.pfx`) |
| `external-secret-token.yaml` | `Secret openesign-vault-token` (поле `token`) |
| `vault-policy.hcl` | политика: только `read` на `secret/data/openesign` |
| `vault-auth-setup.sh` | включает `auth/kubernetes`, создаёт политику и роль |

Чарт уже готов к этому: при `keyFile.enabled=true` он монтирует Secret
`openesign-key` в `/etc/openesign` и выставляет `OPENESIGN_KEY_PATH`; при
`vault.enabled=true` берёт токен из `openesign-vault-token` (ссылка `optional`,
чтобы под не падал на «секрета ещё нет» стадии).

## Вариант B: Vault Agent Injector

Ключ вообще не попадает в объекты Kubernetes: сайдкар Vault Agent кладёт файл
в общий `emptyDir` пода. Включается аннотациями — они уже есть в шаблоне чарта.

```bash
helm repo add hashicorp https://helm.releases.hashicorp.com
helm upgrade --install vault hashicorp/vault --namespace vault --create-namespace \
  --set "server.dev.enabled=true" \
  --set "injector.enabled=true"
```

Включить в релизе:

```bash
helm upgrade openesign deploy/helm/openesign --namespace openesign \
  --set vault.agentInjector.enabled=true \
  --set vault.role=openesign \
  --set vault.secretPath=secret/data/openesign
```

Что появится в поде:

- контейнер `vault-agent-init` — забирает секрет до старта приложения;
- контейнер `vault-agent` — обновляет файл `/vault/secrets/key`;
- аннотация `vault.hashicorp.com/agent-inject-template-key` — шаблон, который
  превращает ответ Vault в чистый base64-ключ.

Дальше два равноправных пути: либо приложение читает `/vault/secrets/key` как
файл (`OPENESIGN_KEY_PATH=/vault/secrets/key`), либо продолжает ходить в Vault
API с токеном из того же сайдкара.

## Правила, которых держится стенд

1. **Никаких секретов в git.** В `values.yaml` только имена Secret'ов и ссылки.
   `keyFile.pfxBase64` по умолчанию пуст, и шаблон падает с понятным сообщением,
   если его включили, а значение не передали.
2. **Пароли не в env, если можно иначе.** В Kubernetes пароль Grafana — через
   `existingSecret`, ключ подписи — файлом через Secret/CSI, а не строкой в манифесте.
3. **Минимум прав.** Политика Vault разрешает `read` ровно на один путь.
   ServiceAccount сервиса не имеет прав в API Kubernetes (`automountServiceAccountToken: false`).
4. **Ротация.** ESO обновляет секрет раз в час (`refreshInterval: 1h`), Agent
   Injector — по TTL. Приложение перечитывает ключ при рестарте пода; горячая
   замена ключа без рестарта — вне рамок демо.
5. **Логи.** Токены и пароли не попадают в вывод; `KeySource::describe()`
   печатает адрес Vault и путь, но не токен.

## Проверка, что всё честно

```bash
# в репозитории нет ни .pfx, ни base64-ключей
git grep -nE "BEGIN (RSA |EC |)PRIVATE KEY|\.pfx$" || echo "чисто"

# секретов нет и в values
grep -rn "password\|token" deploy/helm/openesign/values.yaml
```
