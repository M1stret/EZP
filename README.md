```
 ██████╗  ██████╗  ███████╗ ███╗   ██╗ ███████╗ ███████╗ ██╗  ██████╗  ███╗   ██╗
██╔═══██╗ ██╔══██╗ ██╔════╝ ████╗  ██║ ██╔════╝ ██╔════╝ ██║ ██╔════╝  ████╗  ██║
██║   ██║ ██████╔╝ █████╗   ██╔██╗ ██║ █████╗   ███████╗ ██║ ██║  ███╗ ██╔██╗ ██║
██║   ██║ ██╔═══╝  ██╔══╝   ██║╚██╗██║ ██╔══╝   ╚════██║ ██║ ██║   ██║ ██║╚██╗██║
╚██████╔╝ ██║      ███████╗ ██║ ╚████║ ███████╗ ███████║ ██║ ╚██████╔╝ ██║ ╚████║
 ╚═════╝  ╚═╝      ╚══════╝ ╚═╝  ╚═══╝ ╚══════╝ ╚══════╝ ╚═╝  ╚═════╝  ╚═╝  ╚═══╝
```

# OpenESign — ГОСТ-подпись PDF как сервис

Электронная подпись документов: ГОСТ Р 34.10-2012 (256 и 512 бит) и RSA/ECDSA,
подпись и проверка PDF, консольная утилита, окно на Windows и — главное для этого
репозитория — **HTTP-сервис с полным DevOps-обвязом**: контейнер, Helm-чарт,
Terraform, CI/CD, Vault, Prometheus и Grafana.

Проект сделан как демонстрационный стенд: здесь показано, как криптографическая
библиотека превращается в сервис, который собирается в CI, сканируется на
уязвимости, деплоится в Kubernetes и наблюдаем.

---

## ⚠️ Это демо, а не продакшен

Стенд сознательно упрощён. Если вы ищете готовое к эксплуатации решение —
его здесь нет. Честный список того, чего не хватает:

| Чего нет | Почему и что делать в реальности |
|---|---|
| TLS и аутентификации на API | сервис доверяет любому, кто дотянется до порта; в реальности — mTLS или OIDC-прокси |
| Rate limiting и квот | один запрос может подписать 64 МиБ PDF; нужен лимит на уровне ingress или приложения |
| Валидации сертификата в точке входа | подпись выполняется ключом из Vault/файла без проверки срока действия и цепочки |
| КвоРума, HA-хранилища, бэкапов | Prometheus без PVC, retention 6 часов, state Terraform локальный |
| Сертифицированного СКЗИ | ГОСТ реализован на чистом Rust для совместимости, а не для УКЭП; для юридически значимой подписи нужен сертифицированный носитель |
| Юридической силы | документы, подписанные этим кодом, не имеют юридической силы УКЭП |

Всё, что перечислено как «есть», действительно проверено — командами из этого
README или в CI. Всё, что не проверено, помечено явно.

---

## Что внутри

```
crates/
  openesign-gost/  ГОСТ Р 34.10-2012 (256/512), Стрибог-256/512 — чистый Rust
  openesign-core/  ключи, сертификаты, ГОСТ-профиль PKIX и CMS, конфиг, журнал (SQLite)
  openesign-pdf/   подпись и проверка PDF (PAdES), штамп, QR-код
  openesign-cli/   консольная утилита `openesign`
  openesign-gui/   окно на Windows (Tauri 2)
  openesign-api/   HTTP-сервис на Axum: /healthz, /metrics, /sign, /verify
deploy/
  helm/openesign/  Helm-чарт сервиса (Deployment, Service, SA, ServiceMonitor, Secret)
  kind/            конфигурация локального кластера
  prometheus/      конфиг Prometheus для docker compose
  monitoring/      values для kube-prometheus-stack, Loki, Promtail + дашборд
  secrets/         ExternalSecret, ClusterSecretStore, политика Vault
infra/terraform/   Yandex Cloud: сеть, подсеть, security group, ВМ с k3s
.github/workflows/ сборка, линт, интероп-тесты, безопасность + ci.yml (test/docker/helm/terraform)
```

Сервис ничего не изобретает заново: он тонкий. Криптография живёт в
`openesign-gost`/`openesign-core`/`openesign-pdf` и используется как библиотеки.

## Архитектура

```
                    ┌──────────────────────────────────────────────┐
   curl / клиент ──▶│  openesign-api  (Axum, 0.0.0.0:8080)         │
                    │  /healthz  /metrics  /sign  /verify          │
                    │  JSON-логи (tracing)  метрики (prometheus)   │
                    └───────┬───────────────────────┬──────────────┘
                            │ ключ                   │ телеметрия
                   ┌────────▼─────────┐    ┌────────▼──────────────┐
                   │ Vault KV v2      │    │ Prometheus → Grafana  │
                   │ (или файл .pfx)  │    │ Loki ← Promtail       │
                   └──────────────────┘    └───────────────────────┘
                            ▲
                   ┌────────┴─────────┐
                   │  openesign-gost   │  ГОСТ Р 34.10-2012, Стрибог
                   │  openesign-core   │  PKIX, CMS, ключи
                   │  openesign-pdf    │  PAdES, штамп, проверка
                   └───────────────────┘

  Развёртывание: Docker → Helm (kind/k3s) → Terraform (Yandex Cloud)
  Секреты: Vault + External Secrets Operator / Agent Injector
```

## DevOps-практики, которые здесь действительно есть

| Практика | Инструмент | Где смотреть |
|---|---|---|
| Контейнеризация | Docker, multi-stage, non-root (UID 65532), read-only rootfs | `Dockerfile`, `.dockerignore` |
| Локальный стенд | docker compose: api + Vault + Prometheus + Grafana | `docker-compose.yml` |
| Оркестрация | Helm 3-чарт: пробы, ресурсы, securityContext, ServiceMonitor | `deploy/helm/openesign/` |
| Локальный кластер | kind + `make kind-up` / `make helm-install` | `deploy/kind/cluster.yaml`, `Makefile` |
| Инфраструктура как код | Terraform: VPC, subnet, SG, ВМ с k3s через cloud-init | `infra/terraform/` |
| CI/CD | GitHub Actions: fmt, clippy, тесты, buildx → ghcr.io, helm lint/template, terraform fmt/validate | `.github/workflows/ci.yml` |
| Аудит зависимостей | cargo-deny (advisories, bans, licenses, sources) | `.github/workflows/security.yml` |
| Безопасность образа | Trivy, падение на HIGH/CRITICAL | `.github/workflows/ci.yml` |
| Управление секретами | Vault KV v2, ESO, Vault Agent Injector; в git секретов нет | `docs/secrets.md` |
| Наблюдаемость | Prometheus-метрики + JSON-логи, ServiceMonitor, дашборд, алерты | `docs/monitoring.md` |
| Конфигурация | только переменные окружения, без секретов в аргументах | `crates/openesign-api/src/config.rs` |
| Тесты сервиса | smoke-тесты роутера через `tower::ServiceExt` | `crates/openesign-api/tests/smoke.rs` |
| Интероп ГОСТ | проверка подписей эталонной реализацией OpenSSL + gost-engine | `.github/workflows/gost-interop.yml` |

## Быстрый старт: одна команда

```bash
git clone https://github.com/M1stret/OpenESign.git
cd OpenESign

# Ключ подписи для демо: самоподписанный сертификат создаётся локально.
mkdir -p dev-keys
cargo run -q -p openesign-cli -- generate          # RSA/ECDSA: ~/.openesign/cert/cert.pfx
cp ~/.openesign/cert/cert.pfx dev-keys/key.pfx

docker compose up -d --build
```

Для ГОСТ-ключа: `cargo run -q -p openesign-cli -- generate --algo gost2012-256`,
затем скопируйте `gost_key.der` и `gost_cert.der` из `~/.openesign/cert/` в
`dev-keys/` и укажите в compose `OPENESIGN_KEY_PATH: /etc/openesign/gost_key.der`
(сертификат должен лежать рядом — сервис ищет пару по имени файла).

Проверить, что живой:

```bash
curl -s localhost:8080/healthz            # ok
curl -s localhost:8080/metrics | head    # openesign_sign_total{result="ok"} 0
```

Подписать и проверить PDF:

```bash
curl -s -F "file=@договор.pdf" localhost:8080/sign -o подписанный.pdf
curl -s -F "file=@подписанный.pdf" localhost:8080/verify
# {"valid":true,"signatures":[{"n":1,"signer":"...","intact":true,"valid":true,...}]}
```

Адреса стенда: сервис `:8080`, Prometheus `:9090`, Grafana `:3000` (admin / admin),
Vault `:8200` — поднимается профилем `docker compose --profile vault up -d`.

Без докера сервис запускается напрямую:

```bash
OPENESIGN_KEY_PATH=dev-keys/key.pfx \
OPENESIGN_KEY_PASSWORD=... \
BIND_ADDR=127.0.0.1:8080 LOG_LEVEL=info \
cargo run -p openesign-api
```

## Kubernetes: kind + Helm

```bash
make kind-up                    # локальный кластер
make helm-install               # образ в кластер + helm upgrade --install
kubectl -n openesign get pods
kubectl -n openesign port-forward svc/openesign-openesign 8080:80
curl -s localhost:8080/healthz
make helm-uninstall
make kind-down
```

Чарт по умолчанию: 2 реплики, `runAsNonRoot`/`runAsUser: 65532`,
`readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, пробы на `/healthz`,
requests 100m/128Mi и limits 500m/512Mi, ServiceMonitor для Prometheus Operator.

## Облако: Terraform

```bash
cd infra/terraform
export YC_TOKEN=$(yc iam create-token) YC_CLOUD_ID=... YC_FOLDER_ID=...
terraform init && terraform validate && terraform apply
terraform output -raw public_ip
```

Подробности, remote state в Object Storage и ограничения демо —
[infra/terraform/README.md](infra/terraform/README.md).

## Наблюдаемость

Метрики сервиса:

| Метрика | Тип | Смысл |
|---|---|---|
| `openesign_sign_total{result}` | counter | запросы на подпись, `ok` / `err` |
| `openesign_sign_errors_total` | counter | ошибки подписи |
| `openesign_verify_total{result}` | counter | проверки, `valid` / `invalid` |
| `openesign_request_duration_seconds{endpoint}` | histogram | длительность обработки |

Логи — JSON в stdout: `timestamp`, `level`, `target`, `message`. Токены и пароли
не логируются. Готовый дашборд: `deploy/monitoring/dashboards/openesign.json`,
инструкция по kube-prometheus-stack и Loki — [docs/monitoring.md](docs/monitoring.md).

## Секреты

Ни одного секрета в репозитории. Ключ подписи приходит из Vault KV v2 (поле `key` —
base64 от `.pfx`) либо из файла по `OPENESIGN_KEY_PATH`. В Kubernetes работают оба
варианта: External Secrets Operator и Vault Agent Injector — [docs/secrets.md](docs/secrets.md).

## Что такое ГОСТ-подпись здесь

* **ГОСТ Р 34.10-2012**: 256 и 512 бит, подпись и проверка; Стрибог-256/512 как хэш.
* **PAdES** для PDF: подпись встраивается в документ, виден штамп с QR-кодом.
* **Отсоединённые подписи** CMS/PKCS#7 для любых файлов (`.sig`).
* **Интероп**: ГОСТ-подписи проверяются эталонной реализацией OpenSSL + `gost-engine`
  в CI — значит, их принимают CryptoPro-совместимые стеки.
* **Токены PKCS#11**: ключ не покидает носитель (RSA, ECDSA, ГОСТ-2012-256).

Известные ограничения, о которых лучше сказать сразу:

* 512-битный ГОСТ проверен на самосовместимость и тест-векторами, но **не**
  кросс-проверен с `gost-engine` по PKIX — это не проверено, а не «работает».
* Подпись ГОСТ на реальном сертифицированном носителе (например, Рутокен ЭЦП 2.0)
  вживую не проверялась: в песочнице есть только мок-модуль PKCS#11.
* Замеров на устойчивость к атакам по времени (dudect) нет, constant-time
  свойства не заявляются.
* Для УКЭП нужен сертифицированный СКЗИ и носитель — здесь их нет.

## Консольная утилита

```text
openesign generate [--algo rsa|gost2012-256|gost2012-512]   создать ключ и сертификат
openesign sign док.pdf [подпись.pdf] [--invisible] [--allow-active]
openesign batch папка                     подписать все PDF в папке
openesign sign-file файл.docx [--algo ...] → файл.docx.sig
openesign verify док.pdf [--report отчёт.pdf]
openesign verify-file файл.docx файл.docx.sig
openesign journal [--csv журнал.csv]
openesign cert-info | doctor | update-check | token-info
```

Коды возврата: `0` — успех, `1` — ошибка, `2` — проверка не пройдена,
`3` — нет пароля, `4` — неверный пароль, `5` — активное содержимое PDF.
Подробности: [docs/CLI.md](docs/CLI.md), [docs/pkcs11.md](docs/pkcs11.md).

## Форматы данных

| Что | Формат |
|---|---|
| `config.json` | настройки в JSON (`common_name`, `organization`, `valid_days`, `stamp_*`, …) |
| `cert/cert.pfx` | ключ + сертификат PKCS#12 (AES-256, 400 000 итераций) |
| `cert/gost_key.der`, `cert/gost_cert.der` | ГОСТ: PKCS#8 (скаляр LE) и DER-сертификат |
| `cert/cert.pem`, `trust/*.pem` | сертификаты в PEM (корни доверия) |
| `audit.db` | локальный SQLite-журнал с SHA-256 цепочкой |
| `.sig` | отсоединённая подпись CMS/PKCS#7 |

## Сборка и тесты

```bash
cargo build --release            # workspace (без GUI)
cargo test --workspace --jobs 2
cargo test -p openesign-api      # smoke-тесты сервиса
cargo clippy -p openesign-gost -p openesign-core -p openesign-pdf \
  -p openesign-cli -p openesign-api --all-targets -- -D warnings
cargo fmt --all -- --check
make lint                        # быстрые проверки без docker/helm/terraform
```

Окно приложения собирается отдельно на Windows: `cargo build -p openesign-gui`
(нужен WebView2).

## Документация

* [docs/monitoring.md](docs/monitoring.md) — метрики, дашборд, алерты, Loki
* [docs/secrets.md](docs/secrets.md) — Vault, ESO, Agent Injector
* [infra/terraform/README.md](infra/terraform/README.md) — инфраструктура в Yandex Cloud
* [docs/CLI.md](docs/CLI.md) — консольная утилита
* [docs/KEY_LIFECYCLE.md](docs/KEY_LIFECYCLE.md) — жизненный цикл ключа
* [docs/TRUST.md](docs/TRUST.md) — доверие и корни сертификатов
* [docs/pkcs11.md](docs/pkcs11.md) — работа с токенами
* [docs/RELEASE.md](docs/RELEASE.md) — как выпускается релиз
* [docs/ROADMAP.md](docs/ROADMAP.md) — что дальше

## Участие и безопасность

Правила — в [CONTRIBUTING.md](CONTRIBUTING.md), политика раскрытия уязвимостей —
в [SECURITY.md](SECURITY.md). Коммиты — в формате Conventional Commits.

## Лицензия

GPL-3.0-or-later. Полный текст — в [LICENSE](LICENSE) (русский перевод;
юридическую силу имеет английский оригинал).
