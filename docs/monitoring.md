# Наблюдаемость: метрики, логи, алерты

Стенд показывает полный путь телеметрии: приложение отдаёт метрики и JSON-логи,
Prometheus их собирает, Grafana рисует, Alertmanager (в кластере) шумит, Loki
хранит логи.

## Что отдаёт сервис

`GET /metrics` — формат Prometheus:

| Метрика | Тип | Лейблы | Смысл |
|---|---|---|---|
| `openesign_sign_total` | counter | `result` = `ok` / `err` | сколько запросов на подпись пришло |
| `openesign_sign_errors_total` | counter | — | сколько из них закончилось ошибкой |
| `openesign_verify_total` | counter | `result` = `valid` / `invalid` | проверки подписей |
| `openesign_request_duration_seconds` | histogram | `endpoint` = `/sign`, `/verify` | сколько длится обработка |

Лейблы `ok`, `err`, `valid`, `invalid` регистрируются с нулём: панели «доля
ошибок» не проваливаются в «нет данных», пока ошибок не было.

Логи — JSON в stdout (`LOG_LEVEL=debug|info|warn|error`), поля `timestamp`,
`level`, `target`, `message`. Токены Vault и пароль ключа в логи не попадают.
`/healthz` не пишет access-логи на уровне `info` — иначе пробы забивают поток.

## Вариант 1: docker compose (быстрый)

```bash
docker compose up -d --build
curl -s localhost:8080/metrics | head -20
open http://localhost:9090/targets      # Prometheus видит цель openesign-api
open http://localhost:3000              # Grafana, admin / admin
```

Dashboard `deploy/monitoring/dashboards/openesign.json` уже смонтирован в Grafana
как provisioning-каталог (`/var/lib/grafana/dashboards`). Если панель не появилась —
Grafana → Dashboards → Import → загрузите файл вручную.

## Вариант 2: Kubernetes (kube-prometheus-stack + Loki)

```bash
helm repo add prometheus-community https://prometheus-community.github.io/helm-charts
helm repo add grafana https://grafana.github.io/helm-charts
helm repo update

# Пароль Grafana — из Secret, в values его нет (docs/secrets.md)
kubectl create namespace monitoring
kubectl -n monitoring create secret generic grafana-admin \
  --from-literal=admin-user=admin \
  --from-literal=admin-password="$(openssl rand -base64 24)"

helm upgrade --install monitoring prometheus-community/kube-prometheus-stack \
  --namespace monitoring -f deploy/monitoring/values-kube-prometheus-stack.yaml

helm upgrade --install loki grafana/loki \
  --namespace monitoring -f deploy/monitoring/values-loki.yaml

helm upgrade --install promtail grafana/promtail \
  --namespace monitoring -f deploy/monitoring/values-promtail.yaml

# Сам чарт openesign ставит ServiceMonitor, поэтому цель появится сама:
helm upgrade --install openesign deploy/helm/openesign --namespace openesign --create-namespace
kubectl -n monitoring port-forward svc/monitoring-grafana 3000:80
```

Что происходит:

- `serviceMonitor.enabled=true` в чарте → создаётся ServiceMonitor, Prometheus
  Operator подхватывает его (`serviceMonitorSelectorNilUsesHelmValues: false`
  в наших values — иначе нужны метки релиза).
- Аннотации `prometheus.io/scrape: "true"` на поде оставлены как запасной путь
  для Prometheus без оператора.
- Dashboard приезжает через sidecar Grafana: у ConfigMap должен быть лейбл
  `grafana_dashboard: "1"`. Проще всего:

```bash
kubectl -n monitoring create configmap openesign-dashboard \
  --from-file=deploy/monitoring/dashboards/openesign.json
kubectl -n monitoring label configmap openesign-dashboard grafana_dashboard=1
```

## Алерты

В `values-kube-prometheus-stack.yaml` есть две группы правил:

| Алерт | Условие | Зачем |
|---|---|---|
| `OpenESignDown` | `up{job=~".*openesign.*"} == 0` дольше 2 минут | сервис не отвечает |
| `OpenESignSignErrors` | `rate(openesign_sign_errors_total[5m]) > 0.2` | ошибки подписи идут потоком |

Alertmanager по умолчанию ничего не отправляет (нет ресиверов). Для демонстрации
достаточно смотреть `/alerts` в Prometheus UI:
`kubectl -n monitoring port-forward svc/monitoring-kube-prometheus-alertmanager 9093:9093`.

## Логи в Loki

Promtail читает `/var/log/pods`, разбирает JSON и выносит `level` и `target` в
лейблы. Пример запроса в Grafana → Explore → Loki:

```logql
{namespace="openesign"} |= "подпись" | json | level="ERROR"
```

## Чего здесь нет (и это осознанное решение)

- Нет долговременного хранилища метрик: retention 6 часов, `storageSpec: {}`.
  Для демо этого хватает, для продакшена — Thanos/Mimir и PVC.
- Нет трейсинга (Tempo/OTel). Трассировка одного сервиса даёт мало, а
  инфраструктуры прибавляет много; при желании добавляется `tracing-opentelemetry`.
- Нет SLO-панелей и error-budget: для стенда достаточно доли ошибок и p95.
- Алерты не доходят до мессенджеров: ресиверы Alertmanager не настроены.
