# Вспомогательные команды демо-стенда.
#
#   make up      — поднять docker compose (api + prometheus + grafana)
#   make down    — погасить его
#   make kind-up — локальный кластер kind (нужны kind и kubectl)
#   make helm-install — установить чарт в kind
#   make lint    — быстрые проверки без внешних тулов (fmt, yaml, манифасты)
#   make test    — тесты workspace-крейтов
#   make ci      — то же, что делает GitHub Actions

SHELL := /bin/bash
.DEFAULT_GOAL := help

CHART       ?= deploy/helm/openesign
RELEASE     ?= openesign
NAMESPACE   ?= openesign
KIND_CLUSTER ?= openesign
IMAGE       ?= openesign-api:local

.PHONY: help
help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

# --- docker compose ---------------------------------------------------------

.PHONY: up
up: ## Поднять демо-стенд в docker compose
	docker compose up -d --build

.PHONY: down
down: ## Погасить демо-стенд
	docker compose down -v

.PHONY: logs
logs: ## Логи сервиса
	docker compose logs -f api

.PHONY: smoke
smoke: ## Проверить живой стенд curl-ом
	curl -fsS localhost:8080/healthz && echo
	curl -fsS localhost:8080/metrics | head -20

# --- kind + helm ------------------------------------------------------------

.PHONY: kind-up
kind-up: ## Создать локальный кластер kind
	kind create cluster --config deploy/kind/cluster.yaml

.PHONY: kind-down
kind-down: ## Удалить кластер kind
	kind delete cluster --name $(KIND_CLUSTER)

.PHONY: helm-install
helm-install: ## Установить чарт в kind (образ грузим локально)
	kind load docker-image $(IMAGE) --name $(KIND_CLUSTER)
	kubectl create namespace $(NAMESPACE) --dry-run=client -o yaml | kubectl apply -f -
	helm upgrade --install $(RELEASE) $(CHART) \
		--namespace $(NAMESPACE) \
		--set image.repository=$(IMAGE) \
		--set image.tag=local \
		--set image.pullPolicy=Never \
		--set vault.enabled=false \
		--wait --timeout 3m

.PHONY: helm-uninstall
helm-uninstall: ## Удалить релиз
	helm uninstall $(RELEASE) --namespace $(NAMESPACE) || true

# --- проверки ---------------------------------------------------------------

.PHONY: lint
lint: ## fmt + yaml + манифесты (без docker/helm/terraform на хосте)
	cargo fmt -p openesign-gost -p openesign-core -p openesign-pdf \
		-p openesign-cli -p gost-token-mock -p openesign-api -- --check
	python3 -c "import yaml,sys; [yaml.safe_load(open(f)) for f in sys.argv[1:]]; print('yaml ok')" \
		docker-compose.yml deploy/prometheus/prometheus.yml \
		deploy/kind/cluster.yaml deploy/monitoring/values-kube-prometheus-stack.yaml \
		deploy/monitoring/values-loki.yaml deploy/monitoring/values-promtail.yaml \
		.github/workflows/ci.yml
	python3 -c "import json; json.load(open('deploy/monitoring/dashboards/openesign.json')); print('dashboard json ok')"

.PHONY: helm-lint
helm-lint: ## helm lint + template (нужен helm)
	helm lint $(CHART)
	helm template $(RELEASE) $(CHART) --namespace $(NAMESPACE) >/dev/null
	helm template $(RELEASE) $(CHART) --namespace $(NAMESPACE) \
		--set keyFile.enabled=true --set keyFile.pfxBase64=AAAA >/dev/null

.PHONY: test
test: ## Тесты workspace
	cargo test --workspace --exclude openesign-gui --jobs 2

.PHONY: ci
ci: lint ## Локальный прогон CI-проверок
	cargo clippy -p openesign-gost -p openesign-core -p openesign-pdf \
		-p openesign-cli -p openesign-api --all-targets -- -D warnings
	$(MAKE) test
