# Terraform: ВМ с k3s в Yandex Cloud

Одноузловой кластер для демонстрации: сеть, подсеть, security group, ВМ
2 vCPU / 4 ГБ / 20 ГБ с k3s, установленным через cloud-init.

> Это демо-инфраструктура. Один узел, публичный API-сервер, state локально —
> для реальной эксплуатации нужен управляемый кластер (`yandex_kubernetes_cluster`),
> отдельный bastion и remote state.

## Что создаётся

| Ресурс | Имя | Зачем |
|---|---|---|
| `yandex_vpc_network` | `openesign-net` | сеть стенда |
| `yandex_vpc_subnet` | `openesign-subnet` | подсеть в выбранной зоне |
| `yandex_vpc_security_group` | `openesign-sg` | 80, 443, 6443, 22 + исходящий трафик |
| `yandex_compute_instance` | `openesign-k3s` | ВМ с Ubuntu 22.04 и k3s |
| `helm_release` (опционально) | `openesign` | чарт из `deploy/helm/openesign` |

## Подготовка

```bash
export YC_TOKEN=$(yc iam create-token)
export YC_CLOUD_ID=$(yc config get cloud-id)
export YC_FOLDER_ID=$(yc config get folder-id)

cp terraform.tfvars.example terraform.tfvars
# вписать cloud_id, folder_id, путь к SSH-ключу
```

## Применить

```bash
terraform init
terraform fmt -check -recursive
terraform validate
terraform plan
terraform apply
```

На выходе — `public_ip`, `ssh_cmd`, `kubeconfig_cmd`, `service_url`.

## Забрать kubeconfig и поставить чарт

```bash
$(terraform output -raw kubeconfig_cmd)     # создаст kubeconfig.yaml рядом
export KUBECONFIG=$PWD/kubeconfig.yaml
kubectl get nodes

helm upgrade --install openesign ../../deploy/helm/openesign \
  --namespace openesign --create-namespace \
  --set image.repository=ghcr.io/m1stret/openesign-api \
  --set vault.enabled=false
```

Альтернатива — `deploy_chart = true` в `terraform.tfvars`: тогда релиз
поставит сам Terraform (требуется, чтобы `kubeconfig.yaml` уже существовал).

## Снести

```bash
terraform destroy
```

## Переменные

| Переменная | По умолчанию | Комментарий |
|---|---|---|
| `cloud_id`, `folder_id` | — | обязательные, из окружения `yc` |
| `zone` | `ru-central1-a` | зона доступности |
| `vm_cores` / `vm_memory_gb` / `vm_disk_gb` | 2 / 4 / 20 | размеры ВМ |
| `ssh_public_key_path` | `~/.ssh/id_ed25519.pub` | ключ для доступа |
| `ssh_allowed_cidrs`, `api_allowed_cidrs` | `0.0.0.0/0` | для демо открыто, лучше сузить |
| `deploy_chart` | `false` | ставить ли Helm-релиз из Terraform |
| `kubeconfig_path` | `./kubeconfig.yaml` | нужен только при `deploy_chart=true` |

## Remote state

В `backend.tf` лежит закомментированный блок S3 (Object Storage YC).
Создайте бакет `yc storage bucket create --name openesign-tfstate`, раскомментируйте
блок, задайте `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` — и state уедет в бакет.

## Чего здесь нет

Балансировщика, управляемого кластера, автомасштабирования, резервных копий,
мониторинга уровня инфраструктуры. Всё это сознательно вне рамок демо-стенда.
