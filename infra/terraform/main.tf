# Инфраструктура демо-стенда: сеть, подсеть, security group, одна ВМ с k3s.
# Демо, не продакшен: один узел, нет балансировщика, нет отдельного bastion.

provider "yandex" {
  cloud_id  = var.cloud_id
  folder_id = var.folder_id
  zone      = var.zone
}

locals {
  name   = var.project_name
  labels = { project = var.project_name, demo = "true" }
}

# Образ берём по семейству, а не по конкретному ID: ID меняется при обновлениях.
data "yandex_compute_image" "ubuntu" {
  family = "ubuntu-2204-lts"
}

resource "yandex_vpc_network" "this" {
  name   = "${local.name}-net"
  labels = local.labels
}

resource "yandex_vpc_subnet" "this" {
  name           = "${local.name}-subnet"
  zone           = var.zone
  network_id     = yandex_vpc_network.this.id
  v4_cidr_blocks = [var.subnet_cidr]
  labels         = local.labels
}

resource "yandex_vpc_security_group" "this" {
  name       = "${local.name}-sg"
  network_id = yandex_vpc_network.this.id
  labels     = local.labels

  ingress {
    description    = "HTTP (сервис / ingress)"
    protocol       = "TCP"
    port           = 80
    v4_cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description    = "HTTPS"
    protocol       = "TCP"
    port           = 443
    v4_cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description    = "Kubernetes API (лучше ограничить своим IP)"
    protocol       = "TCP"
    port           = 6443
    v4_cidr_blocks = var.api_allowed_cidrs
  }

  ingress {
    description    = "SSH"
    protocol       = "TCP"
    port           = 22
    v4_cidr_blocks = var.ssh_allowed_cidrs
  }

  egress {
    description    = "Исходящий трафик (образы, репозитории)"
    protocol       = "ANY"
    from_port      = 0
    to_port        = 65535
    v4_cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "yandex_compute_instance" "k3s" {
  name        = "${local.name}-k3s"
  platform_id = "standard-v3"
  zone        = var.zone
  labels      = local.labels

  resources {
    cores         = var.vm_cores
    memory        = var.vm_memory_gb
    core_fraction = 50 # демо-стенд: половина vCPU экономит бюджет
  }

  boot_disk {
    initialize_params {
      image_id = data.yandex_compute_image.ubuntu.id
      size     = var.vm_disk_gb
      type     = "network-hdd"
    }
  }

  network_interface {
    subnet_id          = yandex_vpc_subnet.this.id
    nat                = true
    security_group_ids = [yandex_vpc_security_group.this.id]
  }

  metadata = {
    ssh-keys = "ubuntu:${file(var.ssh_public_key_path)}"
    user-data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
      k3s_channel = var.k3s_channel
    })
  }
}

# Helm-провайдеру нужен готовый kubeconfig. Терраформ его не «добывает»
# сам: после apply выполните команду из outputs.kubeconfig_cmd, она положит
# файл в infra/terraform/kubeconfig.yaml (он в .gitignore).
provider "helm" {
  kubernetes {
    config_path = var.kubeconfig_path
  }
}

resource "helm_release" "openesign" {
  count            = var.deploy_chart ? 1 : 0
  name             = var.helm_release_name
  chart            = var.helm_chart_path
  namespace        = var.helm_release_name
  create_namespace = true
  timeout          = 300
  atomic           = true

  set {
    name  = "replicaCount"
    value = tostring(var.vm_cores > 1 ? 2 : 1)
  }

  set {
    name  = "vault.enabled"
    value = "false" # для демо достаточно файлового ключа, Vault — отдельный шаг
  }

  depends_on = [yandex_compute_instance.k3s]
}
