# Переменные демо-стенда в Yandex Cloud.
# Значения по умолчанию — «минимально жизнеспособные»: одна ВМ с k3s.

variable "cloud_id" {
  description = "ID облака Yandex Cloud (env YC_CLOUD_ID)"
  type        = string
}

variable "folder_id" {
  description = "ID каталога Yandex Cloud (env YC_FOLDER_ID)"
  type        = string
}

variable "zone" {
  description = "Зона доступности"
  type        = string
  default     = "ru-central1-a"
}

variable "project_name" {
  description = "Префикс имён ресурсов"
  type        = string
  default     = "openesign"
}

variable "network_cidr" {
  description = "CIDR сети"
  type        = string
  default     = "10.10.0.0/16"
}

variable "subnet_cidr" {
  description = "CIDR подсети"
  type        = string
  default     = "10.10.1.0/24"
}

variable "vm_cores" {
  description = "vCPU на ВМ"
  type        = number
  default     = 2
}

variable "vm_memory_gb" {
  description = "RAM на ВМ, ГБ"
  type        = number
  default     = 4
}

variable "vm_disk_gb" {
  description = "Размер загрузочного диска, ГБ"
  type        = number
  default     = 20
}

variable "ssh_public_key_path" {
  description = "Путь к публичному SSH-ключу для доступа к ВМ"
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

variable "ssh_allowed_cidrs" {
  description = "Откуда разрешён SSH (по умолчанию — отовсюду; для демо допустимо, для прода — свой IP)"
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "api_allowed_cidrs" {
  description = "Откуда разрешён доступ к API Kubernetes (6443). Для демо — отовсюду, лучше сузить до своего IP"
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "kubeconfig_path" {
  description = "Путь к kubeconfig кластера (нужен только при deploy_chart=true)"
  type        = string
  default     = "./kubeconfig.yaml"
}

variable "k3s_channel" {
  description = "Канал установки k3s (скрипт get.k3s.io)"
  type        = string
  default     = "stable"
}

variable "deploy_chart" {
  description = "Разворачивать ли Helm-чарт сразу после создания ВМ"
  type        = bool
  default     = false
}

variable "helm_chart_path" {
  description = "Путь к локальному чарту"
  type        = string
  default     = "../../deploy/helm/openesign"
}

variable "helm_release_name" {
  description = "Имя релиза Helm"
  type        = string
  default     = "openesign"
}
