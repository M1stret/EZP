output "public_ip" {
  description = "Публичный IP ВМ с k3s"
  value       = yandex_compute_instance.k3s.network_interface[0].nat_ip_address
}

output "ssh_cmd" {
  description = "Как зайти на ВМ"
  value       = "ssh ubuntu@${yandex_compute_instance.k3s.network_interface[0].nat_ip_address}"
}

output "kubeconfig_cmd" {
  description = "Как забрать kubeconfig кластера (нужен перед helm)"
  value       = "ssh ubuntu@${yandex_compute_instance.k3s.network_interface[0].nat_ip_address} 'sudo cat /etc/rancher/k3s/k3s.yaml' | sed 's/127.0.0.1/${yandex_compute_instance.k3s.network_interface[0].nat_ip_address}/' > kubeconfig.yaml && chmod 600 kubeconfig.yaml"
}

output "service_url" {
  description = "Ожидаемый адрес сервиса после `kubectl port-forward`"
  value       = "http://localhost:8080/healthz"
}

output "network_id" {
  description = "ID созданной сети"
  value       = yandex_vpc_network.this.id
}
