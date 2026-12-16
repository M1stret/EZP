# Remote state в Object Storage Yandex Cloud.
#
# По умолчанию state локальный: демо-стенд поднимается и сносится за пару минут,
# отдельный бакет заводить не обязательно. Для командной работы раскомментируйте
# блок и создайте бакет заранее:
#
#   yc storage bucket create --name openesign-tfstate
#
# Ключи доступа S3 (access_key/secret_key) берутся из переменных окружения
# AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY — в репозиторий они не попадают.

# terraform {
#   backend "s3" {
#     endpoint                    = "https://storage.yandexcloud.net"
#     bucket                      = "openesign-tfstate"
#     key                         = "demo/terraform.tfstate"
#     region                      = "ru-central1"
#     skip_region_validation      = true
#     skip_credentials_validation = true
#     skip_requesting_account_id  = true
#     skip_metadata_api_check     = true
#     use_path_style              = true
#   }
# }
