# syntax=docker/dockerfile:1
# Сборка демо-сервиса ГОСТ-подписи: builder на rust:1.100-bookworm,
# runtime на debian:bookworm-slim с ca-certificates.
#
# Контекст сборки — корень репозитория (нужны workspace-манифесты, крейты и
# vendored pdf_signer):
#   docker build -t openesign-api:local .
#
# Сервис работает от непривилегированного пользователя 65532 и слушает 0.0.0.0:8080.

# 1.82 не годится: rusqlite 0.44 и aes 0.9.4 требуют rustc >= 1.89,
# поэтому образ соответствует стабл-тулчейну, на котором идёт CI.
FROM rust:1.100-bookworm AS builder

WORKDIR /src

# Зависимости сборки: pkg-config и libssl-dev нужны openssl-sys (их тянет
# pdf_signer), libsqlite3-dev — rusqlite из openesign-core (системная SQLite,
# не bundled), cmake/clang — сборочные зависимости aws-lc-sys.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        pkg-config \
        libssl-dev \
        libsqlite3-dev \
        cmake \
        clang \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY third_party ./third_party
COPY crates ./crates

# Один слой на сборку: сборочный кэш зависимостей всё равно живёт в cargo-регистре,
# а лишние COPY-хаки с заглушками ломаются при изменении состава workspace.
RUN cargo build --release --locked --package openesign-api \
    && strip target/release/openesign-api

FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="openesign-api" \
      org.opencontainers.image.description="HTTP-сервис ГОСТ-подписи PDF (демо-стенд)" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/M1stret/OpenESign"

# ca-certificates — для HTTPS (TSA, Vault по TLS); libssl3 — динамическая
# зависимость крипто-части; libsqlite3-0 — журнал доверенных сертификатов.
# `upgrade` не для красоты: debian:bookworm-slim отстаёт от обновлений
# безопасности, и Trivy в CI честно валит сборку на HIGH в bsdutils/libc-bin/
# libzstd1. Обновляем пакеты базы, затем ставим нужное.
RUN apt-get update \
    && apt-get -y upgrade \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot

COPY --from=builder /src/target/release/openesign-api /usr/local/bin/openesign-api

# Каталог для временных данных: ключ раскладывается сюда при старте.
# В Kubernetes монтируется как emptyDir — корневая ФС остаётся read-only.
ENV OPENESIGN_DATA_DIR=/tmp/openesign \
    BIND_ADDR=0.0.0.0:8080 \
    LOG_LEVEL=info

USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/openesign-api"]
