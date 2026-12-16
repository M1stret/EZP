# syntax=docker/dockerfile:1
# Сборка демо-сервиса ГОСТ-подписи: builder на rust:1.82-bookworm,
# runtime на debian:bookworm-slim с ca-certificates.
#
# Контекст сборки — корень репозитория (нужны workspace-манифесты и крейты):
#   docker build -t openesign-api:local .
#
# Сервис работает от непривилегированного пользователя 65532 (distroless-style UID),
# слушает 0.0.0.0:8080, каталог данных создаёт во временном каталоге.

FROM rust:1.82-bookworm AS builder

WORKDIR /src

# Сначала только манифесты: слой с зависимостями кэшируется и не
# пересобирается при правках исходников.
COPY Cargo.toml Cargo.lock ./
COPY crates/openesign-gost/Cargo.toml crates/openesign-gost/Cargo.toml
COPY crates/openesign-core/Cargo.toml crates/openesign-core/Cargo.toml
COPY crates/openesign-pdf/Cargo.toml crates/openesign-pdf/Cargo.toml
COPY crates/openesign-cli/Cargo.toml crates/openesign-cli/Cargo.toml
COPY crates/openesign-api/Cargo.toml crates/openesign-api/Cargo.toml

# Пустые заглушки, чтобы `cargo fetch`/`cargo build` увидели структуру workspace.
RUN for c in openesign-gost openesign-core openesign-pdf openesign-cli openesign-api; do \
        mkdir -p "crates/$c/src" && : > "crates/$c/src/lib.rs"; \
    done \
    && : > crates/openesign-cli/src/main.rs \
    && : > crates/openesign-api/src/main.rs \
    && cargo fetch --locked

COPY crates ./crates
COPY third_party ./third_party

# Пересборка с настоящими исходниками.
RUN cargo build --release --locked --package openesign-api \
    && strip target/release/openesign-api

FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.title="openesign-api" \
      org.opencontainers.image.description="HTTP-сервис ГОСТ-подписи PDF (демо-стенд)" \
      org.opencontainers.image.licenses="GPL-3.0-or-later" \
      org.opencontainers.image.source="https://github.com/M1stret/OpenESign"

# ca-certificates — для HTTPS-запросов (TSA, Vault по TLS);
# libssl3 — динамическая зависимость части крипто-зависимостей;
# libsqlite3-0 — БД доверенных сертификатов из openesign-core.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libssl3 \
        libsqlite3-0 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 nonroot \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin nonroot

COPY --from=builder /src/target/release/openesign-api /usr/local/bin/openesign-api

# Каталог для временных данных (ключ раскладывается сюда при старте).
# В Kubernetes он монтируется как emptyDir — корневая ФС только для чтения.
ENV OPENESIGN_DATA_DIR=/tmp/openesign \
    BIND_ADDR=0.0.0.0:8080 \
    LOG_LEVEL=info

USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/openesign-api"]
