//! Точка входа сервиса.
//!
//! Порядок важен: сначала конфигурация и подготовка ключа (до старта
//! tokio-рантайма), потом логи, потом сервер. Так `Config::load()` в ядре видит
//! уже выставленный `OPENESIGN_DATA_DIR`.

use std::sync::Arc;

use anyhow::Context;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use openesign_api::config::AppConfig;
use openesign_api::handlers;
use openesign_api::keys::KeyMaterial;
use openesign_api::metrics::Metrics;
use openesign_api::state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let app_cfg = AppConfig::from_env().context("конфигурация из окружения")?;

    init_tracing(&app_cfg.log_level);

    // Ключ — до первого обращения ядра к каталогу данных.
    let material = KeyMaterial::prepare(&app_cfg.key_source, app_cfg.key_password.clone())
        .context("подготовка ключа подписи")?;
    info!(
        source = %app_cfg.key_source.describe(),
        kind = material.kind.as_str(),
        data_dir = %material.data_dir.display(),
        "ключ подписи загружен"
    );

    let core_cfg = openesign_api::keys::sanity_check().context("проверка каталога данных")?;
    if core_cfg.cert_path().exists() {
        info!("корень доверия: {}", core_cfg.cert_path().display());
    } else {
        warn!("cert.pem не найден: проверка подписей будет недоступна");
    }

    let state = Arc::new(AppState {
        key_kind: material.kind,
        key_password: material.password.clone(),
        invisible: app_cfg.invisible,
        metrics: Metrics::new().context("метрики Prometheus")?,
    });

    let app = handlers::router(state)
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(tower_http::cors::CorsLayer::permissive());

    let listener = tokio::net::TcpListener::bind(&app_cfg.bind_addr)
        .await
        .with_context(|| format!("порт {}", app_cfg.bind_addr))?;
    info!(addr = %app_cfg.bind_addr, "сервис слушает");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP-сервер")?;
    Ok(())
}

fn init_tracing(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        EnvFilter::new(format!("openesign_api={level},tower_http={level},info"))
    });
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_current_span(false)
        .with_target(true)
        .init();
}

/// Корректное завершение: Kubernetes шлёт SIGTERM, после него даём серверу
/// закрыть соединения, а не рвём их.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    info!("получен сигнал завершения, останавливаемся");
}
