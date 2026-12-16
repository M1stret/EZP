//! HTTP-обработчики.
//!
//! Все они тонкие: разобрать запрос, позвать существующее ядро подписи, отдать
//! ответ и метрику. Криптография живёт в `openesign-core`/`openesign-pdf` —
//! сервис её не дублирует и не «улучшает».

use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Multipart, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use tracing::{error, info, warn};

use openesign_core::config::Config;
use openesign_pdf::{sign, verify};

use crate::keys::KeyKind;
use crate::state::AppState;

/// Предел на входящий файл. 64 МиБ — с запасом для сканов, но не «сколько дадут».
pub const MAX_UPLOAD: usize = 64 * 1024 * 1024;

/// Собрать роутер. Отдельная функция — чтобы тесты поднимали тот же роутер,
/// что и продакшен, через `tower::ServiceExt::oneshot`, без сети и портов.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics))
        .route("/sign", post(sign_pdf))
        .route("/verify", post(verify_pdf))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD + 1024 * 1024))
        .with_state(state)
}

/// Живость. Специально ничего не проверяет, кроме самого факта ответа:
/// liveness-проба не должна падать из-за недоступного Vault — иначе Kubernetes
/// начнёт перезапускать здоровый под.
pub async fn healthz() -> &'static str {
    "ok"
}

/// Метрики в текстовом формате Prometheus.
pub async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        state.metrics.gather(),
    )
        .into_response()
}

/// `POST /sign` — multipart с полем `file` (PDF).
///
/// Дополнительные поля (все необязательные): `password` — пароль ключа,
/// `invisible` = `1` — без штампа.
pub async fn sign_pdf(State(state): State<Arc<AppState>>, mut multipart: Multipart) -> Response {
    let started = Instant::now();
    let result = sign_pdf_inner(&state, &mut multipart).await;
    state
        .metrics
        .duration
        .with_label_values(&["sign"])
        .observe(started.elapsed().as_secs_f64());

    match result {
        Ok((pdf, meta)) => {
            state.metrics.sign_total.with_label_values(&["ok"]).inc();
            info!(
                bytes = pdf.len(),
                pades = %meta.pades,
                kind = meta.kind,
                "подпись создана"
            );
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/pdf")
                .header("X-OpenESign-Pades", meta.pades)
                .header("X-OpenESign-Key", meta.kind)
                .body(Body::from(pdf))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(err) => {
            state.metrics.sign_total.with_label_values(&["err"]).inc();
            state.metrics.sign_errors.inc();
            err.into_response()
        }
    }
}

struct SignMeta {
    pades: String,
    kind: &'static str,
}

async fn sign_pdf_inner(
    state: &AppState,
    multipart: &mut Multipart,
) -> Result<(Vec<u8>, SignMeta), ApiError> {
    let upload = read_multipart(multipart, "sign").await?;
    let work = tempfile::Builder::new()
        .prefix("openesign-req-")
        .tempdir()
        .map_err(ApiError::internal)?;
    let src = work.path().join("input.pdf");
    let dst = work.path().join("signed.pdf");
    std::fs::write(&src, &upload.file).map_err(ApiError::internal)?;

    let cfg = Config::load().map_err(ApiError::internal)?;
    let password = upload
        .fields
        .get("password")
        .cloned()
        .or_else(|| state.key_password.clone());
    let invisible = upload
        .fields
        .get("invisible")
        .map(|v| v == "1")
        .unwrap_or(state.invisible);

    let result = match state.key_kind {
        KeyKind::Pfx => sign::sign_one(&src, &dst, &cfg, password.as_deref(), invisible, false),
        KeyKind::Gost => {
            sign::sign_one_gost(&src, &dst, &cfg, password.as_deref(), invisible, false)
        }
    };

    let signed = result.map_err(|e| match e {
        openesign_pdf::PdfError::ActiveContent(flags) => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("в документе активное содержимое: {flags}"),
        ),
        openesign_pdf::PdfError::Core(openesign_core::CoreError::BadPassword) => {
            ApiError::new(StatusCode::UNAUTHORIZED, "неверный пароль ключа")
        }
        other => {
            error!(error = %other, "ошибка подписи");
            ApiError::internal(other)
        }
    })?;

    let bytes = std::fs::read(&dst).map_err(ApiError::internal)?;
    Ok((
        bytes,
        SignMeta {
            pades: signed.pades,
            kind: state.key_kind.as_str(),
        },
    ))
}

/// `POST /verify` — multipart с полем `file` (PDF), ответ — JSON.
pub async fn verify_pdf(State(state): State<Arc<AppState>>, mut multipart: Multipart) -> Response {
    let started = Instant::now();
    let result = verify_pdf_inner(&state, &mut multipart).await;
    state
        .metrics
        .duration
        .with_label_values(&["verify"])
        .observe(started.elapsed().as_secs_f64());

    match result {
        Ok(json) => {
            let verdict = json["valid"].as_bool().unwrap_or(false);
            state
                .metrics
                .verify_total
                .with_label_values(&[if verdict { "valid" } else { "invalid" }])
                .inc();
            (StatusCode::OK, axum::Json(json)).into_response()
        }
        Err(err) => {
            state
                .metrics
                .verify_total
                .with_label_values(&["invalid"])
                .inc();
            err.into_response()
        }
    }
}

async fn verify_pdf_inner(
    state: &AppState,
    multipart: &mut Multipart,
) -> Result<serde_json::Value, ApiError> {
    let _ = state;
    let upload = read_multipart(multipart, "verify").await?;
    let work = tempfile::Builder::new()
        .prefix("openesign-verify-")
        .tempdir()
        .map_err(ApiError::internal)?;
    let path = work.path().join("input.pdf");
    std::fs::write(&path, &upload.file).map_err(ApiError::internal)?;

    let cfg = Config::load().map_err(ApiError::internal)?;
    match verify::check_pdf(&path, &cfg) {
        Ok(result) => {
            let json = serde_json::to_value(&result).unwrap_or(serde_json::json!({}));
            Ok(serde_json::json!({
                "valid": result.ok,
                "signatures": json.get("signatures").cloned().unwrap_or(serde_json::json!([])),
                "count": result.signatures.len(),
            }))
        }
        Err(err) => {
            // Отсутствие подписей — не ошибка сервера, а валидный ответ «не подписано».
            warn!(error = %err, "проверка PDF не выполнена");
            Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("не удалось проверить документ: {err}"),
            ))
        }
    }
}

struct Upload {
    file: Vec<u8>,
    fields: std::collections::HashMap<String, String>,
}

/// Разбор multipart: файл — любое поле с именем файла (или поле `file`),
/// остальные текстовые поля складываем в карту.
async fn read_multipart(multipart: &mut Multipart, endpoint: &str) -> Result<Upload, ApiError> {
    let mut file: Option<Vec<u8>> = None;
    let mut fields = std::collections::HashMap::new();

    while let Some(field) = multipart.next_field().await.map_err(|e| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("некорректный multipart ({endpoint}): {e}"),
        )
    })? {
        let name = field.name().unwrap_or_default().to_string();
        let is_file = field.file_name().is_some() || name == "file";
        if is_file {
            let data = field
                .bytes()
                .await
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("поле {name}: {e}")))?;
            if data.is_empty() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "пустой файл: нужен PDF".to_string(),
                ));
            }
            file = Some(data.to_vec());
        } else {
            let value = field
                .text()
                .await
                .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, format!("поле {name}: {e}")))?;
            fields.insert(name, value);
        }
    }

    let file = file.ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "в запросе нет файла: ожидается multipart с полем file".to_string(),
        )
    })?;
    if !file.starts_with(b"%PDF") {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "это не PDF: файл обязан начинаться с %PDF".to_string(),
        ));
    }
    Ok(Upload { file, fields })
}

/// Ошибка API: HTTP-код + читаемый текст. Внутренние подробности — в лог,
/// наружу — короткий текст (никаких путей и стеков).
pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn internal(err: impl std::fmt::Display) -> Self {
        error!(error = %err, "внутренняя ошибка");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: "внутренняя ошибка сервиса".to_string(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            axum::Json(serde_json::json!({
                "error": self.message,
                "status": self.status.as_u16(),
            })),
        )
            .into_response()
    }
}

/// Заглушка для тестов: PDF, который точно не подпишется (нет подписей, но и
/// ключа может не быть) — используется в smoke-тестах только для проверки
/// разбора multipart.
#[allow(dead_code)]
pub(crate) fn write_temp_pdf(dir: &Path, bytes: &[u8]) -> std::io::Result<std::path::PathBuf> {
    let path = dir.join("upload.pdf");
    let mut f = std::fs::File::create(&path)?;
    f.write_all(bytes)?;
    Ok(path)
}
