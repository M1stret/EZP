//! Smoke-тесты HTTP-слоя.
//!
//! Проверяется то, что легко сломать случайно и что видит Kubernetes и
//! Prometheus: живость, формат метрик, корректные коды на плохой ввод. Ключ
//! здесь не нужен: тесты, которым он нужен, помечены `#[ignore]` и запускаются
//! отдельно с реальным ключом (см. `make test-api-key`).

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tower::ServiceExt;

use openesign_api::handlers::router;
use openesign_api::keys::KeyKind;
use openesign_api::metrics::Metrics;
use openesign_api::state::AppState;

fn state() -> Arc<AppState> {
    Arc::new(AppState {
        key_kind: KeyKind::Pfx,
        key_password: None,
        invisible: true,
        metrics: Metrics::new().expect("метрики"),
    })
}

#[tokio::test]
async fn healthz_returns_ok() {
    let app = router(state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ok");
}

#[tokio::test]
async fn metrics_exposes_prometheus_text() {
    let app = router(state());
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    // Метрики, на которые опираются дашборд и алерты, обязаны быть в выводе
    // с самого старта — иначе панели «нет данных».
    assert!(text.contains("openesign_sign_total"));
    assert!(text.contains("openesign_sign_errors_total"));
    assert!(text.contains("openesign_request_duration_seconds"));
}

#[tokio::test]
async fn sign_without_file_is_bad_request() {
    let app = router(state());
    // multipart без файла: пустая граница — валидный, но бесполезный запрос.
    let body = "--X\r\nContent-Disposition: form-data; name=\"comment\"\r\n\r\nпривет\r\n--X--\r\n";
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sign")
                .header("content-type", "multipart/form-data; boundary=X")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn sign_rejects_non_pdf() {
    let app = router(state());
    let body = concat!(
        "--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\r\n",
        "не pdf\r\n--X--\r\n"
    );
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/sign")
                .header("content-type", "multipart/form-data; boundary=X")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}
