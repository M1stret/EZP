//! Метрики Prometheus.
//!
//! Метрики — не украшение: по ним видно, что сервис делает на самом деле.
//! `openesign_sign_total{result}` отвечает на вопрос «сколько подписей», гистограмма
//! `openesign_request_duration_seconds` — «сколько это занимает», а
//! `openesign_sign_errors_total` — «что именно ломается».

use prometheus::{
    Encoder, HistogramOpts, HistogramVec, IntCounter, IntCounterVec, Opts, Registry, TextEncoder,
};

pub struct Metrics {
    registry: Registry,
    /// Подписи по результату: ok / err.
    pub sign_total: IntCounterVec,
    /// Ошибки подписи по классу: key, pdf, io, bad_request.
    pub sign_errors: IntCounter,
    /// Проверки подписей по результату.
    pub verify_total: IntCounterVec,
    /// Длительность HTTP-запросов обработчиков.
    pub duration: HistogramVec,
}

impl Metrics {
    pub fn new() -> anyhow::Result<Self> {
        let registry = Registry::new();

        let sign_total = IntCounterVec::new(
            Opts::new("openesign_sign_total", "Количество запросов на подпись PDF"),
            &["result"],
        )?;
        let sign_errors = IntCounter::new("openesign_sign_errors_total", "Ошибки подписи (всего)")?;
        let verify_total = IntCounterVec::new(
            Opts::new(
                "openesign_verify_total",
                "Количество запросов на проверку PDF",
            ),
            &["result"],
        )?;
        let duration = HistogramVec::new(
            HistogramOpts::new(
                "openesign_request_duration_seconds",
                "Длительность обработки запроса, секунды",
            )
            .buckets(vec![
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ]),
            &["endpoint"],
        )?;

        registry.register(Box::new(sign_total.clone()))?;
        registry.register(Box::new(sign_errors.clone()))?;
        registry.register(Box::new(verify_total.clone()))?;
        registry.register(Box::new(duration.clone()))?;

        // Нули полезны: панель «error rate» не должна проваливаться в «нет данных»,
        // когда ошибок ещё не было.
        // Гистограмму тоже «прогреваем»: без обращения к метке Prometheus не
        // отдаёт серию вовсе, и панель задержек пустует до первой подписи.
        for endpoint in ["sign", "verify"] {
            let _ = duration.with_label_values(&[endpoint]);
        }

        sign_total.with_label_values(&["ok"]).inc_by(0);
        sign_total.with_label_values(&["err"]).inc_by(0);
        verify_total.with_label_values(&["valid"]).inc_by(0);
        verify_total.with_label_values(&["invalid"]).inc_by(0);

        Ok(Self {
            registry,
            sign_total,
            sign_errors,
            verify_total,
            duration,
        })
    }

    /// Текст в формате Prometheus (для `/metrics`).
    pub fn gather(&self) -> String {
        let mut buf = Vec::new();
        let encoder = TextEncoder::new();
        if encoder.encode(&self.registry.gather(), &mut buf).is_err() {
            return String::from("# ошибка кодирования метрик\n");
        }
        String::from_utf8_lossy(&buf).into_owned()
    }
}
