//! Разделяемое состояние сервиса.

use crate::keys::KeyKind;
use crate::metrics::Metrics;

/// Всё, что обработчикам нужно знать о мире: тип ключа, метрики, настройки
/// подписи. Ключевой материал физически лежит в каталоге данных (см. `keys.rs`),
/// здесь — только его характеристики.
pub struct AppState {
    pub key_kind: KeyKind,
    pub key_password: Option<String>,
    pub invisible: bool,
    pub metrics: Metrics,
}
