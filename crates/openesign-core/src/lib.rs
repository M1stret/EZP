//! openesign-core — ядро OpenESign на чистом Rust.
//!
//! Порт Python-модулей:
//! * `config`    ← `esign_common.load_config/save_config` (тот же `config.json`)
//! * `secret`    ← `SecretHolder` + `esign_secrets_rs` (mlock/VirtualLock + zeroize)
//! * `audit`     ← `Audit` (SQLite, хэш-цепочка, та же схема и формула)
//! * `trust`     ← `trust_roots` + `load_revoked` (тот же `trust/`, тот же список отзыва)
//! * `certgen`   ← `generate_cert.py` (RSA + X.509 + PKCS#12 PBES2/AES-256, 400k итераций)
//! * `cms`       ← `sign_file.py` (отсоединённая подпись CMS/PKCS#7)
//!
//! Совместимость данных с Python-версией — полная: `config.json`, `cert.pfx`,
//! `audit.db`, `trust/*.pem`, `revoked_fingerprints.txt` читаются без миграции.

pub mod audit;
pub mod certgen;
pub mod cms;
pub mod config;
pub mod ct;
pub mod gost;
pub mod pkcs11;
pub mod pkcs11_gost;
pub mod secret;
pub mod trust;
pub mod update;

// Экспонируем в корень только то, что реально используется извне как
// `openesign_core::Name`; остальное доступно через модули (`openesign_core::audit::…`).
pub use config::Config;
pub use secret::SecretHolder;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
    #[error("ошибка конфига: {0}")]
    Config(String),
    #[error("ошибка журнала: {0}")]
    Audit(String),
    #[error("ошибка сертификата: {0}")]
    Cert(String),
    #[error("ошибка подписи: {0}")]
    Sign(String),
    #[error("неверный пароль ключа")]
    BadPassword,
    #[error("файл не найден: {0}")]
    NotFound(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;
