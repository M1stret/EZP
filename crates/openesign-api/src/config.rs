//! Конфигурация сервиса — только из окружения.
//!
//! Правило простое и жёсткое: **никаких секретов в файлах и аргументах командной
//! строки**. Пароль ключа, токен Vault и сами ключи приходят переменными
//! окружения (в Kubernetes — из Secret/CSI-драйвера Vault), поэтому сервис не
//! хранит их на диске и не пишет в логи.
//!
//! Чтение переменных идёт через `config` (слой `Environment`), а не россыпью
//! `env::var`: так значения разбираются один раз и в одном месте, а тесты могут
//! подставить окружение, не трогая процесс.

use serde::Deserialize;

/// Значения по умолчанию держим рядом с описанием полей: их видно в одном месте.
const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";
const DEFAULT_LOG_LEVEL: &str = "info";
const DEFAULT_VAULT_SECRET_PATH: &str = "secret/data/openesign";
const DEFAULT_KEY_PATH: &str = "/etc/openesign/key.pfx";

/// Откуда брать ключ подписи.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySource {
    /// Vault KV v2: адрес, токен и путь к секрету.
    Vault {
        addr: String,
        token: String,
        /// Путь вида `secret/data/openesign` или `secret/openesign`.
        path: String,
    },
    /// Файл на диске: `.pfx` (RSA/ECDSA) либо каталог с ГОСТ-ключом.
    File { path: String },
}

impl KeySource {
    /// Маскированный вид для логов: токен не печатается никогда.
    pub fn describe(&self) -> String {
        match self {
            Self::Vault { addr, path, .. } => format!("vault {addr} path={path}"),
            Self::File { path } => format!("file {path}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub bind_addr: String,
    pub log_level: String,
    pub key_source: KeySource,
    /// Пароль закрытого ключа. `None` — ключ без пароля.
    pub key_password: Option<String>,
    /// Не рисовать штамп (по умолчанию — рисовать, как в GUI).
    pub invisible: bool,
}

/// Промежуточная структура: то, что реально лежит в окружении.
/// Имена полей — в нижнем регистре, `config::Environment` приводит их к нему сам.
#[derive(Debug, Default, Deserialize)]
struct RawEnv {
    bind_addr: Option<String>,
    log_level: Option<String>,
    vault_addr: Option<String>,
    vault_token: Option<String>,
    vault_secret_path: Option<String>,
    openesign_key_path: Option<String>,
    openesign_key_password: Option<String>,
    openesign_invisible: Option<String>,
}

impl RawEnv {
    fn read() -> anyhow::Result<Self> {
        let raw = config::Config::builder()
            .add_source(config::Environment::default().try_parsing(true))
            .build()
            .map_err(|e| anyhow::anyhow!("чтение окружения: {e}"))?;
        raw.try_deserialize::<Self>()
            .map_err(|e| anyhow::anyhow!("разбор окружения: {e}"))
    }
}

impl AppConfig {
    /// Собрать конфигурацию из окружения (значения по умолчанию — для `make up`).
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_raw(RawEnv::read()?)
    }

    fn from_raw(raw: RawEnv) -> anyhow::Result<Self> {
        let bind_addr = clean(raw.bind_addr).unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string());
        let log_level = clean(raw.log_level).unwrap_or_else(|| DEFAULT_LOG_LEVEL.to_string());

        let vault_addr = clean(raw.vault_addr);
        let vault_token = clean(raw.vault_token);
        let vault_path =
            clean(raw.vault_secret_path).unwrap_or_else(|| DEFAULT_VAULT_SECRET_PATH.to_string());

        let key_source = match (vault_addr, vault_token) {
            (Some(addr), Some(token)) => KeySource::Vault {
                addr,
                token,
                path: vault_path,
            },
            _ => KeySource::File {
                path: clean(raw.openesign_key_path).unwrap_or_else(|| DEFAULT_KEY_PATH.to_string()),
            },
        };

        let invisible = matches!(
            clean(raw.openesign_invisible)
                .unwrap_or_else(|| "0".to_string())
                .to_ascii_lowercase()
                .as_str(),
            "1" | "true" | "yes" | "on"
        );

        Ok(Self {
            bind_addr,
            log_level,
            key_source,
            key_password: clean(raw.openesign_key_password),
            invisible,
        })
    }
}

/// Пустая строка и строка из пробелов — то же, что «переменная не задана».
fn clean(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw() -> RawEnv {
        RawEnv::default()
    }

    #[test]
    fn значения_по_умолчанию() {
        let cfg = AppConfig::from_raw(raw()).unwrap();
        assert_eq!(cfg.bind_addr, DEFAULT_BIND_ADDR);
        assert_eq!(cfg.log_level, DEFAULT_LOG_LEVEL);
        assert_eq!(
            cfg.key_source,
            KeySource::File {
                path: DEFAULT_KEY_PATH.to_string()
            }
        );
        assert!(!cfg.invisible);
    }

    #[test]
    fn vault_важнее_файла() {
        let cfg = AppConfig::from_raw(RawEnv {
            vault_addr: Some("http://vault:8200".into()),
            vault_token: Some("root".into()),
            openesign_key_path: Some("/tmp/key.pfx".into()),
            ..raw()
        })
        .unwrap();
        assert!(matches!(cfg.key_source, KeySource::Vault { .. }));
        // Токен не должен утекать в логи.
        assert!(!cfg.key_source.describe().contains("root"));
    }

    #[test]
    fn пустые_переменные_игнорируются() {
        let cfg = AppConfig::from_raw(RawEnv {
            vault_addr: Some("   ".into()),
            vault_token: Some(String::new()),
            openesign_key_path: Some("  /k.pfx ".into()),
            ..raw()
        })
        .unwrap();
        assert_eq!(
            cfg.key_source,
            KeySource::File {
                path: "/k.pfx".to_string()
            }
        );
    }
}
