//! Материал ключа подписи: Vault KV v2 или файл.
//!
//! Сервис не ходит в хранилище на каждый запрос — ключ забирается один раз при
//! старте и раскладывается в приватный временный каталог (0700), который живёт
//! столько же, сколько процесс. Так сделано по двум причинам:
//!
//! 1. подпись не должна зависеть от доступности Vault (иначе при недоступном
//!    хранилище сервис превращается в 500 на каждый запрос);
//! 2. существующие функции подписи (`openesign_pdf::sign`) работают по путям в
//!    каталоге данных — переписывать криптографическое ядро ради веб-обёртки
//!    незачем.
//!
//! Итог: в каталоге данных появляются `cert.pfx` (RSA/ECDSA) **или**
//! `gost_key.der` + `gost_cert.der` (ГОСТ), плюс `cert.pem` — он же корень
//! доверия для проверки собственных подписей.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context};
use base64::Engine;
use openesign_core::config::Config;

use crate::config::KeySource;

/// Тип ключа, который удалось подготовить.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// PKCS#12 (RSA/ECDSA): подпись через `openesign_pdf::sign::sign_one`.
    Pfx,
    /// ГОСТ Р 34.10-2012-256: подпись через `sign_one_gost`.
    Gost,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pfx => "pfx",
            Self::Gost => "gost2012-256",
        }
    }
}

/// Готовый к работе каталог данных: временный, с ключом и конфигом.
pub struct KeyMaterial {
    /// Держим `TempDir`, чтобы каталог жил до конца процесса и удалился сам.
    _dir: tempfile::TempDir,
    pub data_dir: PathBuf,
    pub kind: KeyKind,
    pub password: Option<String>,
}

impl KeyMaterial {
    /// Скачать (или скопировать) ключ и подготовить каталог данных.
    pub fn prepare(source: &KeySource, password: Option<String>) -> anyhow::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("openesign-api-")
            .tempdir()
            .context("временный каталог для ключа")?;
        let data_dir = dir.path().to_path_buf();
        let cert_dir = data_dir.join("cert");
        std::fs::create_dir_all(&cert_dir).context("каталог cert")?;
        restrict_permissions(&data_dir)?;

        match source {
            KeySource::Vault { addr, token, path } => {
                let secret = fetch_from_vault(addr, token, path)
                    .with_context(|| format!("секрет Vault {path}"))?;
                write_secret_files(&cert_dir, &secret)?;
            }
            KeySource::File { path } => {
                copy_key_from_path(Path::new(path), &cert_dir)?;
            }
        }

        let kind = detect_kind(&cert_dir)?;
        write_cert_pem(&cert_dir, kind, password.as_deref())?;
        write_config(&data_dir)?;

        // Каталог данных ядро берёт из окружения; выставляем до первого
        // `Config::load()`. `set_var` в Rust 2024 — unsafe из-за гонки с потоками,
        // поэтому вызываем его до старта tokio-рантайма, в `main`.
        std::env::set_var("OPENESIGN_DATA_DIR", &data_dir);

        Ok(Self {
            _dir: dir,
            data_dir,
            kind,
            password,
        })
    }
}

/// Права 0700: ключ не должен быть доступен другим пользователям в контейнере.
fn restrict_permissions(dir: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .context("права 0700 на каталог ключа")?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Поля секрета Vault: `key` (base64 PKCS#12) либо `gost_key`/`gost_cert`
/// (base64 DER), плюс необязательный `password`.
fn fetch_from_vault(
    addr: &str,
    token: &str,
    path: &str,
) -> anyhow::Result<HashMap<String, String>> {
    let (mount, sub_path) = split_vault_path(path);

    let settings = vaultrs::client::VaultClientSettingsBuilder::default()
        .address(addr)
        .token(token)
        .build()
        .context("настройки клиента Vault")?;
    let client = vaultrs::client::VaultClient::new(settings).context("клиент Vault")?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("рантайм для запроса в Vault")?;

    let secret: Option<HashMap<String, String>> = runtime
        .block_on(vaultrs::kv2::read(&client, &mount, &sub_path))
        .with_context(|| format!("чтение {mount}/{sub_path} из Vault"))?;

    secret.ok_or_else(|| anyhow!("секрет {mount}/{sub_path} в Vault не найден"))
}

/// `secret/data/openesign` → (`secret`, `openesign`);
/// `secret/openesign` → (`secret`, `openesign`) — KV v1-стиль тоже принимаем.
fn split_vault_path(path: &str) -> (String, String) {
    let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
    match parts.as_slice() {
        [mount, "data", rest @ ..] if !rest.is_empty() => (mount.to_string(), rest.join("/")),
        [mount, rest @ ..] if !rest.is_empty() => (mount.to_string(), rest.join("/")),
        _ => ("secret".to_string(), "openesign".to_string()),
    }
}

fn decode_b64(name: &str, value: &str) -> anyhow::Result<Vec<u8>> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .with_context(|| format!("поле {name}: ожидался base64"))
}

fn write_secret_files(cert_dir: &Path, secret: &HashMap<String, String>) -> anyhow::Result<()> {
    if let Some(key) = secret.get("key") {
        let bytes = decode_b64("key", key)?;
        write_secret_file(&cert_dir.join("cert.pfx"), &bytes)?;
    }
    if let Some(key) = secret.get("gost_key") {
        let bytes = decode_b64("gost_key", key)?;
        write_secret_file(&cert_dir.join("gost_key.der"), &bytes)?;
    }
    if let Some(cert) = secret.get("gost_cert") {
        let bytes = decode_b64("gost_cert", cert)?;
        write_secret_file(&cert_dir.join("gost_cert.der"), &bytes)?;
    }
    if let Some(cert) = secret.get("cert_pem") {
        // PEM приходит текстом в base64 (или plain — принимаем оба варианта).
        let bytes = match decode_b64("cert_pem", cert) {
            Ok(bytes) => bytes,
            Err(_) => cert.as_bytes().to_vec(),
        };
        write_secret_file(&cert_dir.join("cert.pem"), &bytes)?;
    }
    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, bytes).with_context(|| format!("запись {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("права 0600 на {}", path.display()))?;
    }
    Ok(())
}

/// Файловый источник: `.pfx` копируется как есть; путь к `gost_key.der` тянет
/// рядом лежащий `gost_cert.der` (так их кладёт `openesign generate`).
fn copy_key_from_path(src: &Path, cert_dir: &Path) -> anyhow::Result<()> {
    if !src.exists() {
        bail!("ключ не найден: {} (OPENESIGN_KEY_PATH)", src.display());
    }
    let name = src
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    if name.starts_with("gost") && name.ends_with("_key.der") {
        let cert = src.with_file_name(format!("{}_cert.der", name.trim_end_matches("_key.der")));
        if !cert.exists() {
            bail!("рядом с ключом нет сертификата: {}", cert.display());
        }
        std::fs::copy(src, cert_dir.join("gost_key.der"))?;
        std::fs::copy(&cert, cert_dir.join("gost_cert.der"))?;
        return Ok(());
    }

    if name == "cert.pem" {
        let pfx = src.with_file_name("cert.pfx");
        if !pfx.exists() {
            bail!("рядом с cert.pem нет ключа: {}", pfx.display());
        }
        std::fs::copy(&pfx, cert_dir.join("cert.pfx"))?;
        std::fs::copy(src, cert_dir.join("cert.pem"))?;
        return Ok(());
    }

    std::fs::copy(src, cert_dir.join("cert.pfx"))?;
    Ok(())
}

fn detect_kind(cert_dir: &Path) -> anyhow::Result<KeyKind> {
    if cert_dir.join("cert.pfx").is_file() {
        Ok(KeyKind::Pfx)
    } else if cert_dir.join("gost_key.der").is_file() && cert_dir.join("gost_cert.der").is_file() {
        Ok(KeyKind::Gost)
    } else {
        bail!(
            "в каталоге ключа ({}) нет ни cert.pfx, ни gost_key.der+gost_cert.der",
            cert_dir.display()
        )
    }
}

/// `cert.pem` — корень доверия для проверки: без него `check_pdf` откажется
/// работать («нет доверенных сертификатов»). Если PEM не пришёл из Vault,
/// достаём сертификат из ключа.
fn write_cert_pem(cert_dir: &Path, kind: KeyKind, password: Option<&str>) -> anyhow::Result<()> {
    if cert_dir.join("cert.pem").is_file() {
        return Ok(());
    }
    let pem = match kind {
        KeyKind::Pfx => {
            let pfx = cert_dir.join("cert.pfx");
            let (cert_der, _key_der) = openesign_core::certgen::load_pfx(&pfx, password)
                .context("сертификат из PKCS#12")?;
            pem_from_der(&cert_der)
        }
        KeyKind::Gost => {
            let der = std::fs::read(cert_dir.join("gost_cert.der")).context("gost_cert.der")?;
            openesign_core::gost::cert_pem(&der)
        }
    };
    write_secret_file(&cert_dir.join("cert.pem"), pem.as_bytes())
}

fn pem_from_der(der: &[u8]) -> String {
    use base64::engine::general_purpose::STANDARD;
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Минимальный `config.json`: ядру нужны имя владельца и срок действия.
fn write_config(data_dir: &Path) -> anyhow::Result<()> {
    let cfg = serde_json::json!({
        "common_name": std::env::var("OPENESIGN_CN").unwrap_or_else(|_| "OpenESign API".to_string()),
        "organization": std::env::var("OPENESIGN_ORG").unwrap_or_else(|_| "OpenESign demo".to_string()),
        "country": "RU",
        "valid_days": 365,
        "output_dir": "cert",
    });
    std::fs::write(
        data_dir.join("config.json"),
        serde_json::to_vec_pretty(&cfg)?,
    )
    .context("config.json")?;
    Ok(())
}

/// Проверка, что ядро видит подготовленный каталог (используется в тестах и при
/// старте, чтобы упасть сразу, а не на первом запросе).
pub fn sanity_check() -> anyhow::Result<Config> {
    let cfg = Config::load().context("конфиг ядра")?;
    if !cfg.pfx_path().exists() && !cfg.cert_dir().join("gost_key.der").exists() {
        bail!(
            "ключ не найден в {} — сервис не сможет подписывать",
            cfg.cert_dir().display()
        );
    }
    Ok(cfg)
}
