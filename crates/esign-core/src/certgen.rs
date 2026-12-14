//! Генерация ключа и сертификата — порт `generate_cert.py`.
//!
//! * RSA-3072 (ключ генерируется крейтом `rsa`, чистый Rust);
//! * самоподписанный X.509 через `rcgen` (BasicConstraints CA:FALSE,
//!   KeyUsage digitalSignature+contentCommitment, SKI/AKI);
//! * PKCS#12 через `keystore-pkcs12`: PBES2 + AES-256-CBC + HMAC-SHA256,
//!   **400 000 итераций PBKDF2** — как в Python-версии;
//! * старый ключ архивируется в `cert_archive_<дата>/`, не удаляется;
//! * карточка отпечатка `fingerprint_card.txt`.
//!
//! Пароль нигде не сохраняется: передаётся вызывающим кодом и живёт
//! в `SecretHolder` (locked + zeroize).

use std::path::{Path, PathBuf};

use chrono::Utc;
use pkcs8::EncodePrivateKey;
use rand::RngCore;
use rcgen::{CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256};
use rsa::RsaPrivateKey;

use crate::config::{self, Config};
use crate::{CoreError, Result};

pub const KDF_ROUNDS: u32 = 400_000;

#[derive(Debug, Clone, serde::Serialize)]
pub struct CertInfo {
    pub common_name: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub fingerprint_grouped: String,
    pub cert_path: PathBuf,
    pub pfx_path: PathBuf,
    pub archived: Option<PathBuf>,
}

/// Создаёт ключ и сертификат. `password=None` — ключ без пароля (не рекомендуется).
pub fn generate_certificate(cfg: &Config, password: Option<&str>) -> Result<CertInfo> {
    config::ensure_data_dir()?;
    let out_dir = cfg.cert_dir();
    let archived = archive_existing(&out_dir);
    std::fs::create_dir_all(&out_dir)?;

    // 1. RSA-ключ (чистый Rust, любой размер из конфига).
    let bits = cfg.key_size as usize;
    let rsa_key = RsaPrivateKey::new(&mut rand::thread_rng(), bits)
        .map_err(|e| CoreError::Cert(format!("генерация RSA-{bits}: {e}")))?;
    let key_pkcs8_der = rsa_key
        .to_pkcs8_der()
        .map_err(|e| CoreError::Cert(format!("PKCS#8: {e}")))?;
    let key_pem = rsa_key
        .to_pkcs8_pem(pkcs8::LineEnding::LF)
        .map_err(|e| CoreError::Cert(format!("PEM ключа: {e}")))?;

    // 2. Самоподписанный сертификат через rcgen.
    let mut params = CertificateParams::new(vec![])
        .map_err(|e| CoreError::Cert(format!("параметры сертификата: {e}")))?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::minutes(5);
    params.not_after = now + time::Duration::days(cfg.valid_days as i64);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::ContentCommitment,
    ];
    params.use_authority_key_identifier_extension = true;

    let dn = &mut params.distinguished_name;
    if !cfg.country.is_empty() {
        dn.push(DnType::CountryName, cfg.country.clone());
    }
    if !cfg.region.is_empty() {
        dn.push(DnType::StateOrProvinceName, cfg.region.clone());
    }
    if !cfg.city.is_empty() {
        dn.push(DnType::LocalityName, cfg.city.clone());
    }
    if !cfg.organization.is_empty() {
        dn.push(DnType::OrganizationName, cfg.organization.clone());
    }
    if !cfg.unit.is_empty() {
        dn.push(DnType::OrganizationalUnitName, cfg.unit.clone());
    }
    if !cfg.common_name.is_empty() {
        dn.push(DnType::CommonName, cfg.common_name.clone());
    }

    let key_pair = KeyPair::from_pem_and_sign_algo(&key_pem, &PKCS_RSA_SHA256)
        .map_err(|e| CoreError::Cert(format!("ключ для rcgen: {e}")))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| CoreError::Cert(format!("подпись сертификата: {e}")))?;
    let cert_der: Vec<u8> = cert.der().as_ref().to_vec();
    let cert_pem = cert.pem();

    // 3. PKCS#12: PBES2/AES-256, 400k итераций (паритет с Python).
    let pfx_bytes = build_pfx(
        key_pkcs8_der.as_bytes(),
        &cert_der,
        &cfg.common_name,
        password,
    )?;

    let pfx_path = out_dir.join("cert.pfx");
    let cert_path = out_dir.join("cert.pem");
    config::secure_write(&pfx_path, &pfx_bytes)?;
    std::fs::write(&cert_path, cert_pem.as_bytes())?;

    // 4. Карточка отпечатка.
    let fp = crate::trust::fingerprint_of_der(&cert_der);
    let fp_grouped = config::fp_grouped(&fp);
    let card = fingerprint_card(cfg, &fp_grouped, archived.as_deref());
    config::secure_write(&out_dir.join("fingerprint_card.txt"), card.as_bytes())?;

    // 5. Журнал.
    if let Ok(audit) = crate::audit::Audit::open() {
        let _ = audit.log(
            "generate_cert",
            "",
            &cert_path.to_string_lossy(),
            "",
            "ok",
            &format!(
                "archived={}",
                archived
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "-".into())
            ),
            Some(cfg),
        );
    }

    // Серийный номер из DER (для отчёта).
    let serial_hex = serial_hex_of_der(&cert_der);
    let expires = Utc::now() + chrono::Duration::days(cfg.valid_days as i64);

    Ok(CertInfo {
        common_name: cfg.common_name.clone(),
        serial_hex,
        not_before: Utc::now().format("%Y-%m-%d").to_string(),
        not_after: expires.format("%Y-%m-%d").to_string(),
        fingerprint_grouped: fp_grouped,
        cert_path,
        pfx_path,
        archived,
    })
}

fn build_pfx(
    key_der: &[u8],
    cert_der: &[u8],
    alias: &str,
    password: Option<&str>,
) -> Result<Vec<u8>> {
    use keystore_core::{Certificate, Entry, KeyStore, KeyStoreFormat, Password, PrivateKey};
    use keystore_pkcs12::{MacHash, MacParams, PbeScheme, Pkcs12Params, Pkcs12Store};

    let mut ks = KeyStore::new();
    ks.insert(
        alias.to_string(),
        Entry::PrivateKey {
            key: PrivateKey(key_der.to_vec()),
            chain: vec![Certificate(cert_der.to_vec())],
        },
    );

    // PBES2 + AES-256-CBC + HMAC-SHA256, 400k итераций — как в Python.
    let mut salt_key = vec![0u8; 20];
    let mut iv_key = vec![0u8; 16];
    let mut salt_cert = vec![0u8; 20];
    let mut iv_cert = vec![0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt_key);
    rand::thread_rng().fill_bytes(&mut iv_key);
    rand::thread_rng().fill_bytes(&mut salt_cert);
    rand::thread_rng().fill_bytes(&mut iv_cert);

    let params = Pkcs12Params {
        key_scheme: PbeScheme::pbes2_aes256(KDF_ROUNDS, salt_key, iv_key),
        cert_scheme: Some(PbeScheme::pbes2_aes256(KDF_ROUNDS, salt_cert, iv_cert)),
        mac: Some(MacParams::random(MacHash::Sha256, KDF_ROUNDS)),
    };

    let store = Pkcs12Store::with_params(&ks, &params)
        .map_err(|e| CoreError::Cert(format!("PKCS#12 сборка: {e}")))?;
    let pw = Password::new(password.unwrap_or(""));
    store
        .encode(&pw)
        .map_err(|e| CoreError::Cert(format!("PKCS#12 кодирование: {e}")))
}

/// Читает PKCS#12 и возвращает (PKCS#8 DER ключа, DER сертификата).
/// Используется CMS-подписью и проверкой.
pub fn load_pfx(pfx_path: &Path, password: Option<&str>) -> Result<(Vec<u8>, Vec<u8>)> {
    use keystore_core::{Entry, KeyStoreFormat, Password};
    use keystore_pkcs12::Pkcs12Store;

    let bytes = std::fs::read(pfx_path)
        .map_err(|_| CoreError::NotFound(pfx_path.to_string_lossy().into_owned()))?;
    let pw = Password::new(password.unwrap_or(""));
    let store = Pkcs12Store::parse(&bytes, &pw).map_err(|_| CoreError::BadPassword)?;
    let ks = store.to_key_store();
    for (_alias, entry) in ks.iter() {
        if let Entry::PrivateKey { key, chain } = entry {
            if let Some(cert) = chain.first() {
                return Ok((key.0.clone(), cert.0.clone()));
            }
        }
    }
    Err(CoreError::Cert(
        "в cert.pfx нет пары ключ+сертификат".to_string(),
    ))
}

fn archive_existing(out_dir: &Path) -> Option<PathBuf> {
    if !out_dir.join("cert.pem").exists() {
        return None;
    }
    let stamp = Utc::now().format("%Y%m%d_%H%M%S");
    let archive = out_dir
        .parent()
        .map(|p| p.join(format!("cert_archive_{stamp}")))
        .unwrap_or_else(|| PathBuf::from(format!("cert_archive_{stamp}")));
    let _ = std::fs::rename(out_dir, &archive);
    Some(archive)
}

fn fingerprint_card(cfg: &Config, fp_grouped: &str, archive: Option<&Path>) -> String {
    let mut s = format!(
        "{}\nКАРТОЧКА ОТПЕЧАТКА СЕРТИФИКАТА КЛЮЧА ПОДПИСИ\n{}\n\n\
         Владелец       : {}\n\
         Должность      : {}\n\
         Организация    : {}\n\
         Создан         : {} (UTC)\n\n\
         Отпечаток SHA-256 сертификата:\n  {}\n\n\
         Ключ хранится в cert.pfx (зашифрован). Отдельного key.pem нет.\n\n\
         Что с этим делать:\n\
         \x20 1. Распечатайте карточку и храните вместе с личными документами.\n\
         \x20 2. Опубликуйте отпечаток и cert.pem на официальной странице.\n\
         \x20 3. Отпечаток на бумаге позволяет подтвердить ключ лично/по телефону.\n\n\
         Если ключ скомпрометирован — см. KEY_LIFECYCLE.md и впишите отпечаток\n\
         в revoked_fingerprints.txt (порядок отзыва).\n",
        "=".repeat(72),
        "=".repeat(72),
        cfg.common_name,
        cfg.title,
        cfg.organization,
        Utc::now().format("%Y-%m-%d %H:%M:%S"),
        fp_grouped,
    );
    if let Some(a) = archive {
        s.push_str(&format!(
            "\nПредыдущий ключ архивирован: {}\nНе удаляйте архив: по нему проверяются старые подписи.\n",
            a.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    s
}

fn serial_hex_of_der(der: &[u8]) -> String {
    use der::Decode;
    if let Ok(cert) = x509_cert::Certificate::from_der(der) {
        return hex::encode(cert.tbs_certificate.serial_number.as_bytes()).to_uppercase();
    }
    String::new()
}

/// Мягкие предупреждения о слабом пароле (как `check_password_strength`).
pub fn check_password_strength(pw: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    if pw.len() < 10 {
        warnings.push("короче 10 символов".to_string());
    }
    if ["password", "12345678", "qwerty123", "пароль"].contains(&pw.to_lowercase().as_str()) {
        warnings.push("словарный пароль".to_string());
    }
    if pw.chars().all(|c| c.is_ascii_digit()) && !pw.is_empty() {
        warnings.push("только цифры".to_string());
    }
    let classes = [
        pw.chars().any(|c| c.is_lowercase()),
        pw.chars().any(|c| c.is_uppercase()),
        pw.chars().any(|c| c.is_ascii_digit()),
        pw.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if classes < 3 {
        warnings.push("мало разнообразия (буквы/регистр/цифры/символы)".to_string());
    }
    warnings
}
