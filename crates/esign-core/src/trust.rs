//! Доверенные корни и список отзыва — порт `trust_roots` + `load_revoked`.
//!
//! Доверие: ваш `cert.pem` + все `trust/*.pem`.
//! Отзыв: `revoked_fingerprints.txt` (64 hex-символа на строку).

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::config::{self, Config};
use crate::Result;

#[derive(Debug, Clone)]
pub struct TrustedCert {
    pub label: String,
    pub fingerprint: String, // SHA-256, верхний регистр, без пробелов
    pub der: Vec<u8>,
}

/// Отпечаток SHA-256 DER-сертификата (верхний регистр).
pub fn fingerprint_of_der(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der)).to_uppercase()
}

/// Парсит PEM (может содержать несколько сертификатов) в DER-список.
pub fn pem_to_ders(pem_text: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for b in pem::parse_many(pem_text).into_iter().flatten() {
        out.push(b.contents().to_vec());
    }
    out
}

/// Доверенные сертификаты: ваш cert.pem + trust/*.pem.
pub fn trusted_certificates(cfg: &Config) -> Vec<TrustedCert> {
    let mut roots = Vec::new();
    let mut paths: Vec<(String, std::path::PathBuf)> = Vec::new();
    let own = cfg.cert_path();
    if own.exists() {
        paths.push(("ваш cert.pem".to_string(), own));
    }
    let trust = Config::trust_dir();
    let _ = std::fs::create_dir_all(&trust);
    if let Ok(entries) = std::fs::read_dir(&trust) {
        let mut pems: Vec<_> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().map(|e| e == "pem").unwrap_or(false))
            .collect();
        pems.sort();
        for p in pems {
            paths.push((
                format!(
                    "trust/{}",
                    p.file_name().unwrap_or_default().to_string_lossy()
                ),
                p,
            ));
        }
    }
    for (label, path) in paths {
        if let Ok(text) = std::fs::read_to_string(&path) {
            for der in pem_to_ders(&text) {
                let fp = fingerprint_of_der(&der);
                roots.push(TrustedCert {
                    label: label.clone(),
                    fingerprint: fp,
                    der,
                });
            }
        }
    }
    roots
}

/// Отпечаток вашего сертификата (если создан).
pub fn own_fingerprint(cfg: &Config) -> Result<String> {
    let path = cfg.cert_path();
    if !path.exists() {
        return Ok(String::new());
    }
    let text = std::fs::read_to_string(&path)?;
    let ders = pem_to_ders(&text);
    Ok(ders
        .first()
        .map(|d| fingerprint_of_der(d))
        .unwrap_or_default())
}

/// Дней до истечения вашего сертификата (None — сертификата нет).
pub fn days_until_expiry(cfg: &Config) -> Option<i64> {
    let path = cfg.cert_path();
    if !path.exists() {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let der = pem_to_ders(&text).into_iter().next()?;
    let cert = x509_cert::Certificate::from_der(&der).ok()?;
    let not_after = cert.tbs_certificate.validity.not_after.to_unix_duration();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    let diff = not_after.as_secs() as i64 - now.as_secs() as i64;
    Some(diff / 86400)
}

/// Множество отозванных отпечатков из `revoked_fingerprints.txt`.
pub fn load_revoked() -> HashSet<String> {
    let path = Config::revoked_path();
    if !path.exists() {
        let _ = std::fs::write(
            &path,
            concat!(
                "# Локальный список отзыва сертификатов (revoked_fingerprints.txt)\n",
                "# Одна строка = один отпечаток SHA-256 в ВЕРХНЕМ регистре, без пробелов.\n"
            ),
        );
        return HashSet::new();
    }
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut revoked = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fp: String = line
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_uppercase();
        if fp.len() == 64 && fp.chars().all(|c| c.is_ascii_hexdigit()) {
            revoked.insert(fp);
        }
    }
    revoked
}

/// Сведения о вашем сертификате для вкладки «Сертификат».
#[derive(Debug, Clone, serde::Serialize)]
pub struct OwnCertInfo {
    pub common_name: String,
    pub organization: String,
    pub serial_hex: String,
    pub not_before: String,
    pub not_after: String,
    pub fingerprint_grouped: String,
    pub days_left: Option<i64>,
}

/// Значение атрибута DN (CN, O…) как строка: UTF8String / PrintableString /
/// BMPString / IA5String, иначе — UTF-8 с заменой потерь.
fn attr_value_string(any: &der::Any) -> String {
    use der::asn1::{BmpString, Ia5StringRef, PrintableStringRef, Utf8StringRef};
    if let Ok(s) = any.decode_as::<Utf8StringRef>() {
        return s.to_string();
    }
    if let Ok(s) = any.decode_as::<PrintableStringRef>() {
        return s.to_string();
    }
    if let Ok(s) = any.decode_as::<Ia5StringRef>() {
        return s.to_string();
    }
    if let Ok(s) = any.decode_as::<BmpString>() {
        return s.to_string();
    }
    String::from_utf8_lossy(any.value()).into_owned()
}

pub fn own_cert_info(cfg: &Config) -> Option<OwnCertInfo> {
    let path = cfg.cert_path();
    if !path.exists() {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let der = pem_to_ders(&text).into_iter().next()?;
    let cert = x509_cert::Certificate::from_der(&der).ok()?;
    let tbs = &cert.tbs_certificate;
    let mut cn = String::new();
    let mut org = String::new();
    for rdn in tbs.subject.0.iter() {
        for atv in rdn.0.iter() {
            let val = attr_value_string(&atv.value);
            if atv.oid == const_oid::db::rfc4519::CN {
                cn = val;
            } else if atv.oid == const_oid::db::rfc4519::O {
                org = val;
            }
        }
    }
    let serial = hex::encode(tbs.serial_number.as_bytes()).to_uppercase();
    let fp = fingerprint_of_der(&der);
    Some(OwnCertInfo {
        common_name: cn,
        organization: org,
        serial_hex: serial,
        not_before: tbs.validity.not_before.to_string(),
        not_after: tbs.validity.not_after.to_string(),
        fingerprint_grouped: config::fp_grouped(&fp),
        days_left: days_until_expiry(cfg),
    })
}

use der::Decode;
