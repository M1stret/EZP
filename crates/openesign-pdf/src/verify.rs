//! Проверка подписей PDF — порт `verify_pdf.check`.
//!
//! * криптографическая проверка CMS и целостность документа (pdf_signer);
//! * доверие: ваш cert.pem + trust/*.pem (по отпечатку подписанта);
//! * отзыв: revoked_fingerprints.txt.
//!
//! `pdf_signer` не отдаёт сертификат подписанта, поэтому отпечатки
//! извлекаются из CMS в `/Contents` словарей подписей (lopdf + cms)
//! и сопоставляются с результатами по `/ByteRange`.

use std::path::Path;

use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::ContentInfo;
use cms::signed_data::{SignedData, SignerIdentifier};
use der::{Decode, Encode};
use openesign_core::config::Config;
use pdf_signer::TrustStore;

use crate::{PdfError, Result};

#[derive(Debug, Clone, serde::Serialize)]
pub struct SignatureInfo {
    pub n: usize,
    pub signer: String,
    pub intact: bool,
    pub valid: bool,
    pub trusted: bool,
    pub fingerprint: String,
    pub matched_by: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PdfCheckResult {
    pub ok: bool,
    pub signatures: Vec<SignatureInfo>,
}

/// Проверить все подписи в PDF. Возвращает `ok=true`, только если каждая
/// подпись криптографически верна, документ не изменялся, подписант
/// доверенный и сертификат не отозван.
pub fn check_pdf(pdf_path: &Path, cfg: &Config) -> Result<PdfCheckResult> {
    let trusted = openesign_core::trust::trusted_certificates(cfg);
    if trusted.is_empty() {
        return Err(PdfError::Verify(
            "нет доверенных сертификатов: отсутствует cert/cert.pem".to_string(),
        ));
    }
    let revoked = openesign_core::trust::load_revoked();

    let roots: Vec<Vec<u8>> = trusted.iter().map(|t| t.der.clone()).collect();
    let store = TrustStore::from_ders(roots)
        .map_err(|e| PdfError::Verify(format!("доверенное хранилище: {e}")))?;

    let report = pdf_signer::verify_pdf_file_with_roots(pdf_path, &store)
        .map_err(|e| PdfError::Verify(format!("проверка PDF: {e}")))?;

    let fps = signer_fingerprints(pdf_path);

    if report.signatures.is_empty() {
        return Err(PdfError::Verify(format!(
            "в файле нет подписей: {}",
            pdf_path.display()
        )));
    }

    let mut infos = Vec::new();
    for sig in report.signatures.iter() {
        if sig.is_timestamp {
            continue; // метка времени документа — не подпись подписанта
        }
        let fp = fps
            .iter()
            .find(|(br, _)| *br == sig.byte_range)
            .map(|(_, fp)| fp.clone())
            .unwrap_or_default();
        let matched_by = trusted
            .iter()
            .find(|t| t.fingerprint == fp)
            .map(|t| t.label.clone());
        infos.push(SignatureInfo {
            n: infos.len() + 1,
            signer: sig
                .signer
                .clone()
                .unwrap_or_else(|| "неизвестный подписант".to_string()),
            intact: report.document_intact() && sig.covers_whole_document,
            valid: sig.valid,
            trusted: sig.chain_trusted == Some(true),
            fingerprint: fp.clone(),
            matched_by,
            revoked: revoked.contains(&fp),
        });
    }

    let ok = report.document_intact()
        && !infos.is_empty()
        && infos
            .iter()
            .all(|s| s.intact && s.valid && s.matched_by.is_some() && !s.revoked);

    if let Ok(audit) = openesign_core::audit::Audit::open() {
        let _ = audit.log(
            "verify_pdf",
            &pdf_path.to_string_lossy(),
            "",
            "",
            if ok { "ok" } else { "fail" },
            &format!("signatures={}", infos.len()),
            Some(cfg),
        );
    }

    Ok(PdfCheckResult {
        ok,
        signatures: infos,
    })
}

/// (ByteRange, отпечаток SHA-256 сертификата подписанта) для каждой подписи.
fn signer_fingerprints(pdf_path: &Path) -> Vec<([i64; 4], String)> {
    let doc = match lopdf::Document::load(pdf_path.to_string_lossy().as_ref()) {
        Ok(d) => d,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for obj in doc.objects.values() {
        let dict = match obj {
            lopdf::Object::Dictionary(d) => d,
            _ => continue,
        };
        // Словарь подписи: /ByteRange + /Contents (у меток времени то же).
        let byte_range = match dict.get(b"ByteRange") {
            Ok(lopdf::Object::Array(arr)) => arr
                .iter()
                .filter_map(|o| o.as_i64().ok())
                .collect::<Vec<i64>>(),
            _ => continue,
        };
        if byte_range.len() != 4 {
            continue;
        }
        let contents = match dict.get(b"Contents") {
            Ok(lopdf::Object::String(s, _)) => s.clone(),
            _ => continue,
        };
        let br = [byte_range[0], byte_range[1], byte_range[2], byte_range[3]];
        if let Some(fp) = cms_signer_fingerprint(&contents) {
            out.push((br, fp));
        }
    }
    out
}

/// Разбирает CMS из `/Contents` (DER с хвостовыми нулями-заполнителем)
/// и возвращает отпечаток сертификата, указанного в SignerInfo.sid.
fn cms_signer_fingerprint(contents: &[u8]) -> Option<String> {
    let ci = parse_content_info(contents)?;
    // `Any` держит полный TLV (SEQUENCE …); SignedData::from_der нужен именно он.
    let sd_der = ci.content.to_der().ok()?;
    let sd = SignedData::from_der(&sd_der).ok()?;
    let certs = sd.certificates.as_ref()?;

    let mut candidates: Vec<&x509_cert::Certificate> = Vec::new();
    for choice in certs.0.iter() {
        if let CertificateChoices::Certificate(c) = choice {
            candidates.push(c);
        }
    }
    let first = candidates.first()?;
    let cert_der = first.to_der().ok()?;

    // Если в SignerInfo указан issuer+serial — берём совпавший сертификат.
    if let Some(si) = sd.signer_infos.0.as_slice().first() {
        if let SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer,
            serial_number,
        }) = &si.sid
        {
            for c in &candidates {
                let tbs = &c.tbs_certificate;
                let same_issuer = tbs.issuer.to_der().ok() == issuer.to_der().ok();
                if same_issuer && tbs.serial_number == *serial_number {
                    let der = c.to_der().ok()?;
                    return Some(openesign_core::trust::fingerprint_of_der(&der));
                }
            }
        }
    }
    Some(openesign_core::trust::fingerprint_of_der(&cert_der))
}

/// `/Contents` — DER CMS, дополненный нулями до зарезервированного размера.
fn parse_content_info(contents: &[u8]) -> Option<ContentInfo> {
    if let Ok(ci) = ContentInfo::from_der(contents) {
        return Some(ci);
    }
    let end = contents.iter().rposition(|b| *b != 0)? + 1;
    ContentInfo::from_der(&contents[..end]).ok()
}
