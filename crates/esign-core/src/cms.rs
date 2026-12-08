//! Отсоединённая подпись CMS/PKCS#7 — порт `sign_file.py`.
//!
//! Python-версия подписывает с `PKCS7Options.NoAttributes`:
//! подпись = RSA-PKCS1v15(SHA-256(данные)), без signed-атрибутов.
//! Rust-версия делает **точно так же** — файлы `.sig` взаимозаменяемы:
//! Python проверяет Rust-подписи и наоборот.
//!
//! Проверка поддерживает оба режима: NoAttributes (Python/Rust) и
//! стандартный CMS с signed-атрибутами (чужие подписи).

use std::path::Path;

use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignedData,
    SignerIdentifier, SignerInfo, SignerInfos, SignatureValue,
};
use const_oid::db::rfc5911::{ID_DATA, ID_SIGNED_DATA};
use const_oid::db::rfc5912::{ID_SHA_256, SHA_256_WITH_RSA_ENCRYPTION};
use const_oid::ObjectIdentifier;
use der::asn1::Any;
use der::{Decode, Encode};
use pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::{SigningKey, VerifyingKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use signature::Signer;
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate as X509Certificate;

use crate::config::Config;
use crate::{CoreError, Result};

/// id-messageDigest (1.2.840.113549.1.9.4) — атрибут CMS с хешем содержимого.
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");

#[derive(Debug, Clone, serde::Serialize)]
pub struct DetachedVerifyResult {
    pub ok: bool,
    pub signer_fingerprint: String,
    pub trusted_label: Option<String>,
}

/// Подписать файл отсоединённой подписью → `<файл>.sig` (DER).
/// Возвращает SHA-256 подписи (верхний регистр).
pub fn sign_detached(cfg: &Config, target: &Path, password: Option<&str>) -> Result<String> {
    let (key_der, cert_der) = crate::certgen::load_pfx(&cfg.pfx_path(), password)?;
    let data = std::fs::read(target)?;

    let sig_der = build_detached_cms(&key_der, &cert_der, &data)?;
    let sig_path = target.with_file_name(format!("{}.sig", target.file_name().unwrap_or_default().to_string_lossy()));
    std::fs::write(&sig_path, &sig_der)?;

    let unique = crate::config::sha256_bytes(&sig_der);
    if let Ok(audit) = crate::audit::Audit::open() {
        let _ = audit.log(
            "sign_file",
            &target.to_string_lossy(),
            &sig_path.to_string_lossy(),
            &unique,
            "ok",
            "",
            Some(cfg),
        );
    }
    Ok(unique)
}

/// Проверить отсоединённую подпись `.sig` для файла.
pub fn verify_detached(cfg: &Config, target: &Path, sig_path: &Path) -> Result<DetachedVerifyResult> {
    let data = std::fs::read(target)?;
    let sig_bytes = std::fs::read(sig_path)?;
    let result = verify_cms_detached(&data, &sig_bytes, cfg)?;

    if let Ok(audit) = crate::audit::Audit::open() {
        let _ = audit.log(
            "verify_file",
            &target.to_string_lossy(),
            "",
            "",
            if result.ok { "ok" } else { "fail" },
            "",
            Some(cfg),
        );
    }
    Ok(result)
}

fn build_detached_cms(key_pkcs8_der: &[u8], cert_der: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    // RSA-ключ из PKCS#8 (как хранится в PKCS#12).
    let rsa_key = RsaPrivateKey::from_pkcs8_der(key_pkcs8_der)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(key_pkcs8_der))
        .map_err(|e| CoreError::Sign(format!("ключ: {e}")))?;
    let signing_key = SigningKey::<Sha256>::new(rsa_key);

    let cert = X509Certificate::from_der(cert_der)
        .map_err(|e| CoreError::Sign(format!("сертификат: {e}")))?;

    // Подпись = RSA-PKCS1v15(DigestInfo(SHA-256(данные))) — NoAttributes,
    // ровно как `PKCS7Options.NoAttributes` в Python (sign_file.py).
    // `sign()` сам хеширует данные SHA-256 и вкладывает DigestInfo.
    let signature = signing_key.sign(data);
    let signature_bytes: Vec<u8> = Box::<[u8]>::from(signature).into();

    let digest_alg = AlgorithmIdentifierOwned {
        oid: ID_SHA_256,
        parameters: None,
    };
    let sig_alg = AlgorithmIdentifierOwned {
        oid: SHA_256_WITH_RSA_ENCRYPTION,
        parameters: None,
    };

    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid,
        digest_alg: digest_alg.clone(),
        signed_attrs: None, // NoAttributes — паритет с Python
        signature_algorithm: sig_alg,
        signature: SignatureValue::new(signature_bytes)
            .map_err(|e| CoreError::Sign(format!("signature value: {e}")))?,
        unsigned_attrs: None,
    };

    let eci = EncapsulatedContentInfo {
        econtent_type: ID_DATA,
        econtent: None, // detached
    };

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![digest_alg])
            .map_err(|e| CoreError::Sign(format!("digest algorithms: {e}")))?,
        encap_content_info: eci,
        certificates: Some(
            CertificateSet::try_from(vec![CertificateChoices::Certificate(cert)])
                .map_err(|e| CoreError::Sign(format!("certificates: {e}")))?,
        ),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![signer_info])
            .map_err(|e| CoreError::Sign(format!("signer infos: {e}")))?,
    };

    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data)
            .map_err(|e| CoreError::Sign(format!("signed data DER: {e}")))?,
    };
    content_info
        .to_der()
        .map_err(|e| CoreError::Sign(format!("content info DER: {e}")))
}

fn verify_cms_detached(data: &[u8], sig_der: &[u8], cfg: &Config) -> Result<DetachedVerifyResult> {
    let content_info = ContentInfo::from_der(sig_der)
        .map_err(|e| CoreError::Sign(format!("не удалось прочитать PKCS#7: {e}")))?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(CoreError::Sign("это не подпись signed_data".to_string()));
    }
    // `Any` хранит полный TLV SignedData (SEQUENCE + содержимое).
    let signed_data = SignedData::from_der(&content_info.content.to_der().map_err(|e| CoreError::Sign(format!("signed_data DER: {e}")))?)
        .map_err(|e| CoreError::Sign(format!("signed_data: {e}")))?;

    let certs = signed_data
        .certificates
        .as_ref()
        .ok_or_else(|| CoreError::Sign("в подписи нет сертификата".to_string()))?;
    let signer_infos = &signed_data.signer_infos.0;
    if signer_infos.is_empty() {
        return Err(CoreError::Sign("в подписи нет подписанта".to_string()));
    }
    let cert_der = match certs.0.iter().next() {
        Some(CertificateChoices::Certificate(c)) => c
            .to_der()
            .map_err(|e| CoreError::Sign(format!("сертификат DER: {e}")))?,
        _ => return Err(CoreError::Sign("в подписи нет X.509 сертификата".to_string())),
    };
    let cert = X509Certificate::from_der(&cert_der)
        .map_err(|e| CoreError::Sign(format!("сертификат: {e}")))?;
    let first = &signer_infos.as_slice()[0];
    let signature = first.signature.as_bytes().to_vec();
    let signed_attrs = first.signed_attrs.clone();

    // Публичный ключ из сертификата.
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| CoreError::Sign(format!("SPKI: {e}")))?;
    let pub_key = RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| CoreError::Sign(format!("публичный ключ: {e}")))?;
    let verifying_key = VerifyingKey::<Sha256>::new(pub_key);

    // Проверка подписи. Два режима:
    //  * NoAttributes (Python/Rust): подпись = RSA(DigestInfo(SHA-256(данные)));
    //  * стандартный CMS: подпись = RSA(DigestInfo(SHA-256(DER(signedAttrs)))),
    //    плюс обязательный контроль messageDigest == SHA-256(данные).
    use signature::Verifier;
    let sig = rsa::pkcs1v15::Signature::try_from(signature.as_slice())
        .map_err(|e| CoreError::Sign(format!("signature: {e}")))?;
    let data_digest = Sha256::digest(data);
    let ok = match signed_attrs {
        None => verifying_key.verify(data, &sig).is_ok(),
        Some(attrs) => {
            let attrs_der = attrs
                .to_der()
                .map_err(|e| CoreError::Sign(format!("signed attrs DER: {e}")))?;
            let md_ok = attrs.iter().any(|a| {
                a.oid == OID_MESSAGE_DIGEST
                    && a.values.iter().any(|v| v.value() == data_digest.as_slice())
            });
            md_ok && verifying_key.verify(&attrs_der, &sig).is_ok()
        }
    };

    let fp = crate::trust::fingerprint_of_der(&cert_der);
    let trusted_label = crate::trust::trusted_certificates(cfg)
        .into_iter()
        .find(|t| t.fingerprint == fp)
        .map(|t| t.label);

    Ok(DetachedVerifyResult {
        ok,
        signer_fingerprint: fp,
        trusted_label,
    })
}
