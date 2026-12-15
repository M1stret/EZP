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
    CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignatureValue,
    SignedAttributes, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use const_oid::db::rfc5911::{ID_DATA, ID_SIGNED_DATA};
use const_oid::db::rfc5912::{
    ECDSA_WITH_SHA_256, ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, ID_SHA_256, ID_SHA_384,
    RSA_ENCRYPTION, SECP_256_R_1, SECP_384_R_1, SHA_256_WITH_RSA_ENCRYPTION,
};
use const_oid::ObjectIdentifier;
use der::asn1::Any;
use der::{Decode, Encode};
use pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs1v15::{SigningKey, VerifyingKey};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256, Sha384};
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

    // RSA-ключ из PKCS#8 (как хранится в PKCS#12).
    let rsa_key = RsaPrivateKey::from_pkcs8_der(&key_der)
        .or_else(|_| RsaPrivateKey::from_pkcs1_der(&key_der))
        .map_err(|e| CoreError::Sign(format!("ключ: {e}")))?;
    let signing_key = SigningKey::<Sha256>::new(rsa_key);
    // Подпись = RSA-PKCS1v15(DigestInfo(SHA-256(данные))) — NoAttributes,
    // ровно как `PKCS7Options.NoAttributes` в Python (sign_file.py).
    let signature = signing_key.sign(&data);
    let signature_bytes: Vec<u8> = Box::<[u8]>::from(signature).into();

    let sig_der = assemble_detached_cms(CmsAssembly {
        digest_alg: alg_sha256(),
        signature_alg: alg_sha256_with_rsa(),
        signature: signature_bytes,
        cert_ders: vec![cert_der],
        signed_attrs: None,
    })?;
    write_sig_and_audit(cfg, target, &sig_der, "")
}

/// Подписать файл отсоединённой подписью ключом на токене (PKCS#11) → `<файл>.sig` (DER).
/// Возвращает SHA-256 подписи (верхний регистр).
///
/// Формат NoAttributes (как `sign_detached`): подпись = Sign(SHA-256/384(данные)).
/// Для RSA токен хеширует сам (CKM_SHA256_RSA_PKCS); для ECDSA — SHA-256/SHA-384.
/// Для ГОСТ-256 — CMS **со** signed-атрибутами (RFC 9215): подпись =
/// Sign(Стрибог-256(DER(signedAttrs))), токен хеширует сам; подпись предварительно
/// проверяется по сертификату (`TokenSession::check_gost_signature`).
pub fn sign_detached_external(
    cfg: &Config,
    target: &Path,
    token: &crate::pkcs11::TokenSession,
) -> Result<String> {
    let data = std::fs::read(target)?;
    let kind = token.key_kind();
    // ГОСТ-путь идёт со signed-атрибутами: их DER подписывается на токене,
    // поэтому атрибуты собираются до вызова `sign_data`.
    let mut signed_attrs: Option<SignedAttributes> = None;
    let (digest_alg, signature_alg, signature) = match kind {
        crate::pkcs11::TokenKeyKind::Rsa => {
            let raw = token.sign_data(&data).map_err(CoreError::Sign)?;
            (alg_sha256(), alg_sha256_with_rsa(), raw)
        }
        crate::pkcs11::TokenKeyKind::EcdsaP256 => {
            let raw = token.sign_data(&data).map_err(CoreError::Sign)?;
            let der = crate::pkcs11::ecdsa_raw_to_der(kind, &raw).map_err(CoreError::Sign)?;
            (
                alg_sha256(),
                AlgorithmIdentifierOwned {
                    oid: ECDSA_WITH_SHA_256,
                    parameters: None,
                },
                der,
            )
        }
        crate::pkcs11::TokenKeyKind::Gost256 => {
            let attrs = crate::gost::build_signed_attrs(&openesign_gost::streebog256(&data))?;
            let attrs_der = attrs
                .to_der()
                .map_err(|e| CoreError::Sign(format!("signed attrs DER: {e}")))?;
            let raw = token.sign_data(&attrs_der).map_err(CoreError::Sign)?;
            signed_attrs = Some(attrs);
            (
                crate::gost::alg_streebog256(),
                crate::gost::alg_gost_sign(),
                raw,
            )
        }
        crate::pkcs11::TokenKeyKind::Gost512 => {
            // Верификатора ГОСТ-512 в проекте ещё нет (следующая итерация) —
            // не отдаём подпись, которую сами не можем проверить.
            return Err(CoreError::Sign(
                "ГОСТ 2012-512 на токене: отсоединённая CMS-подпись пока не поддерживается \
                 (ожидается в следующей итерации; используйте 256-битный ключ)"
                    .to_string(),
            ));
        }
        crate::pkcs11::TokenKeyKind::EcdsaP384 => {
            let raw = token.sign_data(&data).map_err(CoreError::Sign)?;
            let der = crate::pkcs11::ecdsa_raw_to_der(kind, &raw).map_err(CoreError::Sign)?;
            (
                alg_sha384(),
                AlgorithmIdentifierOwned {
                    oid: ECDSA_WITH_SHA_384,
                    parameters: None,
                },
                der,
            )
        }
    };

    let sig_der = assemble_detached_cms(CmsAssembly {
        digest_alg,
        signature_alg,
        signature,
        cert_ders: token.certificate_ders().to_vec(),
        signed_attrs,
    })?;
    let detail = format!(
        "token={} slot={} key={}",
        token.token_label(),
        token.slot_id(),
        kind
    );
    write_sig_and_audit(cfg, target, &sig_der, &detail)
}

/// Подписать файл отсоединённой подписью ГОСТ-ключом (ГОСТ Р 34.10-2012-256 +
/// Стрибог-256) → `<файл>.sig` (DER). Возвращает SHA-256 подписи (верхний регистр).
///
/// Ключ берётся из `cert_dir()` — ровно то, что пишет
/// `openesign generate --algo gost2012-256` (`gost_key.der` + `gost_cert.der`).
/// В отличие от RSA-пути здесь CMS со signed-атрибутами: так подпись совпадает
/// с PDF-путём и проверяется теми же ОИДами (RFC 9215).
pub fn sign_detached_gost(cfg: &Config, target: &Path, password: Option<&str>) -> Result<String> {
    sign_detached_gost_for(cfg, target, password, crate::gost::GostAlg::A256)
}

/// То же для выбранного профиля ГОСТ-ключа (256 или 512 бит).
///
/// Профиль влияет на хэш (Стрибог-256/512), OID подписи и длину подписи
/// (64/128 байт); всё остальное — тот же CMS со signed-атрибутами.
pub fn sign_detached_gost_for(
    cfg: &Config,
    target: &Path,
    password: Option<&str>,
    profile: crate::gost::GostAlg,
) -> Result<String> {
    let signer = crate::gost::GostSigner::from_cert_dir_for(&cfg.cert_dir(), profile, password)?;
    let data = std::fs::read(target)?;
    let sig_der = signer.detached_cms(&data)?;
    write_sig_and_audit(cfg, target, &sig_der, &format!("algo={}", profile.label()))
}

/// Записать `<файл>.sig` и внести запись в журнал; возвращает SHA-256 подписи.
fn write_sig_and_audit(
    cfg: &Config,
    target: &Path,
    sig_der: &[u8],
    detail: &str,
) -> Result<String> {
    let sig_path = target.with_file_name(format!(
        "{}.sig",
        target.file_name().unwrap_or_default().to_string_lossy()
    ));
    std::fs::write(&sig_path, sig_der)?;

    let unique = crate::config::sha256_bytes(sig_der);
    if let Ok(audit) = crate::audit::Audit::open() {
        let _ = audit.log(
            "sign_file",
            &target.to_string_lossy(),
            &sig_path.to_string_lossy(),
            &unique,
            "ok",
            detail,
            Some(cfg),
        );
    }
    Ok(unique)
}

fn alg_sha256() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_SHA_256,
        parameters: None,
    }
}

fn alg_sha384() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_SHA_384,
        parameters: None,
    }
}

fn alg_sha256_with_rsa() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: SHA_256_WITH_RSA_ENCRYPTION,
        parameters: None,
    }
}

/// Параметры для сборки отсоединённого CMS SignedData (NoAttributes).
struct CmsAssembly {
    digest_alg: AlgorithmIdentifierOwned,
    signature_alg: AlgorithmIdentifierOwned,
    signature: Vec<u8>,
    /// Сертификаты, лист первым; первый встраивается как сертификат подписанта.
    cert_ders: Vec<Vec<u8>>,
    /// Подписанные атрибуты (RFC 5652 §5.3). `None` — NoAttributes
    /// (паритет с Python); ГОСТ-путь на токене всегда идёт со атрибутами.
    signed_attrs: Option<SignedAttributes>,
}

fn assemble_detached_cms(a: CmsAssembly) -> Result<Vec<u8>> {
    let cert_der = a
        .cert_ders
        .first()
        .ok_or_else(|| CoreError::Sign("нет сертификата для подписи".to_string()))?;
    let cert = X509Certificate::from_der(cert_der)
        .map_err(|e| CoreError::Sign(format!("сертификат: {e}")))?;

    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid,
        digest_alg: a.digest_alg.clone(),
        signed_attrs: a.signed_attrs, // обычно None — паритет с Python
        signature_algorithm: a.signature_alg,
        signature: SignatureValue::new(a.signature)
            .map_err(|e| CoreError::Sign(format!("signature value: {e}")))?,
        unsigned_attrs: None,
    };

    let cert_choices: Vec<CertificateChoices> = a
        .cert_ders
        .iter()
        .map(|der| {
            X509Certificate::from_der(der)
                .map(CertificateChoices::Certificate)
                .map_err(|e| CoreError::Sign(format!("сертификат: {e}")))
        })
        .collect::<Result<_>>()?;

    let eci = EncapsulatedContentInfo {
        econtent_type: ID_DATA,
        econtent: None, // detached
    };

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![a.digest_alg])
            .map_err(|e| CoreError::Sign(format!("digest algorithms: {e}")))?,
        encap_content_info: eci,
        certificates: Some(
            CertificateSet::try_from(cert_choices)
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

/// Проверить отсоединённую подпись `.sig` для файла.
pub fn verify_detached(
    cfg: &Config,
    target: &Path,
    sig_path: &Path,
) -> Result<DetachedVerifyResult> {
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

fn verify_cms_detached(data: &[u8], sig_der: &[u8], cfg: &Config) -> Result<DetachedVerifyResult> {
    let content_info = ContentInfo::from_der(sig_der)
        .map_err(|e| CoreError::Sign(format!("не удалось прочитать PKCS#7: {e}")))?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(CoreError::Sign("это не подпись signed_data".to_string()));
    }
    // `Any` хранит полный TLV SignedData (SEQUENCE + содержимое).
    let signed_data = SignedData::from_der(
        &content_info
            .content
            .to_der()
            .map_err(|e| CoreError::Sign(format!("signed_data DER: {e}")))?,
    )
    .map_err(|e| CoreError::Sign(format!("signed_data: {e}")))?;

    let certs = signed_data
        .certificates
        .as_ref()
        .ok_or_else(|| CoreError::Sign("в подписи нет сертификата".to_string()))?;
    let signer_infos = &signed_data.signer_infos.0;
    if signer_infos.is_empty() {
        return Err(CoreError::Sign("в подписи нет подписанта".to_string()));
    }
    let first = &signer_infos.as_slice()[0];

    // Ищем сертификат подписанта по Sid (issuer+serial); если не нашли —
    // первый в наборе (поведение как раньше). Так цепочка может быть любой.
    let chosen: Option<X509Certificate> = match &first.sid {
        SignerIdentifier::IssuerAndSerialNumber(sid) => certs.0.iter().find_map(|ch| match ch {
            CertificateChoices::Certificate(c) => {
                if c.tbs_certificate.issuer == sid.issuer
                    && c.tbs_certificate.serial_number == sid.serial_number
                {
                    Some(c.clone())
                } else {
                    None
                }
            }
            _ => None,
        }),
        SignerIdentifier::SubjectKeyIdentifier(_) => None,
    };
    let cert = match chosen {
        Some(c) => c,
        None => match certs.0.iter().next() {
            Some(CertificateChoices::Certificate(c)) => c.clone(),
            _ => {
                return Err(CoreError::Sign(
                    "в подписи нет X.509 сертификата".to_string(),
                ))
            }
        },
    };
    let cert_der = cert
        .to_der()
        .map_err(|e| CoreError::Sign(format!("сертификат DER: {e}")))?;
    let signature = first.signature.as_bytes().to_vec();
    let signed_attrs = first.signed_attrs.clone();

    // Публичный ключ из сертификата (RSA или ECDSA P-256/P-384).
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| CoreError::Sign(format!("SPKI: {e}")))?;
    let digest_oid = first.digest_alg.oid;
    let data_digest: Vec<u8> = match digest_oid {
        ID_SHA_384 => Sha384::digest(data).to_vec(),
        crate::gost::OID_STREEBOG_256 => openesign_gost::streebog256(data).to_vec(),
        crate::gost::OID_STREEBOG_512 => openesign_gost::streebog512(data).to_vec(),
        _ => Sha256::digest(data).to_vec(),
    };

    // Проверка подписи. Два режима:
    //  * NoAttributes (Python/Rust): подпись = Sign(digest(данные));
    //  * стандартный CMS: подпись = Sign(digest(DER(signedAttrs))),
    //    плюс обязательный контроль messageDigest == digest(данные).
    let ok = match signed_attrs.as_ref() {
        None => verify_with_spki(&spki_der, data, &signature, &digest_oid)?,
        Some(attrs) => {
            let attrs_der = attrs
                .to_der()
                .map_err(|e| CoreError::Sign(format!("signed attrs DER: {e}")))?;
            let md_ok = attrs.iter().any(|a| {
                a.oid == OID_MESSAGE_DIGEST
                    && a.values.iter().any(|v| v.value() == data_digest.as_slice())
            });
            md_ok && verify_with_spki(&spki_der, &attrs_der, &signature, &digest_oid)?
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
/// Проверить подпись по субъекту-ключу из сертификата (RSA v1.5 / ECDSA DER).
/// `msg` — данные, которые подписывались (файл, либо DER signedAttrs).
fn verify_with_spki(
    spki_der: &[u8],
    msg: &[u8],
    signature: &[u8],
    digest_oid: &ObjectIdentifier,
) -> Result<bool> {
    use signature::Verifier;
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| CoreError::Sign(format!("SPKI: {e}")))?;
    match spki.algorithm.oid {
        o if o == RSA_ENCRYPTION => {
            let pub_key = RsaPublicKey::from_public_key_der(spki_der)
                .map_err(|e| CoreError::Sign(format!("публичный ключ: {e}")))?;
            let sig = rsa::pkcs1v15::Signature::try_from(signature)
                .map_err(|e| CoreError::Sign(format!("signature: {e}")))?;
            match *digest_oid {
                ID_SHA_384 => Ok(VerifyingKey::<Sha384>::new(pub_key)
                    .verify(msg, &sig)
                    .is_ok()),
                _ => Ok(VerifyingKey::<Sha256>::new(pub_key)
                    .verify(msg, &sig)
                    .is_ok()),
            }
        }
        o if o == ID_EC_PUBLIC_KEY => {
            let params = spki
                .algorithm
                .parameters
                .as_ref()
                .ok_or_else(|| CoreError::Sign("в SPKI отсутствует OID кривой".to_string()))?;
            let curve: ObjectIdentifier = params
                .decode_as()
                .map_err(|e| CoreError::Sign(format!("кривая EC: {e}")))?;
            match curve {
                SECP_256_R_1 => {
                    let vk = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der)
                        .map_err(|e| CoreError::Sign(format!("публичный ключ: {e}")))?;
                    let sig = p256::ecdsa::DerSignature::from_bytes(signature)
                        .map_err(|e| CoreError::Sign(format!("signature: {e}")))?;
                    Ok(vk.verify(msg, &sig).is_ok())
                }
                SECP_384_R_1 => {
                    let vk = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der)
                        .map_err(|e| CoreError::Sign(format!("публичный ключ: {e}")))?;
                    let sig = p384::ecdsa::DerSignature::from_bytes(signature)
                        .map_err(|e| CoreError::Sign(format!("signature: {e}")))?;
                    Ok(vk.verify(msg, &sig).is_ok())
                }
                other => Err(CoreError::Sign(format!(
                    "неподдерживаемая кривая {other} (поддерживаются P-256 и P-384)"
                ))),
            }
        }
        o if o == crate::gost::OID_GOST_PUBKEY_512 => {
            // ГОСТ Р 34.10-2012-512: подпись 128 байт `BE(s)‖BE(r)`, дайджест —
            // Стрибог-512 (RFC 9215 §2). Профиль берётся из OID ключа, поэтому
            // 512-битная подпись не может быть проверена как 256-битная.
            crate::gost::verify_spki_signature_for(
                spki_der,
                msg,
                signature,
                crate::gost::GostAlg::A512,
            )
        }
        o if o == crate::gost::OID_GOST_PUBKEY_256 => {
            // ГОСТ Р 34.10-2012-256: подпись 64 байта `BE(s)‖BE(r)`, дайджест —
            // Стрибог-256 (RFC 9215 §2). digest_oid здесь не нужен: для ГОСТ он
            // всегда один, и его уже проверил `verify_detached_cms`-уровень.
            crate::gost::verify_spki_signature(spki_der, msg, signature)
        }
        other => Err(CoreError::Sign(format!(
            "неподдерживаемый публичный ключ в сертификате: {other}"
        ))),
    }
}
