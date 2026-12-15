//! ГОСТ-профиль PKIX и CMS для OpenESign: ГОСТ Р 34.10-2012-256 + Стрибог-256 (УНЭП).
//!
//! Модуль — «клей» между крейтом [`openesign-gost`] (сами примитивы) и структурами
//! `x509-cert` / `spki` / `cms`. Всё, что здесь кодируется, следует **RFC 9215**
//! (профиль PKIX для ГОСТ 2012) и **RFC 9548** (PKCS#8), а не свободному тексту
//! исходного задания:
//!
//! | Объект | Кодировка | Источник |
//! |---|---|---|
//! | SPKI, algorithm | `1.2.643.7.1.1.1.1`, params опущены | RFC 9215 §4.1 |
//! | SPKI, params | `SEQUENCE{ OID 1.2.643.7.1.2.1.1.1 }` (digestParamSet опущен) | RFC 9215 §4.2 |
//! | SPKI, subjectPublicKey | BIT STRING → DER OCTET STRING(64) = `LE(x)‖LE(y)` | RFC 9215 §4.3 |
//! | PKCS#8, version | `v1(0)` на проводе — `publicKey` не пишем | RFC 9548 §5.3 / RFC 5958 |
//! | PKCS#8, privateKey | OCTET STRING, 32 байта `LE(скаляр)`, без внутренней обёртки | RFC 9548 §5.3 |
//! | PKCS#8, шифрование | `EncryptedPrivateKeyInfo`, PBES2: PBKDF2-HMAC-SHA256 + AES-256-CBC | RFC 5958 §2, RFC 8018 §6 |
//! | подпись | OCTET STRING(64) = `BE(s)‖BE(r)` | RFC 9215 §2 |
//! | CMS digest | Стрибог-256 `1.2.643.7.1.1.2.2`, params опущены | RFC 9215 §3 |
//! | CMS signature | `1.2.643.7.1.1.3.2`, params опущены | RFC 9215 §2 |
//!
//! Что **не** делается и почему:
//! * `digestParamSet` в SPKI опущен — для `paramSetA` RFC 9215 §4.2 говорит
//!   SHOULD omit;
//! * расширения SKI/AKI в самоподписанный сертификат не добавляются: по
//!   RFC 5280 они необязательны, а корректный SKI требует SHA-1, которого в
//!   зависимостях `openesign-core` нет (осознанно не тянем лишний хэш ради поля,
//!   которое никем не проверяется в УНЭП-сценарии);
//! * ключ — программный (УНЭП), не УКЭП: см. док [`openesign-gost`];
//!
//! ## Пароль на ГОСТ-ключ
//!
//! `gost_key.der` пишется в двух видах: открытым PKCS#8 (старые установки,
//! ключ без пароля) и зашифрованным `EncryptedPrivateKeyInfo` — PBES2 с
//! PBKDF2-HMAC-SHA256 и AES-256-CBC, столько же итераций, сколько у RSA-пути
//! ([`crate::certgen::KDF_ROUNDS`]). Формат определяет сам файл, поэтому оба
//! вида читаются одной функцией [`parse_pkcs8_file`], а CLI не нужно
//! запоминать, зашифрован ключ или нет.

use std::path::Path;
use std::time::Duration;

use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, DigestAlgorithmIdentifiers, EncapsulatedContentInfo, SignatureValue,
    SignedAttributes, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use const_oid::db::rfc5280::{ID_CE_BASIC_CONSTRAINTS, ID_CE_KEY_USAGE};
use const_oid::db::rfc5911::{ID_DATA, ID_SIGNED_DATA};
use const_oid::ObjectIdentifier;
use der::asn1::{Any, BitString, OctetString, PrintableStringRef, SetOfVec, Utf8StringRef};
use der::flagset::FlagSet;
use der::{Decode, Encode};
use openesign_gost::{
    streebog256, CurveParams, PublicKey, SecretKey, GOST_256_PARAM_SET_A, SIGNATURE_LEN,
};
use spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::attr::Attribute;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::ext::{Extension, Extensions};
use x509_cert::name::{RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use x509_cert::{Certificate, TbsCertificate, Version};

use crate::{CoreError, Result};

/// `id-tc26-gost3410-12-256` — OID открытого/закрытого ключа (RFC 9215 §4.1).
pub const OID_GOST_PUBKEY_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.1.1");
/// `id-tc26-signwithdigest-gost3410-12-256` — OID подписи (RFC 9215 §2).
pub const OID_GOST_SIGN_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.3.2");
/// `id-tc26-gost3411-12-256` — Стрибог-256 (RFC 9215 §3).
pub const OID_STREEBOG_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.2.2");
/// `id-tc26-gost-3410-2012-256-paramSetA` (RFC 9215 §4.2).
pub const OID_PARAM_SET_A: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.2.1.1.1");

/// id-at-commonName (2.5.4.3).
const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
/// id-at-countryName (2.5.4.6) — PrintableString из двух латинских букв.
const OID_COUNTRY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.6");
/// id-at-stateOrProvinceName (2.5.4.8).
const OID_STATE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.8");
/// id-at-localityName (2.5.4.7).
const OID_LOCALITY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.7");
/// id-at-organizationName (2.5.4.10).
const OID_ORGANIZATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
/// id-at-organizationalUnitName (2.5.4.11).
const OID_ORGANIZATIONAL_UNIT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.11");

/// id-contentType (1.2.840.113549.1.9.3).
const OID_CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
/// id-messageDigest (1.2.840.113549.1.9.4).
const OID_MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");

/// Кривая для всех операций модуля (пока поддерживается только `paramSetA`-256).
pub(crate) fn curve() -> &'static CurveParams {
    &GOST_256_PARAM_SET_A
}

fn cert_err<E: std::fmt::Display>(what: &str, e: E) -> CoreError {
    CoreError::Cert(format!("{what}: {e}"))
}

fn sign_err<E: std::fmt::Display>(what: &str, e: E) -> CoreError {
    CoreError::Sign(format!("{what}: {e}"))
}

/// Значение поля DN или `None`, если строка пустая/из пробелов.
fn non_empty(v: &Option<String>) -> Option<&str> {
    v.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// RDN из одного атрибута (`AttributeTypeAndValue` в SET OF).
fn single_rdn(oid: ObjectIdentifier, value: Any) -> Result<RelativeDistinguishedName> {
    let atv = AttributeTypeAndValue { oid, value };
    Ok(RelativeDistinguishedName(
        SetOfVec::try_from(vec![atv]).map_err(|e| cert_err("RDN", e))?,
    ))
}

/// `AlgorithmIdentifier` подписи: параметры **опущены** (RFC 9215 §2).
pub fn alg_gost_sign() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: OID_GOST_SIGN_256,
        parameters: None,
    }
}

/// `AlgorithmIdentifier` Стрибог-256: параметры **опущены** (RFC 9215 §3).
pub fn alg_streebog256() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: OID_STREEBOG_256,
        parameters: None,
    }
}

/// `AlgorithmIdentifier` открытого ключа с параметрами
/// `SEQUENCE{ paramSetA }` (RFC 9215 §4.2).
pub fn alg_gost_pubkey() -> AlgorithmIdentifierOwned {
    let params = AlgorithmIdentifierOwned {
        oid: OID_PARAM_SET_A,
        parameters: None,
    };
    AlgorithmIdentifierOwned {
        oid: OID_GOST_PUBKEY_256,
        parameters: Some(Any::encode_from(&params).expect("DER параметров SPKI всегда кодируется")),
    }
}

/// Проверка, что `AlgorithmIdentifier` — наш профиль ключа (OID + `paramSetA`).
fn check_pubkey_alg(alg: &AlgorithmIdentifierOwned) -> Result<()> {
    if alg.oid != OID_GOST_PUBKEY_256 {
        return Err(cert_err(
            "SPKI",
            format!("ожидался OID ГОСТ 2012-256, получен {}", alg.oid),
        ));
    }
    let params = alg
        .parameters
        .as_ref()
        .ok_or_else(|| cert_err("SPKI", "параметры ключа обязательны (RFC 9215 §4.2)"))?;
    let set = params
        .decode_as::<AlgorithmIdentifierOwned>()
        .map_err(|e| cert_err("SPKI, параметры", e))?;
    if set.oid != OID_PARAM_SET_A {
        return Err(cert_err(
            "SPKI",
            format!("поддерживается только paramSetA, получен {}", set.oid),
        ));
    }
    Ok(())
}

/// SPKI (DER) по профилю RFC 9215 §4.3.
///
/// `subjectPublicKey` = BIT STRING, содержимое которого — DER OCTET STRING(64)
/// из `LE(x)‖LE(y)`.
pub fn spki_der(pk: &PublicKey) -> Result<Vec<u8>> {
    let octets = pk.to_octets_le();
    let inner = OctetString::new(octets.as_slice())
        .map_err(|e| cert_err("SPKI, OCTET STRING", e))?
        .to_der()
        .map_err(|e| cert_err("SPKI, OCTET STRING", e))?;

    let spki = SubjectPublicKeyInfoOwned {
        algorithm: alg_gost_pubkey(),
        subject_public_key: BitString::from_bytes(&inner)
            .map_err(|e| cert_err("SPKI, BIT STRING", e))?,
    };
    spki.to_der().map_err(|e| cert_err("SPKI", e))
}

/// Разбор SPKI (DER) с полной проверкой ключа (на кривой + `q·Q == ∞`).
pub fn parse_spki(der_bytes: &[u8]) -> Result<PublicKey> {
    let spki = SubjectPublicKeyInfoOwned::from_der(der_bytes).map_err(|e| cert_err("SPKI", e))?;
    check_pubkey_alg(&spki.algorithm)?;

    let bits = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| cert_err("SPKI", "в BIT STRING ненулевые неиспользуемые биты"))?;
    let inner = OctetString::from_der(bits).map_err(|e| cert_err("SPKI, OCTET STRING", e))?;
    let raw = inner.as_bytes();
    if raw.len() != 64 {
        return Err(cert_err(
            "SPKI",
            format!("ожидалось 64 байта ключа (LE x‖y), получено {}", raw.len()),
        ));
    }
    let mut octets = [0u8; 64];
    octets.copy_from_slice(raw);
    PublicKey::from_octets_le(&octets, curve()).map_err(|e| cert_err("SPKI, ключ", e))
}

/// PKCS#8 `OneAsymmetricKey` (DER): version `v1(0)`, `privateKey` = 32 байта
/// `LE(скаляр)` без внутренней обёртки (RFC 9548 §5.3).
pub fn pkcs8_der(sk: &SecretKey) -> Result<Vec<u8>> {
    let alg = alg_gost_pubkey();
    let alg_der = alg.to_der().map_err(|e| cert_err("PKCS#8, алгоритм", e))?;
    let alg_ref = spki::AlgorithmIdentifierRef::from_der(&alg_der)
        .map_err(|e| cert_err("PKCS#8, алгоритм", e))?;

    let scalar = sk.to_le_bytes();
    let pki = pkcs8::PrivateKeyInfo::new(alg_ref, &scalar);
    // Проверка инварианта: version на проводе — 0 (это и есть v1 из RFC 5958).
    debug_assert_eq!(pki.version(), pkcs8::Version::V1);
    pki.to_der().map_err(|e| cert_err("PKCS#8", e))
}

/// Разбор PKCS#8 (DER) — 32-байтовый LE-скаляр.
pub fn parse_pkcs8(der_bytes: &[u8]) -> Result<SecretKey> {
    let pki = pkcs8::PrivateKeyInfo::from_der(der_bytes).map_err(|e| cert_err("PKCS#8", e))?;

    if pki.algorithm.oid != OID_GOST_PUBKEY_256 {
        return Err(cert_err(
            "PKCS#8",
            format!("ожидался OID ГОСТ 2012-256, получен {}", pki.algorithm.oid),
        ));
    }
    // Параметры обязаны указывать на paramSetA; сравниваем DER-содержимое.
    let want = Any::encode_from(&AlgorithmIdentifierOwned {
        oid: OID_PARAM_SET_A,
        parameters: None,
    })
    .map_err(|e| cert_err("PKCS#8, параметры", e))?;
    match pki.algorithm.parameters {
        Some(got) => {
            let got_der = got.to_der().map_err(|e| cert_err("PKCS#8, параметры", e))?;
            let want_der = want
                .to_der()
                .map_err(|e| cert_err("PKCS#8, параметры", e))?;
            if got_der != want_der {
                return Err(cert_err("PKCS#8", "параметры ключа не paramSetA"));
            }
        }
        None => return Err(cert_err("PKCS#8", "параметры ключа отсутствуют")),
    }

    if pki.private_key.len() != 32 {
        return Err(cert_err(
            "PKCS#8",
            format!(
                "ожидалось 32 байта LE-скаляра, получено {}",
                pki.private_key.len()
            ),
        ));
    }
    let mut le = [0u8; 32];
    le.copy_from_slice(pki.private_key);
    SecretKey::from_le_bytes(&le, curve()).map_err(|e| cert_err("PKCS#8, ключ", e))
}

/// Параметры самоподписанного сертификата.
///
/// Набор полей DN — тот же, что в RSA-пути (`certgen`): владелец ГОСТ-сертификата
/// не должен оказываться «безымянной организацией» только потому, что выбран
/// другой алгоритм.
pub struct SelfSignedParams {
    /// Common Name (латиницей или по-русски — в UTF8String). Обязателен.
    pub common_name: String,
    /// Срок действия, дней.
    pub days: i64,
    /// Серийный номер (big-endian, ≤20 байт). `None` — случайный.
    pub serial: Option<Vec<u8>>,
    /// Страна (C): ровно две латинские буквы, кодируется PrintableString
    /// (RFC 5280 §4.1.2.4).
    pub country: Option<String>,
    /// Регион/область (ST), UTF8String.
    pub region: Option<String>,
    /// Город (L), UTF8String.
    pub city: Option<String>,
    /// Организация (O), UTF8String.
    pub organization: Option<String>,
    /// Подразделение (OU), UTF8String.
    pub unit: Option<String>,
}

impl SelfSignedParams {
    pub fn new(common_name: impl Into<String>, days: i64) -> Self {
        Self {
            common_name: common_name.into(),
            days,
            serial: None,
            country: None,
            region: None,
            city: None,
            organization: None,
            unit: None,
        }
    }
}

/// Самоподписанный сертификат по ГОСТ-профилю (DER).
///
/// Подпись: `BE(s)‖BE(r)` в BIT STRING (RFC 9215 §2), `signatureAlgorithm`
/// без параметров.
pub fn self_signed_cert(
    sk: &SecretKey,
    pk: &PublicKey,
    params: &SelfSignedParams,
) -> Result<Vec<u8>> {
    // DN собираем структурно, а не разбором RFC 4514-строки: так CN с запятыми,
    // пробелами и кириллицей кодируется корректно (UTF8String), без разыменования
    // правил экранирования.
    //
    // Пустой CN недопустим: раньше он молча превращался в `CN=` с пустым
    // значением — сертификат с «пустым именем владельца», который потом никто
    // не может опознать (и который RSA-путь, в отличие от ГОСТ, просто не
    // добавлял в DN). Ошибка громкая: подставить сюда нечего, кроме мусора.
    if params.common_name.trim().is_empty() {
        return Err(cert_err(
            "CN",
            "пустое имя владельца: задайте common_name в config.json",
        ));
    }

    // Порядок RDN — как в RSA-пути: C, ST, L, O, OU, CN. Каждое значение —
    // отдельный RDN (одноатрибутный), как принято в сертификатах.
    let mut rdns: Vec<RelativeDistinguishedName> = Vec::new();

    if let Some(country) = non_empty(&params.country) {
        // RFC 5280 §4.1.2.4: C — PrintableString ровно из двух латинских букв.
        if country.chars().count() != 2 || !country.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(cert_err(
                "C",
                format!(
                    "<<{country}>>: страна кодируется двумя латинскими буквами (RFC 5280 §4.1.2.4)"
                ),
            ));
        }
        let value = PrintableStringRef::new(country).map_err(|e| cert_err("C", e))?;
        rdns.push(single_rdn(
            OID_COUNTRY,
            Any::encode_from(&value).map_err(|e| cert_err("C", e))?,
        )?);
    }
    for (oid, value) in [
        (OID_STATE, non_empty(&params.region)),
        (OID_LOCALITY, non_empty(&params.city)),
        (OID_ORGANIZATION, non_empty(&params.organization)),
        (OID_ORGANIZATIONAL_UNIT, non_empty(&params.unit)),
        (OID_COMMON_NAME, Some(params.common_name.as_str())),
    ] {
        let Some(text) = value else { continue };
        let utf8 = Utf8StringRef::new(text).map_err(|e| cert_err("DN", e))?;
        rdns.push(single_rdn(
            oid,
            Any::encode_from(&utf8).map_err(|e| cert_err("DN", e))?,
        )?);
    }
    let subject = RdnSequence(rdns);

    let serial = match &params.serial {
        Some(bytes) => SerialNumber::new(bytes).map_err(|e| cert_err("серийный номер", e))?,
        None => {
            let mut rng_bytes = [0u8; 8];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut rng_bytes);
            // Положительное число: сбрасываем старший бит.
            rng_bytes[0] &= 0x7f;
            SerialNumber::new(&rng_bytes).map_err(|e| cert_err("серийный номер", e))?
        }
    };

    let validity = Validity::from_now(Duration::from_secs((params.days.max(1) as u64) * 86_400))
        .map_err(|e| cert_err("срок действия", e))?;

    let spki =
        SubjectPublicKeyInfoOwned::from_der(&spki_der(pk)?).map_err(|e| cert_err("SPKI", e))?;

    // BasicConstraints: CA:FALSE (не УЦ), KeyUsage: digitalSignature+contentCommitment.
    let bc = BasicConstraints {
        ca: false,
        path_len_constraint: None,
    };
    let ku = KeyUsage(
        FlagSet::<KeyUsages>::default() | KeyUsages::DigitalSignature | KeyUsages::NonRepudiation,
    );

    // `Extensions` в x509-cert — это просто `Vec<Extension>`, поэтому конструируем
    // напрямую (никакого Result здесь нет).
    let exts: Extensions = vec![
        Extension {
            extn_id: ID_CE_BASIC_CONSTRAINTS,
            critical: true,
            extn_value: OctetString::new(bc.to_der().map_err(|e| cert_err("BasicConstraints", e))?)
                .map_err(|e| cert_err("BasicConstraints", e))?,
        },
        Extension {
            extn_id: ID_CE_KEY_USAGE,
            critical: true,
            extn_value: OctetString::new(ku.to_der().map_err(|e| cert_err("KeyUsage", e))?)
                .map_err(|e| cert_err("KeyUsage", e))?,
        },
    ];

    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: serial,
        signature: alg_gost_sign(),
        issuer: subject.clone(),
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(exts),
    };

    let tbs_der = tbs.to_der().map_err(|e| cert_err("TBSCertificate", e))?;
    let digest = streebog256(&tbs_der);
    let signature = openesign_gost::sign(&digest, sk, curve(), &mut rand::thread_rng());

    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg_gost_sign(),
        signature: BitString::from_bytes(&signature).map_err(|e| cert_err("подпись", e))?,
    };
    cert.to_der().map_err(|e| cert_err("сертификат", e))
}

/// Проверка самоподписанного сертификата: подпись сходится со своим же ключом.
pub fn verify_self_signed(cert_der: &[u8]) -> Result<bool> {
    let cert = Certificate::from_der(cert_der).map_err(|e| cert_err("сертификат", e))?;
    let pk = parse_spki(
        &cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| cert_err("SPKI", e))?,
    )?;

    let sig_bytes = cert
        .signature
        .as_bytes()
        .ok_or_else(|| cert_err("сертификат", "в подписи ненулевые неиспользуемые биты"))?;
    if sig_bytes.len() != SIGNATURE_LEN {
        return Err(cert_err("сертификат", "неверная длина подписи"));
    }
    let mut sig = [0u8; SIGNATURE_LEN];
    sig.copy_from_slice(sig_bytes);

    let tbs_der = cert
        .tbs_certificate
        .to_der()
        .map_err(|e| cert_err("TBSCertificate", e))?;
    let digest = streebog256(&tbs_der);
    Ok(openesign_gost::verify(&digest, &pk, &sig, curve()))
}

/// Ключ-пары «сертификат + закрытый ключ» в памяти (для CLI/GUI).
pub struct GostIdentity {
    pub secret: SecretKey,
    pub public: PublicKey,
    pub cert_der: Vec<u8>,
}

/// Сгенерировать ключ и самоподписанный сертификат.
pub fn generate_identity(params: &SelfSignedParams) -> Result<GostIdentity> {
    let mut rng = rand::thread_rng();
    let secret = SecretKey::generate(curve(), &mut rng);
    let public = secret.public_key(curve());
    let cert_der = self_signed_cert(&secret, &public, params)?;
    Ok(GostIdentity {
        secret,
        public,
        cert_der,
    })
}

// ---------------------------------------------------------------------------
// Зашифрованный PKCS#8 (пароль на ключ)
// ---------------------------------------------------------------------------

/// Итерации PBKDF2 для ГОСТ-ключа — те же, что у RSA-пути.
pub const KEY_KDF_ROUNDS: u32 = crate::certgen::KDF_ROUNDS;

/// Длина соли PBKDF2 и IV AES-CBC (по 128 бит — размер блока AES).
const SALT_LEN: usize = 16;

/// Зашифровать PKCS#8 паролем: `EncryptedPrivateKeyInfo` с PBES2
/// (PBKDF2-HMAC-SHA256 + AES-256-CBC), как у `cert.pfx` в RSA-пути.
pub fn encrypt_pkcs8(plain_der: &[u8], password: &str) -> Result<Vec<u8>> {
    use rand::RngCore;

    let pki = pkcs8::PrivateKeyInfo::from_der(plain_der).map_err(|e| cert_err("PKCS#8", e))?;

    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut iv);

    let params = pkcs5::pbes2::Parameters::pbkdf2_sha256_aes256cbc(KEY_KDF_ROUNDS, &salt, &iv)
        .map_err(|e| cert_err("PBES2", e))?;
    let doc = pki
        .encrypt_with_params(params, password)
        .map_err(|e| cert_err("шифрование ключа", e))?;
    Ok(doc.as_bytes().to_vec())
}

/// Зашифрован ли файл ключа (`EncryptedPrivateKeyInfo`)?
///
/// Открытый `PrivateKeyInfo` и `EncryptedPrivateKeyInfo` различаются первым
/// элементом SEQUENCE: там `INTEGER` (version) либо `SEQUENCE` (алгоритм
/// шифрования), так что разбор однозначен.
pub fn is_encrypted_pkcs8(bytes: &[u8]) -> bool {
    pkcs8::EncryptedPrivateKeyInfo::from_der(bytes).is_ok()
}

/// Расшифровать PKCS#8; неверный пароль — [`CoreError::BadPassword`].
pub fn decrypt_pkcs8(enc_der: &[u8], password: &str) -> Result<Vec<u8>> {
    let enc = pkcs8::EncryptedPrivateKeyInfo::from_der(enc_der)
        .map_err(|e| cert_err("зашифрованный PKCS#8", e))?;
    // `decrypt` возвращает `SecretDocument`, который зануляется при дропе.
    let doc = enc.decrypt(password).map_err(|_| CoreError::BadPassword)?;
    Ok(doc.as_bytes().to_vec())
}

/// Разобрать файл ключа в любом из двух видов: открытый или зашифрованный.
///
/// Для зашифрованного нужен пароль; если его нет — явная ошибка, а не «ключ
/// не читается»: пользователю важно понимать, что дело в пароле.
pub fn parse_pkcs8_file(bytes: &[u8], password: Option<&str>) -> Result<SecretKey> {
    if !is_encrypted_pkcs8(bytes) {
        return parse_pkcs8(bytes);
    }
    let pw = password.filter(|p| !p.is_empty()).ok_or_else(|| {
        CoreError::Sign(
            "ключ зашифрован паролем: задайте OPENESIGN_KEY_PASSWORD или введите пароль"
                .to_string(),
        )
    })?;
    let plain = decrypt_pkcs8(bytes, pw)?;
    parse_pkcs8(&plain)
}

/// Записать закрытый ключ: на Unix — права 0600 (каталог может быть общим).
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    Ok(())
}

/// PEM-обёртка сертификата — то же, что RSA-путь кладёт в `cert/cert.pem`.
///
/// Проверка (`openesign_pdf::check_pdf` → `trust::trusted_certificates`) считает
/// `cert/cert.pem` корнем доверия для собственных подписей. Без неё ГОСТ-ключ
/// выглядит «недоверенным» при проверке собственного же PDF, поэтому PEM
/// пишется рядом с DER.
pub fn cert_pem(cert_der: &[u8]) -> String {
    pem::encode(&pem::Pem::new("CERTIFICATE", cert_der.to_vec()))
}

/// Записать ключ (PKCS#8 DER), сертификат (X.509 DER) и его PEM в каталог.
///
/// Имена фиксированы: `gost_key.der`, `gost_cert.der` и `cert.pem`. Ключ — только
/// DER: PEM для закрытого ГОСТ-ключа в проекте не используется. PEM сертификата
/// нужен, чтобы проверка видела свой сертификат корнем доверия — так же устроен
/// путь RSA (`certgen::generate_certificate` → `cert.pem`).
///
/// `password` — как в RSA-пути: `Some(непустой)` → ключ пишется зашифрованным
/// (`EncryptedPrivateKeyInfo`), `None`/пустой → открытым PKCS#8. На Unix файл
/// ключа в обоих случаях создаётся с правами 0600.
pub fn save_identity_with_password(
    dir: &std::path::Path,
    id: &GostIdentity,
    password: Option<&str>,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    std::fs::create_dir_all(dir)?;
    let key_path = dir.join("gost_key.der");
    let cert_path = dir.join("gost_cert.der");

    let plain = pkcs8_der(&id.secret)?;
    let key_der = match password.filter(|p| !p.is_empty()) {
        Some(pw) => encrypt_pkcs8(&plain, pw)?,
        None => plain,
    };
    write_private(&key_path, &key_der)?;
    std::fs::write(&cert_path, &id.cert_der)?;
    std::fs::write(dir.join("cert.pem"), cert_pem(&id.cert_der))?;
    Ok((key_path, cert_path))
}

/// То же без пароля: открытый PKCS#8 (совместимость и тесты).
pub fn save_identity(
    dir: &std::path::Path,
    id: &GostIdentity,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    save_identity_with_password(dir, id, None)
}

/// ГОСТ-ключ, пригодный для «внешнего подписанта» PDF.
///
/// PDF-библиотека сама собирает CMS `SignedAttributes`; ей нужно только
/// подписать их DER. Этот тип держит сертификат (для встраивания в CMS) и
/// закрытый ключ в памяти и даёт ровно две вещи: DER сертификатов и подпись
/// по DER атрибутов — формат `BE(s)‖BE(r)` (RFC 9215 §2).
pub struct GostSigner {
    cert_ders: Vec<Vec<u8>>,
    secret: SecretKey,
}

impl core::fmt::Debug for GostSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GostSigner(<ключ скрыт>)")
    }
}

impl GostSigner {
    /// Из уже разобранного ключа и DER сертификата.
    pub fn new(secret: SecretKey, cert_der: Vec<u8>) -> Self {
        Self {
            cert_ders: vec![cert_der],
            secret,
        }
    }

    /// Из файлов: ключ — PKCS#8 DER (открытый или зашифрованный), сертификат — X.509 DER.
    pub fn from_files(key_path: &Path, cert_path: &Path, password: Option<&str>) -> Result<Self> {
        let key_der = std::fs::read(key_path)?;
        let cert_der = std::fs::read(cert_path)?;
        let secret = parse_pkcs8_file(&key_der, password)?;
        // Сертификат обязан разбираться и содержать наш профиль ключа.
        let pk = cert_public_key(&cert_der)?;
        if pk.to_octets_le() != secret.public_key(curve()).to_octets_le() {
            return Err(CoreError::Sign(
                "сертификат не соответствует закрытому ключу".to_string(),
            ));
        }
        Ok(Self {
            cert_ders: vec![cert_der],
            secret,
        })
    }

    /// Из каталога, куда пишет `openesign generate --algo gost2012-256`
    /// (`gost_key.der` + `gost_cert.der`). `password` — если ключ зашифрован.
    pub fn from_cert_dir(dir: &Path, password: Option<&str>) -> Result<Self> {
        Self::from_files(
            &dir.join("gost_key.der"),
            &dir.join("gost_cert.der"),
            password,
        )
    }

    /// DER-цепочка: лист первым.
    pub fn certificate_ders(&self) -> &[Vec<u8>] {
        &self.cert_ders
    }

    /// Подпись по DER signed-атрибутов: `BE(s)‖BE(r)`, 64 байта.
    pub fn sign_attrs(&self, attrs_der: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.sign_data(attrs_der)
    }

    /// Подпись по данным: Стрибог-256 + ГОСТ Р 34.10-2012, `BE(s)‖BE(r)`.
    /// Для отсоединённой подписи (`.sig`) — «сырые» данные файла.
    pub fn sign_data(&self, data: &[u8]) -> [u8; SIGNATURE_LEN] {
        let digest = streebog256(data);
        openesign_gost::sign(&digest, &self.secret, curve(), &mut rand::thread_rng())
    }

    /// Отсоединённый CMS (`.sig`, DER) этим ключом — со signed-атрибутами.
    pub fn detached_cms(&self, data: &[u8]) -> Result<Vec<u8>> {
        let cert = self
            .cert_ders
            .first()
            .ok_or_else(|| sign_err("подпись", "нет сертификата"))?;
        sign_detached_cms(data, &self.secret, cert)
    }

    /// Открытый ключ.
    pub fn public_key(&self) -> PublicKey {
        self.secret.public_key(curve())
    }
}

/// Открытый ключ из X.509-сертификата (SPKI по RFC 9215).
/// Проверить ГОСТ-подпись (64 байта, `BE(s)‖BE(r)`) по DER сообщения и SPKI.
///
/// Нужна там, где сертификат уже разобран снаружи (`openesign-core::cms`): дайджест
/// считается Стрибогом-256 по переданному DER, ключ берётся из SPKI.
pub fn verify_spki_signature(spki_der: &[u8], msg: &[u8], signature: &[u8]) -> Result<bool> {
    let pk = parse_spki(spki_der)?;
    if signature.len() != SIGNATURE_LEN {
        return Err(sign_err(
            "подпись",
            format!(
                "ГОСТ-подпись должна быть 64 байта, получено {}",
                signature.len()
            ),
        ));
    }
    let mut sig = [0u8; SIGNATURE_LEN];
    sig.copy_from_slice(signature);
    let digest = streebog256(msg);
    Ok(openesign_gost::verify(&digest, &pk, &sig, curve()))
}

pub fn cert_public_key(cert_der: &[u8]) -> Result<PublicKey> {
    let cert = Certificate::from_der(cert_der).map_err(|e| cert_err("сертификат", e))?;
    parse_spki(
        &cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| cert_err("SPKI", e))?,
    )
}

/// Собрать signed-атрибуты CMS: `contentType` + `messageDigest` (RFC 5652 §5.3).
pub(crate) fn build_signed_attrs(digest: &[u8; 32]) -> Result<SignedAttributes> {
    let content_type = Attribute {
        oid: OID_CONTENT_TYPE,
        values: SetOfVec::try_from(vec![
            Any::encode_from(&ID_DATA).map_err(|e| sign_err("contentType", e))?
        ])
        .map_err(|e| sign_err("contentType", e))?,
    };
    let message_digest = Attribute {
        oid: OID_MESSAGE_DIGEST,
        values: SetOfVec::try_from(vec![Any::encode_from(
            &OctetString::new(digest.as_slice()).map_err(|e| sign_err("messageDigest", e))?,
        )
        .map_err(|e| sign_err("messageDigest", e))?])
        .map_err(|e| sign_err("messageDigest", e))?,
    };
    SetOfVec::try_from(vec![content_type, message_digest])
        .map_err(|e| sign_err("signed-атрибуты", e))
}

/// Отсоединённая CMS `SignedData` со signed-атрибутами для ГОСТ-ключа.
///
/// Подписывается DER-кодировка `SignedAttributes` (тег SET OF), а не
/// контекстный `[0]` — так требует RFC 5652 §5.4.
pub fn sign_detached_cms(data: &[u8], sk: &SecretKey, cert_der: &[u8]) -> Result<Vec<u8>> {
    let cert = Certificate::from_der(cert_der).map_err(|e| sign_err("сертификат", e))?;

    let content_digest = streebog256(data);
    let attrs = build_signed_attrs(&content_digest)?;
    let attrs_der = attrs.to_der().map_err(|e| sign_err("signed-атрибуты", e))?;

    // Подпись — по дайджесту самих атрибутов (RFC 5652 §5.4).
    let attrs_digest = streebog256(&attrs_der);
    let signature = openesign_gost::sign(&attrs_digest, sk, curve(), &mut rand::thread_rng());

    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid,
        digest_alg: alg_streebog256(),
        signed_attrs: Some(attrs),
        signature_algorithm: alg_gost_sign(),
        signature: SignatureValue::new(signature.to_vec())
            .map_err(|e| sign_err("signature value", e))?,
        unsigned_attrs: None,
    };

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![alg_streebog256()])
            .map_err(|e| sign_err("digest algorithms", e))?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: None, // отсоединённая подпись
        },
        certificates: Some(
            CertificateSet::try_from(vec![CertificateChoices::Certificate(cert)])
                .map_err(|e| sign_err("certificates", e))?,
        ),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![signer_info])
            .map_err(|e| sign_err("signer infos", e))?,
    };

    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).map_err(|e| sign_err("signed data", e))?,
    };
    content_info
        .to_der()
        .map_err(|e| sign_err("content info", e))
}

/// Проверить отсоединённую CMS-подпись ГОСТ.
///
/// Проверяется: наличие signed-атрибутов, `messageDigest` = Стрибог-256(данные),
/// подпись по DER атрибутов ключом из встроенного сертификата.
/// Доверие к самому сертификату (цепочка/CRL/OCSP) — отдельный слой.
pub fn verify_detached_cms(data: &[u8], cms_der: &[u8]) -> Result<bool> {
    let content_info = ContentInfo::from_der(cms_der).map_err(|e| sign_err("PKCS#7", e))?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(sign_err("PKCS#7", "это не signed_data"));
    }
    let signed_data_der = content_info
        .content
        .to_der()
        .map_err(|e| sign_err("signed_data", e))?;
    let signed_data =
        SignedData::from_der(&signed_data_der).map_err(|e| sign_err("signed_data", e))?;

    let certs = signed_data
        .certificates
        .as_ref()
        .ok_or_else(|| sign_err("подпись", "в подписи нет сертификата"))?;
    let signer = signed_data
        .signer_infos
        .0
        .as_slice()
        .first()
        .ok_or_else(|| sign_err("подпись", "в подписи нет подписанта"))?;

    // ГОСТ-подпись обязана быть со signed-атрибутами.
    if signer.signature_algorithm.oid != OID_GOST_SIGN_256 {
        return Err(sign_err(
            "подпись",
            format!("не ГОСТ-подпись: {}", signer.signature_algorithm.oid),
        ));
    }
    if signer.digest_alg.oid != OID_STREEBOG_256 {
        return Err(sign_err(
            "подпись",
            format!("не Стрибог-256: {}", signer.digest_alg.oid),
        ));
    }

    // Сертификат подписанта — по issuer+serial.
    let signer_cert = match &signer.sid {
        SignerIdentifier::IssuerAndSerialNumber(sid) => certs.0.iter().find_map(|ch| match ch {
            CertificateChoices::Certificate(c)
                if c.tbs_certificate.issuer == sid.issuer
                    && c.tbs_certificate.serial_number == sid.serial_number =>
            {
                Some(c.clone())
            }
            _ => None,
        }),
        _ => None,
    }
    .or_else(|| {
        certs.0.iter().find_map(|ch| match ch {
            CertificateChoices::Certificate(c) => Some(c.clone()),
            _ => None,
        })
    })
    .ok_or_else(|| sign_err("подпись", "сертификат подписанта не найден"))?;

    let pk = parse_spki(
        &signer_cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| sign_err("SPKI", e))?,
    )?;

    // messageDigest обязан совпасть с хэшем данных.
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| sign_err("подпись", "нет signed-атрибутов"))?;
    let expected = streebog256(data);

    let mut digest_ok = false;
    for attr in attrs.iter().filter(|a| a.oid == OID_MESSAGE_DIGEST) {
        for value in attr.values.iter() {
            if let Ok(os) = value.decode_as::<OctetString>() {
                digest_ok |= os.as_bytes() == expected.as_slice();
            }
        }
    }
    if !digest_ok {
        return Ok(false);
    }

    let attrs_der = attrs.to_der().map_err(|e| sign_err("signed-атрибуты", e))?;
    let attrs_digest = streebog256(&attrs_der);

    let sig_bytes = signer.signature.as_bytes();
    if sig_bytes.len() != SIGNATURE_LEN {
        return Err(sign_err("подпись", "неверная длина подписи"));
    }
    let mut sig = [0u8; SIGNATURE_LEN];
    sig.copy_from_slice(sig_bytes);

    Ok(openesign_gost::verify(&attrs_digest, &pk, &sig, curve()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openesign_gost::streebog256;

    fn identity(cn: &str) -> GostIdentity {
        let mut params = SelfSignedParams::new(cn, 30);
        params.serial = Some(vec![0x2a, 0x7b, 0x01]);
        generate_identity(&params).expect("идентичность создаётся")
    }

    #[test]
    fn empty_common_name_is_rejected() {
        // Пустой CN не должен проходить: сертификат без имени владельца
        // бесполезен, а `CN=` с пустой строкой — просто мусор в DN.
        for cn in ["", "   ", "\t\n"] {
            let params = SelfSignedParams::new(cn, 30);
            let err = generate_identity(&params)
                .err()
                .unwrap_or_else(|| panic!("CN {cn:?} принят, а не должен"));
            let msg = err.to_string();
            assert!(msg.contains("CN"), "сообщение без указания на CN: {msg}");
            assert!(
                msg.contains("common_name"),
                "сообщение не подсказывает, где задать имя: {msg}"
            );
        }
    }

    #[test]
    fn subject_has_same_fields_as_rsa_path() {
        // DN ГОСТ-сертификата должен содержать те же поля, что и RSA-путь:
        // раньше молча писался только CN, и организация/страна из config.json
        // терялись.
        let mut params = SelfSignedParams::new("Иванов Иван", 30);
        params.country = Some("RU".to_string());
        params.region = Some("Московская область".to_string());
        params.city = Some("Москва".to_string());
        params.organization = Some("ООО Ромашка".to_string());
        params.unit = Some("Отдел ИТ".to_string());

        let cert_der = generate_identity(&params)
            .expect("сертификат создаётся")
            .cert_der;
        let cert = Certificate::from_der(&cert_der).expect("сертификат разбирается");
        let subject = &cert.tbs_certificate.subject.0;

        let pairs: Vec<(String, String)> = subject
            .iter()
            .map(|rdn| {
                let atv = rdn.0.as_slice().first().expect("одноатрибутный RDN");
                let value = atv.value.decode_as::<der::asn1::Any>().expect("Any");
                let text = if let Ok(s) = value.decode_as::<Utf8StringRef<'_>>() {
                    s.as_str().to_string()
                } else {
                    value
                        .decode_as::<PrintableStringRef<'_>>()
                        .expect("C — PrintableString")
                        .as_str()
                        .to_string()
                };
                (atv.oid.to_string(), text)
            })
            .collect();

        // Порядок как в RSA-пути: C, ST, L, O, OU, CN.
        let expected = [
            ("2.5.4.6", "RU"),
            ("2.5.4.8", "Московская область"),
            ("2.5.4.7", "Москва"),
            ("2.5.4.10", "ООО Ромашка"),
            ("2.5.4.11", "Отдел ИТ"),
            ("2.5.4.3", "Иванов Иван"),
        ];
        assert_eq!(
            pairs.len(),
            expected.len(),
            "лишние/недостающие поля DN: {pairs:?}"
        );
        for (got, want) in pairs.iter().zip(expected.iter()) {
            assert_eq!((got.0.as_str(), got.1.as_str()), *want);
        }

        // Подпись сертификата по-прежнему сходится.
        assert!(verify_self_signed(&cert_der).expect("проверка выполняется"));
    }

    #[test]
    fn bad_country_code_is_rejected() {
        // RFC 5280 §4.1.2.4: C — две латинские буквы. «Россия» или «RUS»
        // не должны молча попасть в сертификат.
        for bad in ["Россия", "RUS", "R1"] {
            let mut params = SelfSignedParams::new("Тест", 30);
            params.country = Some(bad.to_string());
            let err = generate_identity(&params).err().expect("ошибка ожидалась");
            assert!(
                err.to_string().contains("C"),
                "сообщение без указания на поле C: {err}"
            );
        }
    }

    #[test]
    fn spki_roundtrip_and_profile() {
        let id = identity("Тест УНЭП");

        let der = spki_der(&id.public).expect("SPKI кодируется");
        let parsed = parse_spki(&der).expect("SPKI разбирается");
        assert_eq!(parsed.to_octets_le(), id.public.to_octets_le());

        // Проверяем именно DER-байты профиля (RFC 9215 §4.2/§4.3).
        let spki = SubjectPublicKeyInfoOwned::from_der(&der).expect("SPKI");
        assert_eq!(spki.algorithm.oid, OID_GOST_PUBKEY_256);
        let params = spki
            .algorithm
            .parameters
            .as_ref()
            .expect("параметры есть")
            .to_der()
            .expect("DER");
        // SEQUENCE { OID 1.2.643.7.1.2.1.1.1 } = 30 0B 06 09 2A 85 03 07 01 02 01 01 01
        assert_eq!(
            params,
            vec![0x30, 0x0b, 0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01, 0x01, 0x01],
            "params SPKI должны быть SEQUENCE{{paramSetA}}"
        );

        // subjectPublicKey = OCTET STRING(64) с LE x‖y.
        let bits = spki.subject_public_key.as_bytes().expect("bits");
        assert_eq!(bits[0], 0x04, "внутри BIT STRING — OCTET STRING");
        assert_eq!(bits[1], 0x40, "длина содержимого OCTET STRING = 64");
        assert_eq!(&bits[2..], id.public.to_octets_le().as_slice());
    }

    #[test]
    fn saved_identity_roundtrip_includes_trust_anchor() {
        let id = identity("ООО Ромашка, УНЭП");
        let dir = std::env::temp_dir().join(format!("ezp-gost-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let (key_path, cert_path) = save_identity(&dir, &id).expect("файлы идентичности");
        assert!(key_path.exists() && cert_path.exists());

        // `cert.pem` — корень доверия для собственных подписей (как у RSA-пути):
        // он обязан разбираться обратно в тот же DER.
        let pem_text = std::fs::read_to_string(dir.join("cert.pem")).expect("cert.pem");
        let ders = crate::trust::pem_to_ders(&pem_text);
        assert_eq!(ders.len(), 1, "в cert.pem ровно один сертификат");
        assert_eq!(ders[0], id.cert_der, "PEM и DER — один и тот же сертификат");

        // Обратное чтение — ровно то, что делает `openesign sign --algo gost2012-256`.
        let signer = GostSigner::from_cert_dir(&dir, None).expect("подписант из файлов");
        assert_eq!(
            signer.certificate_ders(),
            std::slice::from_ref(&id.cert_der)
        );
        assert_eq!(signer.sign_attrs(b"\x31\x00").len(), SIGNATURE_LEN);

        // Ключ и сертификат от разных идентичностей — отказ на входе.
        let other = identity("Чужой");
        std::fs::write(dir.join("gost_cert.der"), &other.cert_der).expect("подмена");
        assert!(
            GostSigner::from_cert_dir(&dir, None).is_err(),
            "чужой сертификат рядом с ключом не должен приниматься"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Соль/IV случайны, поэтому шифрование одного и того же ключа дважды даёт
    /// разные файлы — это проверяем отдельно от самого roundtrip.
    #[test]
    fn encrypted_pkcs8_roundtrip_and_wrong_password() {
        let sk = identity("Тест пароля").secret;
        let plain = pkcs8_der(&sk).expect("PKCS#8");

        assert!(
            !is_encrypted_pkcs8(&plain),
            "открытый PKCS#8 не должен считаться зашифрованным"
        );

        let enc = encrypt_pkcs8(&plain, "Пароль-1").expect("шифрование");
        assert!(
            is_encrypted_pkcs8(&enc),
            "файл должен распознаваться как зашифрованный"
        );
        assert_ne!(enc, plain);

        // Скаляр не должен лежать в файле открытым текстом.
        let scalar = sk.to_le_bytes();
        assert!(
            !enc.windows(scalar.len()).any(|w| w == scalar),
            "LE-скаляр виден в зашифрованном файле"
        );

        // Верный пароль → тот же ключ.
        let back = decrypt_pkcs8(&enc, "Пароль-1").expect("расшифровка");
        assert_eq!(back, plain);
        let restored =
            parse_pkcs8_file(&enc, Some("Пароль-1")).expect("ключ из зашифрованного файла");
        assert_eq!(restored.to_le_bytes(), scalar);

        // Неверный пароль → BadPassword (CLI превращает его в код 4).
        assert!(
            matches!(decrypt_pkcs8(&enc, "Пароль-2"), Err(CoreError::BadPassword)),
            "неверный пароль должен давать BadPassword"
        );

        // Пароля нет вовсе → не «нечитаемый файл», а понятное требование пароля.
        let err = parse_pkcs8_file(&enc, None).expect_err("без пароля ключ не читается");
        assert!(
            matches!(&err, CoreError::Sign(m) if m.contains("зашифрован паролем")),
            "ожидалось сообщение про пароль, получено: {err}"
        );

        // Две шифровки одного ключа различаются (случайные соль и IV).
        let enc2 = encrypt_pkcs8(&plain, "Пароль-1").expect("шифрование");
        assert_ne!(enc, enc2, "соль/IV должны быть случайными");
    }

    #[test]
    fn encrypted_key_on_disk() {
        let id = identity("Тест файла ключа");
        let dir = std::env::temp_dir().join(format!("ezp-gost-enc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);

        let (key_path, _) =
            save_identity_with_password(&dir, &id, Some("секрет")).expect("файлы идентичности");
        let bytes = std::fs::read(&key_path).expect("gost_key.der");
        assert!(
            is_encrypted_pkcs8(&bytes),
            "ключ на диске должен быть зашифрован"
        );

        // Чтение — как у CLI: пароль передаётся из SecretHolder.
        let signer = GostSigner::from_cert_dir(&dir, Some("секрет")).expect("подписант");
        assert_eq!(signer.sign_attrs(b"\x31\x00").len(), SIGNATURE_LEN);

        // Без пароля и с неверным паролем — отказ.
        assert!(
            GostSigner::from_cert_dir(&dir, None).is_err(),
            "без пароля ключ не читается"
        );
        assert!(
            matches!(
                GostSigner::from_cert_dir(&dir, Some("другой")).err(),
                Some(CoreError::BadPassword)
            ),
            "неверный пароль должен давать BadPassword"
        );

        // На Unix файл ключа закрыт от других пользователей.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path)
                .expect("метаданные")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "права на ключ должны быть 0600");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pkcs8_roundtrip_and_profile() {
        let id = identity("Тест УНЭП").secret;
        let der = pkcs8_der(&id).expect("PKCS#8 кодируется");

        // version на проводе = 0 (v1), далее алгоритм и OCTET STRING(32).
        assert_eq!(der[0], 0x30, "SEQUENCE");
        assert_eq!(&der[2..5], &[0x02, 0x01, 0x00], "version = v1(0)");

        let back = parse_pkcs8(&der).expect("PKCS#8 разбирается");
        assert_eq!(
            back.to_le_bytes(),
            id.to_le_bytes(),
            "скаляр LE сохраняется"
        );

        let pki = pkcs8::PrivateKeyInfo::from_der(&der).expect("PKCS#8");
        assert_eq!(pki.private_key.len(), 32, "скаляр 32 байта LE без обёртки");
        assert_eq!(pki.algorithm.oid, OID_GOST_PUBKEY_256);
    }

    #[test]
    fn self_signed_cert_verifies() {
        let id = identity("ООО Ромашка, УНЭП");
        assert!(
            verify_self_signed(&id.cert_der).expect("сертификат разбирается"),
            "самоподпись не сходится"
        );

        let cert = Certificate::from_der(&id.cert_der).expect("сертификат");
        assert_eq!(cert.signature_algorithm.oid, OID_GOST_SIGN_256);
        assert_eq!(
            cert.tbs_certificate.signature.oid, OID_GOST_SIGN_256,
            "внутренний и внешний AlgorithmIdentifier должны совпадать"
        );
        assert_eq!(
            cert.signature.as_bytes().expect("bits").len(),
            SIGNATURE_LEN
        );

        // Порча TBS ломает проверку.
        let mut bad = id.cert_der.clone();
        let pos = bad.len() / 2;
        bad[pos] ^= 0xff;
        // Разбор может не удаться — это тоже приемлемый отказ.
        if let Ok(ok) = verify_self_signed(&bad) {
            assert!(!ok, "испорченный сертификат прошёл проверку");
        }
    }

    #[test]
    fn detached_cms_roundtrip() {
        let id = identity("Тест CMS");
        let data = b"\xd0\x94\xd0\xbe\xd0\xba\xd1\x83\xd0\xbc\xd0\xb5\xd0\xbd\xd1\x82"; // «Документ»

        let cms_der = sign_detached_cms(data, &id.secret, &id.cert_der).expect("CMS строится");
        assert!(
            verify_detached_cms(data, &cms_der).expect("CMS разбирается"),
            "подпись не прошла проверку"
        );

        // Изменённые данные — отказ.
        let mut other = data.to_vec();
        other[0] ^= 1;
        assert!(
            !verify_detached_cms(&other, &cms_der).expect("CMS разбирается"),
            "подпись прошла на чужих данных"
        );

        // Изменённая подпись — отказ.
        let mut tampered = cms_der.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        if let Ok(ok) = verify_detached_cms(data, &tampered) {
            assert!(!ok, "испорченная подпись принята")
        }
    }

    #[test]
    fn cms_has_signed_attributes_and_streebog_oids() {
        let id = identity("Тест атрибутов");
        let data = b"payload";
        let cms_der = sign_detached_cms(data, &id.secret, &id.cert_der).expect("CMS");

        let ci = ContentInfo::from_der(&cms_der).expect("ContentInfo");
        let sd_der = ci.content.to_der().expect("SignedData");
        let sd = SignedData::from_der(&sd_der).expect("SignedData");
        let si = sd.signer_infos.0.as_slice().first().expect("подписант");

        assert!(si.signed_attrs.is_some(), "signed-атрибуты обязательны");
        let attrs = si.signed_attrs.as_ref().expect("attrs");
        assert!(
            attrs.iter().any(|a| a.oid == OID_CONTENT_TYPE),
            "нет contentType"
        );
        assert!(
            attrs.iter().any(|a| a.oid == OID_MESSAGE_DIGEST),
            "нет messageDigest"
        );
        assert_eq!(si.digest_alg.oid, OID_STREEBOG_256);
        assert_eq!(si.signature_algorithm.oid, OID_GOST_SIGN_256);
        assert!(
            si.digest_alg.parameters.is_none(),
            "params Стрибога должны быть опущены"
        );
        assert!(
            si.signature_algorithm.parameters.is_none(),
            "params подписи должны быть опущены"
        );

        // messageDigest = Стрибог-256(данные), а не, скажем, SHA-256.
        let expected = streebog256(data);
        let md = attrs
            .iter()
            .find(|a| a.oid == OID_MESSAGE_DIGEST)
            .and_then(|a| a.values.iter().next().cloned())
            .expect("messageDigest");
        let os = md.decode_as::<OctetString>().expect("OctetString");
        assert_eq!(os.as_bytes(), expected.as_slice());
    }
}
