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
    streebog256, streebog512, CurveParams, PublicKey, SecretKey, GOST_256_PARAM_SET_A,
    GOST_512_PARAM_SET_A,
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

/// `id-tc26-gost3410-12-512` — OID ключа ГОСТ 2012-512 (RFC 9215 §4.1).
pub const OID_GOST_PUBKEY_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.1.2");
/// `id-tc26-signwithdigest-gost3410-12-512` — OID подписи GOST 2012-512 (RFC 9215 §2).
pub const OID_GOST_SIGN_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.3.3");
/// `id-tc26-gost3411-12-512` — Стрибог-512 (RFC 9215 §3).
pub const OID_STREEBOG_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.2.3");
/// `id-tc26-gost-3410-2012-512-paramSetA` (RFC 9215 §4.2).
pub const OID_PARAM_SET_A_512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.643.7.1.2.1.2.1");

/// Профиль ГОСТ-ключа: 2012-256 или 2012-512.
///
/// Один и тот же код обслуживает оба профиля; разница — OID (ключ, подпись,
/// хэш, параметры), длина поля (32/64 байта) и хэш-функция (Стрибог-256/512).
/// Профиль определяется по OID ключа, поэтому «какой ключ в сертификате» не
/// нужно угадывать по длине.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GostAlg {
    /// ГОСТ Р 34.10-2012, 256 бит, `paramSetA`.
    A256,
    /// ГОСТ Р 34.10-2012, 512 бит, `paramSetA`.
    A512,
}

impl GostAlg {
    /// Параметры кривой.
    pub fn curve(self) -> &'static CurveParams {
        match self {
            Self::A256 => &GOST_256_PARAM_SET_A,
            Self::A512 => &GOST_512_PARAM_SET_A,
        }
    }

    /// Длина поля (и половины подписи): 32 байта для 256, 64 для 512.
    pub fn field_len(self) -> usize {
        self.curve().field_len
    }

    /// Длина подписи на проводе: `2 × field_len`.
    pub fn signature_len(self) -> usize {
        2 * self.field_len()
    }

    /// OID открытого/закрытого ключа.
    pub fn key_oid(self) -> ObjectIdentifier {
        match self {
            Self::A256 => OID_GOST_PUBKEY_256,
            Self::A512 => OID_GOST_PUBKEY_512,
        }
    }

    /// OID подписи (`signwithdigest`).
    pub fn sig_oid(self) -> ObjectIdentifier {
        match self {
            Self::A256 => OID_GOST_SIGN_256,
            Self::A512 => OID_GOST_SIGN_512,
        }
    }

    /// OID хэш-функции.
    pub fn digest_oid(self) -> ObjectIdentifier {
        match self {
            Self::A256 => OID_STREEBOG_256,
            Self::A512 => OID_STREEBOG_512,
        }
    }

    /// OID набора параметров (`paramSetA` своей длины).
    pub fn param_oid(self) -> ObjectIdentifier {
        match self {
            Self::A256 => OID_PARAM_SET_A,
            Self::A512 => OID_PARAM_SET_A_512,
        }
    }

    /// Имя для CLI (`--algo`) и сообщений.
    pub fn label(self) -> &'static str {
        match self {
            Self::A256 => "gost2012-256",
            Self::A512 => "gost2012-512",
        }
    }

    /// Разбор имени из `--algo`.
    pub fn from_label(label: &str) -> Option<Self> {
        match label.trim().to_ascii_lowercase().as_str() {
            "gost2012-256" | "gost-256" | "gost256" => Some(Self::A256),
            "gost2012-512" | "gost-512" | "gost512" => Some(Self::A512),
            _ => None,
        }
    }

    /// Профиль по OID ключа (из сертификата или PKCS#8).
    pub fn from_key_oid(oid: ObjectIdentifier) -> Option<Self> {
        match oid {
            o if o == OID_GOST_PUBKEY_256 => Some(Self::A256),
            o if o == OID_GOST_PUBKEY_512 => Some(Self::A512),
            _ => None,
        }
    }

    /// Имя файла закрытого ключа в каталоге сертификатов.
    pub fn key_file(self) -> &'static str {
        match self {
            Self::A256 => "gost_key.der",
            Self::A512 => "gost512_key.der",
        }
    }

    /// Имя файла сертификата в каталоге сертификатов.
    pub fn cert_file(self) -> &'static str {
        match self {
            Self::A256 => "gost_cert.der",
            Self::A512 => "gost512_cert.der",
        }
    }

    /// Хэш данных.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::A256 => streebog256(data).to_vec(),
            Self::A512 => streebog512(data).to_vec(),
        }
    }

    /// Подпись дайджеста: `BE(s)‖BE(r)` длиной `2 × field_len`.
    pub fn sign_digest(self, digest: &[u8], sk: &SecretKey) -> Vec<u8> {
        openesign_gost::sign_slice(digest, sk, self.curve(), &mut rand::thread_rng())
    }

    /// Проверка подписи по дайджесту.
    pub fn verify_digest(self, digest: &[u8], pk: &PublicKey, signature: &[u8]) -> bool {
        signature.len() == self.signature_len()
            && openesign_gost::verify_slice(digest, pk, signature, self.curve())
    }

    /// `AlgorithmIdentifier` подписи: параметры опущены (RFC 9215 §2).
    pub fn alg_sign(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.sig_oid(),
            parameters: None,
        }
    }

    /// `AlgorithmIdentifier` хэш-функции: параметры опущены (RFC 9215 §3).
    pub fn alg_digest(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.digest_oid(),
            parameters: None,
        }
    }

    /// `AlgorithmIdentifier` открытого ключа: `SEQUENCE{ paramSetA }` (RFC 9215 §4.2).
    pub fn alg_pubkey(self) -> AlgorithmIdentifierOwned {
        let params = AlgorithmIdentifierOwned {
            oid: self.param_oid(),
            parameters: None,
        };
        AlgorithmIdentifierOwned {
            oid: self.key_oid(),
            parameters: Some(
                Any::encode_from(&params).expect("DER параметров SPKI всегда кодируется"),
            ),
        }
    }
}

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

/// `AlgorithmIdentifier` подписи ГОСТ 2012-256: параметры **опущены** (RFC 9215 §2).
pub fn alg_gost_sign() -> AlgorithmIdentifierOwned {
    GostAlg::A256.alg_sign()
}

/// `AlgorithmIdentifier` Стрибог-256: параметры **опущены** (RFC 9215 §3).
pub fn alg_streebog256() -> AlgorithmIdentifierOwned {
    GostAlg::A256.alg_digest()
}

/// `AlgorithmIdentifier` открытого ключа ГОСТ 2012-256 с параметрами
/// `SEQUENCE{ paramSetA }` (RFC 9215 §4.2).
pub fn alg_gost_pubkey() -> AlgorithmIdentifierOwned {
    GostAlg::A256.alg_pubkey()
}

/// Проверка, что `AlgorithmIdentifier` — наш профиль ключа (OID + `paramSetA`).
fn check_pubkey_alg(profile: GostAlg, alg: &AlgorithmIdentifierOwned) -> Result<()> {
    if alg.oid != profile.key_oid() {
        return Err(cert_err(
            "SPKI",
            format!(
                "ожидался OID ГОСТ 2012 ({}, {}), получен {}",
                profile.label(),
                profile.key_oid(),
                alg.oid
            ),
        ));
    }
    let params = alg
        .parameters
        .as_ref()
        .ok_or_else(|| cert_err("SPKI", "параметры ключа обязательны (RFC 9215 §4.2)"))?;
    let set = params
        .decode_as::<AlgorithmIdentifierOwned>()
        .map_err(|e| cert_err("SPKI, параметры", e))?;
    if set.oid != profile.param_oid() {
        return Err(cert_err(
            "SPKI",
            format!(
                "поддерживается только paramSetA {} (получен {})",
                profile.param_oid(),
                set.oid
            ),
        ));
    }
    Ok(())
}

/// SPKI (DER) по профилю RFC 9215 §4.3 для указанного профиля ключа.
///
/// `subjectPublicKey` = BIT STRING, содержимое которого — DER OCTET STRING
/// (`2 × field_len` байт) из `LE(x)‖LE(y)`.
pub fn spki_der_for(pk: &PublicKey, profile: GostAlg) -> Result<Vec<u8>> {
    let octets = pk.to_octets_le_vec(profile.curve());
    let want = 2 * profile.field_len();
    if octets.len() != want {
        return Err(cert_err(
            "SPKI, ключ",
            format!(
                "ключ {} байт не соответствует профилю {} (ожидалось {want})",
                octets.len(),
                profile.label()
            ),
        ));
    }
    let inner = OctetString::new(octets.as_slice())
        .map_err(|e| cert_err("SPKI, OCTET STRING", e))?
        .to_der()
        .map_err(|e| cert_err("SPKI, OCTET STRING", e))?;

    let spki = SubjectPublicKeyInfoOwned {
        algorithm: profile.alg_pubkey(),
        subject_public_key: BitString::from_bytes(&inner)
            .map_err(|e| cert_err("SPKI, BIT STRING", e))?,
    };
    spki.to_der().map_err(|e| cert_err("SPKI", e))
}

/// SPKI ГОСТ 2012-256 (DER).
pub fn spki_der(pk: &PublicKey) -> Result<Vec<u8>> {
    spki_der_for(pk, GostAlg::A256)
}

/// Разбор SPKI (DER) с полной проверкой ключа (на кривой + `q·Q == ∞`).
pub fn parse_spki_for(der_bytes: &[u8], profile: GostAlg) -> Result<PublicKey> {
    let spki = SubjectPublicKeyInfoOwned::from_der(der_bytes).map_err(|e| cert_err("SPKI", e))?;
    check_pubkey_alg(profile, &spki.algorithm)?;

    let bits = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| cert_err("SPKI", "в BIT STRING ненулевые неиспользуемые биты"))?;
    let inner = OctetString::from_der(bits).map_err(|e| cert_err("SPKI, OCTET STRING", e))?;
    let raw = inner.as_bytes();
    let want = 2 * profile.field_len();
    if raw.len() != want {
        return Err(cert_err(
            "SPKI",
            format!(
                "ожидалось {want} байт ключа (LE x‖y) для профиля {}, получено {}",
                profile.label(),
                raw.len()
            ),
        ));
    }
    PublicKey::from_octets_slice(raw, profile.curve()).map_err(|e| cert_err("SPKI, ключ", e))
}

/// Разбор SPKI ГОСТ 2012-256 (DER).
pub fn parse_spki(der_bytes: &[u8]) -> Result<PublicKey> {
    parse_spki_for(der_bytes, GostAlg::A256)
}

/// Разбор SPKI любого поддерживаемого профиля: (ключ, профиль).
///
/// Профиль берётся из OID ключа, а не из длины: так 512-битный ключ нельзя
/// случайно прочитать как 256-битный.
pub fn parse_spki_auto(der_bytes: &[u8]) -> Result<(PublicKey, GostAlg)> {
    let spki = SubjectPublicKeyInfoOwned::from_der(der_bytes).map_err(|e| cert_err("SPKI", e))?;
    let profile = GostAlg::from_key_oid(spki.algorithm.oid).ok_or_else(|| {
        cert_err(
            "SPKI",
            format!(
                "неподдерживаемый алгоритм ключа {} (ожидается ГОСТ 2012-256/512)",
                spki.algorithm.oid
            ),
        )
    })?;
    let pk = parse_spki_for(der_bytes, profile)?;
    Ok((pk, profile))
}

/// PKCS#8 `OneAsymmetricKey` (DER): version `v1(0)`, `privateKey` = `field_len`
/// байт `LE(скаляр)` без внутренней обёртки (RFC 9548 §5.3).
pub fn pkcs8_der_for(sk: &SecretKey, profile: GostAlg) -> Result<Vec<u8>> {
    let alg = profile.alg_pubkey();
    let alg_der = alg.to_der().map_err(|e| cert_err("PKCS#8, алгоритм", e))?;
    let alg_ref = spki::AlgorithmIdentifierRef::from_der(&alg_der)
        .map_err(|e| cert_err("PKCS#8, алгоритм", e))?;

    let scalar = sk.to_le_vec();
    let want = profile.field_len();
    if scalar.len() != want {
        return Err(cert_err(
            "PKCS#8, ключ",
            format!(
                "скаляр {} байт не соответствует профилю {} (ожидалось {want})",
                scalar.len(),
                profile.label()
            ),
        ));
    }
    let pki = pkcs8::PrivateKeyInfo::new(alg_ref, &scalar);
    // Проверка инварианта: version на проводе — 0 (это и есть v1 из RFC 5958).
    debug_assert_eq!(pki.version(), pkcs8::Version::V1);
    pki.to_der().map_err(|e| cert_err("PKCS#8", e))
}

/// PKCS#8 ГОСТ 2012-256 (DER).
pub fn pkcs8_der(sk: &SecretKey) -> Result<Vec<u8>> {
    pkcs8_der_for(sk, GostAlg::A256)
}

/// Разбор PKCS#8 (DER) для указанного профиля.
pub fn parse_pkcs8_for(der_bytes: &[u8], profile: GostAlg) -> Result<SecretKey> {
    let pki = pkcs8::PrivateKeyInfo::from_der(der_bytes).map_err(|e| cert_err("PKCS#8", e))?;

    if pki.algorithm.oid != profile.key_oid() {
        return Err(cert_err(
            "PKCS#8",
            format!(
                "ожидался OID ГОСТ 2012 ({}, {}), получен {}",
                profile.label(),
                profile.key_oid(),
                pki.algorithm.oid
            ),
        ));
    }
    // Параметры обязаны указывать на `paramSetA` своего профиля.
    let want = Any::encode_from(&AlgorithmIdentifierOwned {
        oid: profile.param_oid(),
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

    let want_len = profile.field_len();
    if pki.private_key.len() != want_len {
        return Err(cert_err(
            "PKCS#8",
            format!(
                "ожидалось {want_len} байт LE-скаляра, получено {}",
                pki.private_key.len()
            ),
        ));
    }
    SecretKey::from_le_slice(pki.private_key, profile.curve())
        .map_err(|e| cert_err("PKCS#8, ключ", e))
}

/// Разбор PKCS#8 ГОСТ 2012-256 (DER).
pub fn parse_pkcs8(der_bytes: &[u8]) -> Result<SecretKey> {
    parse_pkcs8_for(der_bytes, GostAlg::A256)
}

/// Разбор PKCS#8 любого поддерживаемого профиля: (ключ, профиль).
pub fn parse_pkcs8_auto(der_bytes: &[u8]) -> Result<(SecretKey, GostAlg)> {
    let pki = pkcs8::PrivateKeyInfo::from_der(der_bytes).map_err(|e| cert_err("PKCS#8", e))?;
    let profile = GostAlg::from_key_oid(pki.algorithm.oid).ok_or_else(|| {
        cert_err(
            "PKCS#8",
            format!(
                "неподдерживаемый алгоритм ключа {} (ожидается ГОСТ 2012-256/512)",
                pki.algorithm.oid
            ),
        )
    })?;
    let sk = parse_pkcs8_for(der_bytes, profile)?;
    Ok((sk, profile))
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
    self_signed_cert_for(sk, pk, params, GostAlg::A256)
}

/// То же для выбранного профиля (256 или 512 бит).
///
/// Профиль задаёт OID ключа/подписи/параметров и хэш: Стрибог-256 или
/// Стрибог-512. Формат подписи один и тот же — `BE(s)‖BE(r)` (RFC 9215 §2).
pub fn self_signed_cert_for(
    sk: &SecretKey,
    pk: &PublicKey,
    params: &SelfSignedParams,
    profile: GostAlg,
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

    let spki = SubjectPublicKeyInfoOwned::from_der(&spki_der_for(pk, profile)?)
        .map_err(|e| cert_err("SPKI", e))?;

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
        signature: profile.alg_sign(),
        issuer: subject.clone(),
        validity,
        subject,
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(exts),
    };

    let tbs_der = tbs.to_der().map_err(|e| cert_err("TBSCertificate", e))?;
    let digest = profile.digest(&tbs_der);
    let signature = profile.sign_digest(&digest, sk);
    if signature.len() != profile.signature_len() {
        return Err(cert_err("подпись", "неожиданная длина подписи"));
    }

    let cert = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: profile.alg_sign(),
        signature: BitString::from_bytes(&signature).map_err(|e| cert_err("подпись", e))?,
    };
    cert.to_der().map_err(|e| cert_err("сертификат", e))
}

/// Проверка самоподписанного сертификата ГОСТ 2012-256: подпись сходится со
/// своим же ключом.
pub fn verify_self_signed(cert_der: &[u8]) -> Result<bool> {
    verify_self_signed_for(cert_der, GostAlg::A256)
}

/// Проверка самоподписанного сертификата для указанного профиля.
pub fn verify_self_signed_for(cert_der: &[u8], profile: GostAlg) -> Result<bool> {
    let cert = Certificate::from_der(cert_der).map_err(|e| cert_err("сертификат", e))?;
    // Подпись сертификата должна быть того же профиля, что и ключ: иначе
    // 256-битная подпись под 512-битным ключом прошла бы «по длине».
    if cert.signature_algorithm.oid != profile.sig_oid() {
        return Err(cert_err(
            "сертификат",
            format!(
                "ожидался OID подписи {} ({}), получен {}",
                profile.label(),
                profile.sig_oid(),
                cert.signature_algorithm.oid
            ),
        ));
    }
    let pk = parse_spki_for(
        &cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| cert_err("SPKI", e))?,
        profile,
    )?;

    let sig_bytes = cert
        .signature
        .as_bytes()
        .ok_or_else(|| cert_err("сертификат", "в подписи ненулевые неиспользуемые биты"))?;
    if sig_bytes.len() != profile.signature_len() {
        return Err(cert_err("сертификат", "неверная длина подписи"));
    }

    let tbs_der = cert
        .tbs_certificate
        .to_der()
        .map_err(|e| cert_err("TBSCertificate", e))?;
    let digest = profile.digest(&tbs_der);
    Ok(profile.verify_digest(&digest, &pk, sig_bytes))
}

/// Профиль из сертификата (по OID ключа в SPKI).
pub fn cert_alg(cert_der: &[u8]) -> Result<GostAlg> {
    let cert = Certificate::from_der(cert_der).map_err(|e| cert_err("сертификат", e))?;
    GostAlg::from_key_oid(cert.tbs_certificate.subject_public_key_info.algorithm.oid).ok_or_else(
        || {
            cert_err(
                "сертификат",
                format!(
                    "неподдерживаемый алгоритм ключа {}",
                    cert.tbs_certificate.subject_public_key_info.algorithm.oid
                ),
            )
        },
    )
}

/// Проверка самоподписанного сертификата любого поддерживаемого профиля.
pub fn verify_self_signed_auto(cert_der: &[u8]) -> Result<bool> {
    let profile = cert_alg(cert_der)?;
    verify_self_signed_for(cert_der, profile)
}

/// Ключ-пары «сертификат + закрытый ключ» в памяти (для CLI/GUI).
pub struct GostIdentity {
    pub secret: SecretKey,
    pub public: PublicKey,
    pub cert_der: Vec<u8>,
}

/// Сгенерировать ключ и самоподписанный сертификат ГОСТ 2012-256.
pub fn generate_identity(params: &SelfSignedParams) -> Result<GostIdentity> {
    generate_identity_for(params, GostAlg::A256)
}

/// Сгенерировать ключ и самоподписанный сертификат выбранного профиля.
pub fn generate_identity_for(params: &SelfSignedParams, profile: GostAlg) -> Result<GostIdentity> {
    let mut rng = rand::thread_rng();
    let secret = SecretKey::generate(profile.curve(), &mut rng);
    let public = secret.public_key(profile.curve());
    let cert_der = self_signed_cert_for(&secret, &public, params, profile)?;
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
    parse_pkcs8_file_auto(bytes, password).map(|(sk, _)| sk)
}

/// То же, но с профилем: профиль берётся из OID ключа (256 или 512).
pub fn parse_pkcs8_file_auto(bytes: &[u8], password: Option<&str>) -> Result<(SecretKey, GostAlg)> {
    if !is_encrypted_pkcs8(bytes) {
        return parse_pkcs8_auto(bytes);
    }
    let pw = password.filter(|p| !p.is_empty()).ok_or_else(|| {
        CoreError::Sign(
            "ключ зашифрован паролем: задайте OPENESIGN_KEY_PASSWORD или введите пароль"
                .to_string(),
        )
    })?;
    let plain = decrypt_pkcs8(bytes, pw)?;
    parse_pkcs8_auto(&plain)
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
    save_identity_for(dir, id, GostAlg::A256, password)
}

/// То же для выбранного профиля: у 512-битного ключа свои имена файлов
/// (`gost512_key.der` / `gost512_cert.der`), чтобы 256-битный ключ не был
/// затёрт при генерации 512-битного в том же каталоге.
pub fn save_identity_for(
    dir: &std::path::Path,
    id: &GostIdentity,
    profile: GostAlg,
    password: Option<&str>,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    std::fs::create_dir_all(dir)?;
    let key_path = dir.join(profile.key_file());
    let cert_path = dir.join(profile.cert_file());

    let plain = pkcs8_der_for(&id.secret, profile)?;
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
    profile: GostAlg,
}

impl core::fmt::Debug for GostSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GostSigner(<ключ скрыт>)")
    }
}

impl GostSigner {
    /// Из уже разобранного ключа и DER сертификата (ГОСТ 2012-256).
    pub fn new(secret: SecretKey, cert_der: Vec<u8>) -> Self {
        Self::new_for(secret, cert_der, GostAlg::A256)
    }

    /// То же с явным профилем.
    pub fn new_for(secret: SecretKey, cert_der: Vec<u8>, profile: GostAlg) -> Self {
        Self {
            cert_ders: vec![cert_der],
            secret,
            profile,
        }
    }

    /// Из файлов: ключ — PKCS#8 DER (открытый или зашифрованный), сертификат — X.509 DER.
    ///
    /// Профиль (256 или 512) берётся из самого ключа, а сертификат обязан ему
    /// соответствовать — и по профилю, и по открытому ключу.
    pub fn from_files(key_path: &Path, cert_path: &Path, password: Option<&str>) -> Result<Self> {
        let key_der = std::fs::read(key_path)?;
        let cert_der = std::fs::read(cert_path)?;
        let (secret, profile) = parse_pkcs8_file_auto(&key_der, password)?;
        let cert_profile = cert_alg(&cert_der)?;
        if cert_profile != profile {
            return Err(CoreError::Sign(format!(
                "ключ {} не соответствует сертификату {}",
                profile.label(),
                cert_profile.label()
            )));
        }
        let pk = cert_public_key_for(&cert_der, profile)?;
        if pk.to_octets_le_vec(profile.curve())
            != secret
                .public_key(profile.curve())
                .to_octets_le_vec(profile.curve())
        {
            return Err(CoreError::Sign(
                "сертификат не соответствует закрытому ключу".to_string(),
            ));
        }
        Ok(Self {
            cert_ders: vec![cert_der],
            secret,
            profile,
        })
    }

    /// Из каталога, куда пишет `openesign generate --algo gost2012-…`.
    ///
    /// Сначала пробуем 256-битные файлы, затем 512-битные: в каталоге может
    /// лежать только одна пара, и пользователю не нужно помнить, какая именно.
    pub fn from_cert_dir(dir: &Path, password: Option<&str>) -> Result<Self> {
        let candidates = [GostAlg::A256, GostAlg::A512];
        let mut last: Option<CoreError> = None;
        for profile in candidates {
            let key = dir.join(profile.key_file());
            let cert = dir.join(profile.cert_file());
            if !key.exists() || !cert.exists() {
                continue;
            }
            match Self::from_files(&key, &cert, password) {
                Ok(signer) => return Ok(signer),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            CoreError::NotFound(format!(
                "в {} нет ГОСТ-ключа (ожидались {} + {} или {} + {})",
                dir.display(),
                GostAlg::A256.key_file(),
                GostAlg::A256.cert_file(),
                GostAlg::A512.key_file(),
                GostAlg::A512.cert_file()
            ))
        }))
    }

    /// То же, но с ожидаемым профилем: 256-битный ключ не будет принят за 512.
    pub fn from_cert_dir_for(dir: &Path, profile: GostAlg, password: Option<&str>) -> Result<Self> {
        let signer = Self::from_files(
            &dir.join(profile.key_file()),
            &dir.join(profile.cert_file()),
            password,
        )?;
        if signer.profile != profile {
            return Err(CoreError::Sign(format!(
                "в каталоге ключ {}, а запрошен {}",
                signer.profile.label(),
                profile.label()
            )));
        }
        Ok(signer)
    }

    /// Профиль этого ключа.
    pub fn profile(&self) -> GostAlg {
        self.profile
    }

    /// DER-цепочка: лист первым.
    pub fn certificate_ders(&self) -> &[Vec<u8>] {
        &self.cert_ders
    }

    /// Подпись по DER signed-атрибутов: `BE(s)‖BE(r)` — 64 байта для 256 бит,
    /// 128 для 512.
    pub fn sign_attrs(&self, attrs_der: &[u8]) -> Vec<u8> {
        self.sign_data(attrs_der)
    }

    /// Подпись по данным: Стрибог-256/512 + ГОСТ Р 34.10-2012, `BE(s)‖BE(r)`.
    /// Для отсоединённой подписи (`.sig`) — «сырые» данные файла.
    pub fn sign_data(&self, data: &[u8]) -> Vec<u8> {
        let digest = self.profile.digest(data);
        self.profile.sign_digest(&digest, &self.secret)
    }

    /// Отсоединённый CMS (`.sig`, DER) этим ключом — со signed-атрибутами.
    pub fn detached_cms(&self, data: &[u8]) -> Result<Vec<u8>> {
        let cert = self
            .cert_ders
            .first()
            .ok_or_else(|| sign_err("подпись", "нет сертификата"))?;
        sign_detached_cms_for(data, &self.secret, cert, self.profile)
    }

    /// Открытый ключ.
    pub fn public_key(&self) -> PublicKey {
        self.secret.public_key(self.profile.curve())
    }
}

/// Открытый ключ из X.509-сертификата (SPKI по RFC 9215).
/// Проверить ГОСТ-подпись (64 байта, `BE(s)‖BE(r)`) по DER сообщения и SPKI.
///
/// Нужна там, где сертификат уже разобран снаружи (`openesign-core::cms`): дайджест
/// считается Стрибогом-256 по переданному DER, ключ берётся из SPKI.
pub fn verify_spki_signature(spki_der: &[u8], msg: &[u8], signature: &[u8]) -> Result<bool> {
    verify_spki_signature_for(spki_der, msg, signature, GostAlg::A256)
}

/// То же для выбранного профиля: Стрибог-256 либо Стрибог-512, подпись
/// `2 × field_len` байт.
pub fn verify_spki_signature_for(
    spki_der: &[u8],
    msg: &[u8],
    signature: &[u8],
    profile: GostAlg,
) -> Result<bool> {
    let pk = parse_spki_for(spki_der, profile)?;
    if signature.len() != profile.signature_len() {
        return Err(sign_err(
            "подпись",
            format!(
                "ГОСТ-подпись {} должна быть {} байт, получено {}",
                profile.label(),
                profile.signature_len(),
                signature.len()
            ),
        ));
    }
    let digest = profile.digest(msg);
    Ok(profile.verify_digest(&digest, &pk, signature))
}

/// Открытый ключ из сертификата ГОСТ 2012-256 (SPKI по RFC 9215).
pub fn cert_public_key(cert_der: &[u8]) -> Result<PublicKey> {
    cert_public_key_for(cert_der, GostAlg::A256)
}

/// Открытый ключ из сертификата выбранного профиля.
pub fn cert_public_key_for(cert_der: &[u8], profile: GostAlg) -> Result<PublicKey> {
    let cert = Certificate::from_der(cert_der).map_err(|e| cert_err("сертификат", e))?;
    parse_spki_for(
        &cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| cert_err("SPKI", e))?,
        profile,
    )
}

/// Собрать signed-атрибуты CMS: `contentType` + `messageDigest` (RFC 5652 §5.3).
pub(crate) fn build_signed_attrs(digest: &[u8]) -> Result<SignedAttributes> {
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
            &OctetString::new(digest).map_err(|e| sign_err("messageDigest", e))?,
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
    sign_detached_cms_for(data, sk, cert_der, GostAlg::A256)
}

/// То же для выбранного профиля (256 или 512 бит).
pub fn sign_detached_cms_for(
    data: &[u8],
    sk: &SecretKey,
    cert_der: &[u8],
    profile: GostAlg,
) -> Result<Vec<u8>> {
    let cert = Certificate::from_der(cert_der).map_err(|e| sign_err("сертификат", e))?;
    // Сертификат обязан быть того же профиля, что и ключ: иначе получится
    // подпись, которую не проверит ни один ГОСТ-стек.
    if cert.tbs_certificate.subject_public_key_info.algorithm.oid != profile.key_oid() {
        return Err(sign_err(
            "сертификат",
            format!(
                "сертификат не {} (OID ключа {})",
                profile.label(),
                cert.tbs_certificate.subject_public_key_info.algorithm.oid
            ),
        ));
    }

    let content_digest = profile.digest(data);
    let attrs = build_signed_attrs(&content_digest)?;
    let attrs_der = attrs.to_der().map_err(|e| sign_err("signed-атрибуты", e))?;

    // Подпись — по дайджесту самих атрибутов (RFC 5652 §5.4).
    let attrs_digest = profile.digest(&attrs_der);
    let signature = profile.sign_digest(&attrs_digest, sk);

    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });

    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid,
        digest_alg: profile.alg_digest(),
        signed_attrs: Some(attrs),
        signature_algorithm: profile.alg_sign(),
        signature: SignatureValue::new(signature).map_err(|e| sign_err("signature value", e))?,
        unsigned_attrs: None,
    };

    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: DigestAlgorithmIdentifiers::try_from(vec![profile.alg_digest()])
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

    // Профиль подписи — по OID: 2012-256 или 2012-512. Всё остальное — не наше.
    let profile = if signer.signature_algorithm.oid == OID_GOST_SIGN_256 {
        GostAlg::A256
    } else if signer.signature_algorithm.oid == OID_GOST_SIGN_512 {
        GostAlg::A512
    } else {
        return Err(sign_err(
            "подпись",
            format!("не ГОСТ-подпись: {}", signer.signature_algorithm.oid),
        ));
    };
    if signer.digest_alg.oid != profile.digest_oid() {
        return Err(sign_err(
            "подпись",
            format!(
                "ожидался Стрибог для {} ({}), получен {}",
                profile.label(),
                profile.digest_oid(),
                signer.digest_alg.oid
            ),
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

    let pk = parse_spki_for(
        &signer_cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| sign_err("SPKI", e))?,
        profile,
    )?;

    // messageDigest обязан совпасть с хэшем данных.
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| sign_err("подпись", "нет signed-атрибутов"))?;
    let expected = profile.digest(data);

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
    let attrs_digest = profile.digest(&attrs_der);

    let sig_bytes = signer.signature.as_bytes();
    if sig_bytes.len() != profile.signature_len() {
        return Err(sign_err(
            "подпись",
            format!(
                "ожидалось {} байт подписи ({}), получено {}",
                profile.signature_len(),
                profile.label(),
                sig_bytes.len()
            ),
        ));
    }

    Ok(profile.verify_digest(&attrs_digest, &pk, sig_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openesign_gost::{streebog256, SIGNATURE_LEN};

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
    // ------------------------------------------------------------------
    // ГОСТ 2012-512: тот же код, другой профиль
    // ------------------------------------------------------------------

    fn identity_512(cn: &str) -> GostIdentity {
        let params = SelfSignedParams::new(cn, 30);
        generate_identity_for(&params, GostAlg::A512).expect("идентичность 512 создаётся")
    }

    #[test]
    fn gost512_cert_is_self_signed_and_uses_its_own_oids() {
        let id = identity_512("Тест 512");
        let cert = Certificate::from_der(&id.cert_der).expect("сертификат разбирается");

        // OID подписи сертификата — 512-битный, а не 256: иначе 512-битный
        // ключ подписывался бы «как 256» и его не принял бы ни один ГОСТ-стек.
        assert_eq!(cert.signature_algorithm.oid, OID_GOST_SIGN_512);
        assert_eq!(
            cert.tbs_certificate.subject_public_key_info.algorithm.oid,
            OID_GOST_PUBKEY_512
        );
        // Подпись — 128 байт.
        assert_eq!(
            cert.signature.as_bytes().expect("подпись").len(),
            GostAlg::A512.signature_len()
        );

        assert!(verify_self_signed_for(&id.cert_der, GostAlg::A512).expect("проверка"));
        // Профиль определяется по сертификату, без подсказок снаружи.
        assert_eq!(cert_alg(&id.cert_der).expect("профиль"), GostAlg::A512);
        assert!(verify_self_signed_auto(&id.cert_der).expect("проверка"));

        // Подмена байта ломает подпись (проверка не «всегда true»).
        let mut broken = id.cert_der.clone();
        let last = broken.len() - 1;
        broken[last] ^= 0x01;
        let ok = verify_self_signed_for(&broken, GostAlg::A512).unwrap_or(false);
        assert!(!ok, "испорченный сертификат прошёл проверку");
    }

    #[test]
    fn gost512_pkcs8_and_spki_roundtrip() {
        let id = identity_512("Тест 512 ключи");

        let key_der = pkcs8_der_for(&id.secret, GostAlg::A512).expect("PKCS#8 512");
        let (back, profile) = parse_pkcs8_auto(&key_der).expect("разбор PKCS#8");
        assert_eq!(profile, GostAlg::A512);
        assert_eq!(
            back.to_le_vec(),
            id.secret.to_le_vec(),
            "скаляр 512 не восстановился"
        );
        // 256-битный разбор 512-битного ключа обязан отказать, а не «угадать».
        assert!(parse_pkcs8_for(&key_der, GostAlg::A256).is_err());

        let spki = spki_der_for(&id.public, GostAlg::A512).expect("SPKI 512");
        let (pk_back, spki_profile) = parse_spki_auto(&spki).expect("разбор SPKI");
        assert_eq!(spki_profile, GostAlg::A512);
        assert_eq!(
            pk_back.to_octets_le_vec(GostAlg::A512.curve()),
            id.public.to_octets_le_vec(GostAlg::A512.curve())
        );
        assert!(parse_spki_for(&spki, GostAlg::A256).is_err());
    }

    #[test]
    fn gost512_detached_cms_roundtrip() {
        let id = identity_512("Тест 512 CMS");
        let data = b"payload for 512-bit detached CMS";

        let cms_der = sign_detached_cms_for(data, &id.secret, &id.cert_der, GostAlg::A512)
            .expect("CMS 512 собирается");
        assert!(
            verify_detached_cms(data, &cms_der).expect("проверка CMS 512"),
            "собственная CMS 512 не сошлась"
        );
        assert!(
            !verify_detached_cms(b"other data", &cms_der).expect("проверка CMS 512"),
            "CMS 512 сошлась на подменённых данных!"
        );

        // В подписи должны быть профильные OID и 128 байт подписи.
        let content_info = ContentInfo::from_der(&cms_der).unwrap();
        let signed_data =
            SignedData::from_der(&content_info.content.to_der().unwrap()).expect("signed data");
        let si = signed_data
            .signer_infos
            .0
            .as_slice()
            .first()
            .expect("подписант");
        assert_eq!(si.digest_alg.oid, OID_STREEBOG_512);
        assert_eq!(si.signature_algorithm.oid, OID_GOST_SIGN_512);
        assert_eq!(si.signature.as_bytes().len(), GostAlg::A512.signature_len());
    }

    /// 512-битный ключ не должен молча подписывать «как 256»: профиль берётся
    /// из ключа, а сертификат проверяется на соответствие.
    #[test]
    fn gost512_signer_reports_its_profile() {
        let id = identity_512("Тест 512 подписант");
        let signer = GostSigner::new_for(id.secret.clone(), id.cert_der.clone(), GostAlg::A512);
        assert_eq!(signer.profile(), GostAlg::A512);
        assert_eq!(signer.sign_attrs(b"\x31\x00").len(), 128);
        // CMS этим ключом — тоже 512-битная.
        let cms_der = signer.detached_cms(b"data").expect("CMS");
        assert!(verify_detached_cms(b"data", &cms_der).expect("проверка"));

        // 256-битная запись 512-битного ключа — ошибка, а не «как получилось».
        assert!(pkcs8_der_for(&id.secret, GostAlg::A256).is_err());
    }
}
