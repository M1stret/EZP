//! PKCS#11 — подпись ключом на токене/HSM; закрытый ключ не покидает устройство.
//!
//! * модуль (`.so` / `.dll`), номер слота и метка ключа — это **не** секреты,
//!   они передаются в открытом виде;
//! * PIN берётся из переменной `OPENESIGN_TOKEN_PIN` или интерактивного ввода
//!   (без эха) и живёт в [`SecretHolder`] (mlock + zeroize). На диск PIN
//!   не пишется, в журнал и `config.json` не попадает;
//! * сертификат сначала ищется на токене (X.509; приоритет — совпадение
//!   `CKA_ID` с `CKA_ID` закрытого ключа, затем совпадение метки, затем
//!   единственный сертификат), иначе читается из файла `--cert`
//!   (PEM — все блоки подряд, или DER);
//! * поддерживаются RSA (PKCS#1 v1.5 + SHA-256), ECDSA (P-256 + SHA-256,
//!   P-384 + SHA-384) и **ГОСТ Р 34.10-2012** (256 и 512 бит) через расширение
//!   PKCS#11 от ТК 26 — см. [`crate::pkcs11_gost`]. ГОСТ-подпись с токена
//!   делается комбинированным механизмом `CKM_GOSTR3410_WITH_GOSTR3411_2012_*`
//!   (токен сам считает Стрибог), а результат проверяется нашим верификатором
//!   до того, как попасть в документ.
//!
//! Мягкие отказы: если библиотеку модуля не удалось загрузить или токен не
//! найден — возвращается понятная ошибка, данные не теряются.

use std::path::{Path, PathBuf};

use const_oid::ObjectIdentifier;
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as Pkcs11Error, RvError};
use cryptoki::mechanism::vendor_defined::VendorDefinedMechanism;
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{
    Attribute, AttributeType, CertificateType, KeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use cryptoki_sys::CK_MECHANISM_TYPE;
use der::Decode;
use sha2::{Digest, Sha256, Sha384};
use x509_cert::Certificate;

use crate::pkcs11_gost::{self, GostMechanisms};
use crate::{CoreError, Result, SecretHolder};

/// Переменная окружения с PIN токена.
pub const PIN_ENV: &str = "OPENESIGN_TOKEN_PIN";

/// Прежнее имя переменной с PIN — читается как fallback (проект переименован).
pub const PIN_ENV_LEGACY: &str = "ESIGN_TOKEN_PIN";

/// Вид ключа на токене (по атрибутам закрытого ключа).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKeyKind {
    /// RSA (SHA-256 / PKCS#1 v1.5).
    Rsa,
    /// ECDSA P-256 (SHA-256).
    EcdsaP256,
    /// ECDSA P-384 (SHA-384).
    EcdsaP384,
    /// ГОСТ Р 34.10-2012-256 + Стрибог-256.
    Gost256,
    /// ГОСТ Р 34.10-2012-512 + Стрибог-512.
    Gost512,
}

impl std::fmt::Display for TokenKeyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenKeyKind::Rsa => write!(f, "RSA"),
            TokenKeyKind::EcdsaP256 => write!(f, "ECDSA P-256"),
            TokenKeyKind::EcdsaP384 => write!(f, "ECDSA P-384"),
            TokenKeyKind::Gost256 => write!(f, "ГОСТ Р 34.10-2012-256"),
            TokenKeyKind::Gost512 => write!(f, "ГОСТ Р 34.10-2012-512"),
        }
    }
}

/// Параметры открытия токена (не секреты).
#[derive(Debug, Clone)]
pub struct TokenSpec {
    /// Путь к модулю PKCS#11 (`/usr/lib/softhsm/libsofthsm2.so`,
    /// `C:\Windows\System32\eTPKCS11.dll`, …).
    pub module: PathBuf,
    /// Числовой ID слота; `None` — первый слот со вставленным токеном.
    pub slot: Option<u64>,
    /// `CKA_LABEL` закрытого ключа (и сертификата, если он на токене).
    pub key_label: String,
    /// Необязательный файл с сертификатом (PEM или DER), если сертификат
    /// на токене отсутствует или нужна явная цепочка.
    pub cert_path: Option<PathBuf>,
}

/// Сведения об одном сертификате на токене (для `token-info`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct CertReport {
    pub label: String,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub fingerprint_sha256: String,
}

/// Что слот умеет из ГОСТ-подписи (для `token-info`/`doctor`).
///
/// Считается по `C_GetMechanismList` до входа по PIN: это свойство модуля,
/// а не конкретного ключа.
#[derive(Debug, Clone, serde::Serialize)]
pub struct GostReport {
    /// Комбинированный `CKM_GOSTR3410_WITH_GOSTR3411_2012_256` — рабочий путь.
    pub sign_256: bool,
    /// Только «сырой» `CKM_GOSTR3410` (нужен готовый 32-байтный хэш).
    pub raw_sign_256: bool,
    /// Комбинированный 512-битный механизм.
    pub sign_512: bool,
    /// Только «сырой» 512-битный механизм.
    pub raw_sign_512: bool,
    /// Человеческая расшифровка для вывода.
    pub summary: String,
}

impl GostReport {
    /// Расшифровка возможностей в одну строку — одна и та же для CLI и GUI.
    pub fn summary_of(m: &GostMechanisms) -> String {
        if m.sign_256 && m.sign_512 {
            "подпись 256 и 512 (модуль хэширует сам)".to_string()
        } else if m.sign_256 {
            "подпись 256 (модуль хэширует сам); 512 — нет".to_string()
        } else if m.raw_sign_256 || m.raw_sign_512 {
            "только «сырые» механизмы ГОСТ (подпись готового хэш-кода) — \
             OpenESign с таким модулем подписывать не будет"
                .to_string()
        } else {
            "не поддерживается модулем".to_string()
        }
    }
}

impl From<&GostMechanisms> for GostReport {
    fn from(m: &GostMechanisms) -> Self {
        Self {
            sign_256: m.sign_256,
            raw_sign_256: m.raw_sign_256,
            sign_512: m.sign_512,
            raw_sign_512: m.raw_sign_512,
            summary: Self::summary_of(m),
        }
    }
}

/// Сведения об одном слоте/токене (для `token-info`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct SlotReport {
    pub slot_id: u64,
    pub initialized: bool,
    pub label: String,
    pub model: String,
    pub serial: String,
    pub certs: Vec<CertReport>,
    /// Метки закрытых ключей (заполняется только при входе по PIN).
    pub private_key_labels: Vec<String>,
    /// ГОСТ-возможности модуля для этого слота.
    pub gost: GostReport,
}

/// Инвентаризация модуля (для `openesign token-info`).
#[derive(Debug, Clone, serde::Serialize)]
pub struct TokenInventory {
    pub module: PathBuf,
    pub slots: Vec<SlotReport>,
}

/// ECDSA raw (R||S) → DER ECDSA-Sig-Value (для CMS `.sig` и verify).
/// Для RSA и ГОСТ возвращает вход без изменений.
#[doc(hidden)]
pub fn ecdsa_raw_to_der(kind: TokenKeyKind, raw: &[u8]) -> std::result::Result<Vec<u8>, String> {
    match kind {
        TokenKeyKind::Rsa => Ok(raw.to_vec()),
        TokenKeyKind::EcdsaP256 => p256::ecdsa::Signature::from_slice(raw)
            .map(|s| s.to_der().as_bytes().to_vec())
            .map_err(|e| format!("ECDSA P-256 raw→DER: {e}")),
        TokenKeyKind::EcdsaP384 => p384::ecdsa::Signature::from_slice(raw)
            .map(|s| s.to_der().as_bytes().to_vec())
            .map_err(|e| format!("ECDSA P-384 raw→DER: {e}")),
        // ГОСТ-подпись в CMS/PDF — это не DER ECDSA-Sig-Value, а плоские
        // `BE(s)‖BE(r)` (RFC 9215 §2): конвертировать нечего, поэтому
        // возвращаем как есть, ничего не «упаковывая» в SEQUENCE.
        TokenKeyKind::Gost256 | TokenKeyKind::Gost512 => Ok(raw.to_vec()),
    }
}

/// CKA_EC_POINT по PKCS#11 — DER-кодированная OCTET STRING, внутри которой
/// лежит точка (так хранят SoftHSM и большинство токенов). Некоторые модули
/// отдают сырую SEC1-точку — разворачиваем обёртку, если она есть.
fn ec_point_bytes(attr: &[u8]) -> Vec<u8> {
    match der::asn1::OctetString::from_der(attr) {
        Ok(bytes) => bytes.as_bytes().to_vec(),
        Err(_) => attr.to_vec(),
    }
}

/// OID именных кривых (secp256r1 / secp384r1).
const SECP_256_R_1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP_384_R_1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

fn init_module(module: &Path) -> Result<Pkcs11> {
    let pkcs11 = Pkcs11::new(module)
        .map_err(|e| CoreError::Sign(format!("загрузка модуля {}: {e}", module.display())))?;
    match pkcs11.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        // Другая часть процесса уже вызвала C_Initialize — не страшно.
        Ok(()) | Err(Pkcs11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => Ok(pkcs11),
        Err(e) => Err(CoreError::Sign(format!("C_Initialize: {e}"))),
    }
}

fn select_slot(pkcs11: &Pkcs11, slot: Option<u64>) -> Result<Slot> {
    let slots = pkcs11
        .get_slots_with_token()
        .map_err(|e| CoreError::Sign(format!("список слотов: {e}")))?;
    if slots.is_empty() {
        return Err(CoreError::NotFound(
            "в модуле нет слотов со вставленным токеном".to_string(),
        ));
    }
    match slot {
        Some(id) => slots.into_iter().find(|s| s.id() == id).ok_or_else(|| {
            CoreError::NotFound(format!(
                "слот {id}: токен не вставлен или слот не существует"
            ))
        }),
        None => Ok(slots.into_iter().next().expect("непусто")),
    }
}

fn label_string(attr: Option<&Attribute>) -> String {
    match attr {
        Some(Attribute::Label(bytes)) => String::from_utf8_lossy(bytes)
            .trim_end_matches(' ')
            .to_string(),
        _ => String::new(),
    }
}

fn attr_value(attrs: &[Attribute], pred: impl Fn(&Attribute) -> bool) -> Option<Vec<u8>> {
    attrs.iter().find(|a| pred(a)).map(|a| match a {
        Attribute::Value(v) | Attribute::Id(v) | Attribute::EcPoint(v) | Attribute::Modulus(v) => {
            v.clone()
        }
        _ => Vec::new(),
    })
}

fn read_certs(session: &Session) -> Result<Vec<CertReport>> {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
        ])
        .map_err(|e| CoreError::Sign(format!("поиск сертификатов: {e}")))?;
    let mut out = Vec::new();
    for h in handles {
        let label = label_string(
            session
                .get_attributes(h, &[AttributeType::Label])
                .ok()
                .and_then(|v| v.into_iter().next())
                .as_ref(),
        );
        let der = session
            .get_attributes(h, &[AttributeType::Value])
            .ok()
            .and_then(|v| v.into_iter().next())
            .and_then(|a| match a {
                Attribute::Value(d) => Some(d),
                _ => None,
            });
        let Some(der) = der else { continue };
        match Certificate::from_der(&der) {
            Ok(cert) => out.push(CertReport {
                label,
                subject: cert.tbs_certificate.subject.to_string(),
                issuer: cert.tbs_certificate.issuer.to_string(),
                not_after: cert.tbs_certificate.validity.not_after.to_string(),
                fingerprint_sha256: crate::trust::fingerprint_of_der(&der),
            }),
            Err(_) => out.push(CertReport {
                label,
                subject: "(не читается)".to_string(),
                issuer: String::new(),
                not_after: String::new(),
                fingerprint_sha256: crate::trust::fingerprint_of_der(&der),
            }),
        }
    }
    Ok(out)
}

fn read_private_key_labels(session: &Session) -> Result<Vec<String>> {
    let handles = session
        .find_objects(&[Attribute::Class(ObjectClass::PRIVATE_KEY)])
        .map_err(|e| CoreError::Sign(format!("поиск ключей: {e}")))?;
    let mut out = Vec::new();
    for h in handles {
        let attrs = session
            .get_attributes(h, &[AttributeType::Label, AttributeType::KeyType])
            .unwrap_or_default();
        let label = label_string(attrs.iter().find(|a| matches!(a, Attribute::Label(_))));
        let kind = attrs
            .iter()
            .find_map(|a| match a {
                Attribute::KeyType(KeyType::RSA) => Some("RSA"),
                Attribute::KeyType(KeyType::EC) => Some("EC"),
                _ => None,
            })
            .unwrap_or("?");
        out.push(format!("{label} ({kind})"));
    }
    Ok(out)
}

/// Инвентаризация модуля: слоты, токены, сертификаты (публичные).
/// С PIN — дополнительно список меток закрытых ключей (проверяет и PIN).
pub fn inventory(spec: &TokenSpec, pin: Option<&SecretHolder>) -> Result<TokenInventory> {
    let pkcs11 = init_module(&spec.module)?;
    let mut slots = Vec::new();
    for slot in pkcs11
        .get_slots_with_token()
        .map_err(|e| CoreError::Sign(format!("список слотов: {e}")))?
    {
        if let Some(want) = spec.slot {
            if slot.id() != want {
                continue;
            }
        }
        let ti = pkcs11
            .get_token_info(slot)
            .map_err(|e| CoreError::Sign(format!("C_GetTokenInfo: {e}")))?;
        let mut report = SlotReport {
            slot_id: slot.id(),
            initialized: ti.token_initialized(),
            label: ti.label().to_string(),
            model: ti.model().to_string(),
            serial: ti.serial_number().to_string(),
            certs: Vec::new(),
            private_key_labels: Vec::new(),
            gost: GostReport::from(&GostMechanisms::default()),
        };
        report.gost = GostReport::from(&gost_mechanisms_of(&spec.module, slot));
        if report.initialized {
            let session = pkcs11
                .open_ro_session(slot)
                .map_err(|e| CoreError::Sign(format!("открытие сессии: {e}")))?;
            report.certs = read_certs(&session).unwrap_or_default();
            if let Some(p) = pin {
                if let Some(pin_str) = p.unlock() {
                    session
                        .login(UserType::User, Some(&AuthPin::from(pin_str)))
                        .map_err(|e| CoreError::Sign(format!("вход по PIN (пользователь): {e}")))?;
                    report.private_key_labels = read_private_key_labels(&session)?;
                    let _ = session.logout();
                }
            }
        }
        slots.push(report);
    }
    Ok(TokenInventory {
        module: spec.module.clone(),
        slots,
    })
}

/// Открытая сессия токена: ключ найден, PIN принят, сертификаты готовы.
pub struct TokenSession {
    session: Session,
    key: ObjectHandle,
    key_kind: TokenKeyKind,
    cert_ders: Vec<Vec<u8>>,
    gost_mechanisms: GostMechanisms,
    token_label: String,
    slot_id: u64,
}

impl TokenSession {
    /// Открыть сессию, найти закрытый ключ по метке и сертификат(ы).
    pub fn open(spec: &TokenSpec, pin: &SecretHolder) -> Result<Self> {
        let pin_string = pin
            .unlock()
            .ok_or_else(|| CoreError::Sign("PIN токена не задан".to_string()))?;
        let pkcs11 = init_module(&spec.module)?;
        let slot = select_slot(&pkcs11, spec.slot)?;
        let ti = pkcs11
            .get_token_info(slot)
            .map_err(|e| CoreError::Sign(format!("C_GetTokenInfo: {e}")))?;
        let session = pkcs11
            .open_ro_session(slot)
            .map_err(|e| CoreError::Sign(format!("открытие сессии: {e}")))?;
        session
            .login(UserType::User, Some(&AuthPin::from(pin_string)))
            .map_err(|e| CoreError::Sign(format!("вход по PIN (пользователь): {e}")))?;

        let key = find_private_key(&session, &spec.key_label)?;
        // У ГОСТ-ключей CKA_KEY_TYPE лежит в вендорском пространстве, которое
        // cryptoki не разбирает, поэтому тип уточняется вторым шагом — по SPKI
        // сертификата. Для RSA/EC он известен сразу.
        let attr_kind = detect_key_kind(&session, key).ok();
        let cert_ders = load_certificates(
            &session,
            key,
            &spec.key_label,
            spec.cert_path.as_deref(),
            attr_kind,
        )?;
        let key_kind = match attr_kind {
            Some(k) => k,
            None => kind_from_cert(&cert_ders[0])?,
        };
        let gost_mechanisms = gost_mechanisms_of(&spec.module, slot);

        Ok(Self {
            session,
            key,
            key_kind,
            cert_ders,
            gost_mechanisms,
            token_label: ti.label().to_string(),
            slot_id: slot.id(),
        })
    }

    /// Вид ключа (RSA / ECDSA P-256 / P-384 / ГОСТ 2012-256 / ГОСТ 2012-512).
    pub fn key_kind(&self) -> TokenKeyKind {
        self.key_kind
    }

    /// Какие ГОСТ-механизмы рекламирует модуль (из `C_GetMechanismList`).
    pub fn gost_mechanisms(&self) -> GostMechanisms {
        self.gost_mechanisms
    }

    /// DER-сертификаты, лист первым (для встраивания в подпись).
    pub fn certificate_ders(&self) -> &[Vec<u8>] {
        &self.cert_ders
    }

    /// Метка токена (для журнала/сообщений).
    pub fn token_label(&self) -> &str {
        &self.token_label
    }

    /// ID слота (для журнала/сообщений).
    pub fn slot_id(&self) -> u64 {
        self.slot_id
    }

    /// Короткое описание «токен ‘x’, слот N, ключ ‘y’» для журнала.
    pub fn describe(&self) -> String {
        format!("токен ‘{}’, слот {}", self.token_label, self.slot_id)
    }

    /// Подписать произвольные данные (для отсоединённой подписи `.sig`).
    pub fn sign_data(&self, data: &[u8]) -> std::result::Result<Vec<u8>, String> {
        match self.key_kind {
            TokenKeyKind::Rsa => self
                .session
                .sign(&Mechanism::Sha256RsaPkcs, self.key, data)
                .map_err(|e| format!("C_Sign (CKM_SHA256_RSA_PKCS): {e}")),
            TokenKeyKind::EcdsaP256 => self
                .session
                .sign(&Mechanism::Ecdsa, self.key, &Sha256::digest(data))
                .map_err(|e| format!("C_Sign (CKM_ECDSA): {e}")),
            TokenKeyKind::EcdsaP384 => self
                .session
                .sign(&Mechanism::Ecdsa, self.key, &Sha384::digest(data))
                .map_err(|e| format!("C_Sign (CKM_ECDSA): {e}")),
            TokenKeyKind::Gost256 => self.sign_gost(data, false),
            TokenKeyKind::Gost512 => self.sign_gost(data, true),
        }
    }

    /// ГОСТ-подпись на токене: механизм «Стрибог + подпись 2012».
    ///
    /// Модуль хэширует вход сам (`CKM_GOSTR3410_WITH_GOSTR3411_2012_*`), поэтому
    /// на токен уходит именно `data` (для CMS — DER signed-атрибутов), а не
    /// дайджест. Полученные байты — `s‖r` по PKCS#11 v2.30 §2.14; перед выдачей
    /// они проверяются нашим верификатором (см. [`Self::check_gost_signature`]).
    fn sign_gost(&self, data: &[u8], is_512: bool) -> std::result::Result<Vec<u8>, String> {
        let plan = if is_512 {
            pkcs11_gost::plan_for_512(&self.gost_mechanisms)
        } else {
            pkcs11_gost::plan_for_256(&self.gost_mechanisms)
        }?;
        // CK_MECHANISM_TYPE — 32 бита на Windows и 64 на Unix, поэтому
        // приведение явное: константы ТК 26 в 32 бита влезают, но тип разный.
        #[allow(clippy::useless_conversion)] // на Linux u64 → u64, на Windows u64 → u32
        let mech_value: CK_MECHANISM_TYPE = plan.mechanism.try_into().map_err(|_| {
            format!(
                "механизм {:#010x} не представим в CK_MECHANISM_TYPE",
                plan.mechanism
            )
        })?;
        let mech_type = MechanismType::new_vendor_defined(mech_value)
            .map_err(|e| format!("механизм {:#010x}: {e}", plan.mechanism))?;
        let mechanism =
            Mechanism::VendorDefined(VendorDefinedMechanism::new(mech_type, None::<&u8>));

        let raw = self.session.sign(&mechanism, self.key, data).map_err(|e| {
            format!(
                "C_Sign ({:#010x}, {}): {e}",
                plan.mechanism,
                if is_512 {
                    "ГОСТ 2012-512"
                } else {
                    "ГОСТ 2012-256"
                }
            )
        })?;
        self.check_gost_signature(&raw, data, is_512)
    }

    /// Правдоподобность ГОСТ-подписи: длина и проверка своим верификатором.
    ///
    /// PKCS#11 требует `s‖r`, но часть реализаций отдаёт `r‖s`. Поэтому:
    /// 1) если подпись нужной длины и сходится в порядке `s‖r` — берём как есть;
    /// 2) если не сходится, но сходится после перестановки половин — возвращаем
    ///    переставленную и пишем предупреждение (это видно в stderr CLI);
    /// 3) иначе — ошибка: подпись, которую мы не можем проверить сами, нельзя
    ///    класть в документ.
    ///
    /// Проверка идёт по открытому ключу из сертификата на токене.
    fn check_gost_signature(
        &self,
        raw: &[u8],
        data: &[u8],
        is_512: bool,
    ) -> std::result::Result<Vec<u8>, String> {
        let expected = if is_512 {
            pkcs11_gost::GOST512_SIGNATURE_LEN
        } else {
            pkcs11_gost::GOST256_SIGNATURE_LEN
        };
        if raw.len() != expected {
            return Err(format!(
                "токен вернул подпись {} байт, ожидалось {expected}",
                raw.len()
            ));
        }
        let cert = self
            .cert_ders
            .first()
            .ok_or_else(|| "нет сертификата для проверки подписи".to_string())?;

        let ok_direct = if is_512 {
            verify_gost512_cert_signature(cert, data, raw)
        } else {
            verify_gost_cert_signature(cert, data, raw)
        };
        match ok_direct {
            Ok(true) => Ok(raw.to_vec()),
            Ok(false) => {
                // Пробуем обратный порядок половин: r‖s → s‖r.
                let half = expected / 2;
                let mut swapped = Vec::with_capacity(expected);
                swapped.extend_from_slice(&raw[half..]);
                swapped.extend_from_slice(&raw[..half]);
                let ok_swapped = if is_512 {
                    verify_gost512_cert_signature(cert, data, &swapped)
                } else {
                    verify_gost_cert_signature(cert, data, &swapped)
                };
                match ok_swapped {
                    Ok(true) => {
                        eprintln!(
                            "! токен вернул подпись в порядке r‖s (не по PKCS#11 §2.14) —                              половины переставлены; стоит сообщить вендору модуля"
                        );
                        Ok(swapped)
                    }
                    _ => Err(
                        "подпись токена не сходится с сертификатом ни в порядке s‖r, ни r‖s —                          подписывать нельзя (проверьте, что на токене ГОСТ-ключ и что он                          соответствует выбранному сертификату)"
                            .to_string(),
                    ),
                }
            }
            Err(e) => Err(format!("проверка подписи токена: {e}")),
        }
    }

    /// Подписать DER-кодированные SignedAttributes (для CMS-подписи в pdf_signer).
    /// Возвращает сырой выход механизма: PKCS#1 v1.5 целиком (RSA) или R||S (ECDSA).
    pub fn sign_attrs(&self, attrs_der: &[u8]) -> std::result::Result<Vec<u8>, String> {
        self.sign_data(attrs_der)
    }
}

impl Drop for TokenSession {
    fn drop(&mut self) {
        let _ = self.session.logout();
    }
}

/// ГОСТ-механизмы модуля: `C_GetMechanismList` → [`GostMechanisms`].
///
/// Почему не через `cryptoki`: `Pkcs11::get_mechanism_list` разбирает значения
/// в `MechanismType` и **молча выбрасывает** всё, чего нет в его списке
/// (`filter_map(|t| t.try_into().ok())`). ГОСТ-механизмы ТК 26 вендорские,
/// в списке `cryptoki` их нет — то есть через него мы бы всегда видели «ГОСТ не
/// поддерживается» и отказывали даже рабочему Рутокену. Поэтому список берём
/// напрямую из `C_GetFunctionList` загруженного модуля.
///
/// Ошибку не пробрасываем: если модуль не отдаёт список, это не повод не
/// подписывать RSA/ECDSA — просто ГОСТ-возможности считаем отсутствующими и
/// потом честно откажем при попытке ГОСТ-подписи.
fn gost_mechanisms_of(module: &Path, slot: Slot) -> GostMechanisms {
    match raw_mechanism_list(module, slot.id()) {
        Some(list) => GostMechanisms::from_list(&list),
        None => GostMechanisms::default(),
    }
}

/// Список механизмов слота «как есть», без разбора в `MechanismType`.
fn raw_mechanism_list(module: &Path, slot_id: u64) -> Option<Vec<u64>> {
    use cryptoki_sys::{CK_FUNCTION_LIST, CK_SLOT_ID, CK_ULONG};

    // SAFETY: модуль уже загружен и инициализирован через `cryptoki` в этом же
    // процессе; здесь мы лишь повторно берём у него `C_GetFunctionList` (dlopen
    // вернёт тот же handle) и вызываем `C_GetMechanismList` по правилам
    // PKCS#11: сначала узнать длину, потом получить значения.
    unsafe {
        let lib = libloading::Library::new(module).ok()?;
        let get_function_list: libloading::Symbol<
            unsafe extern "C" fn(*mut *mut CK_FUNCTION_LIST) -> CK_ULONG,
        > = lib.get(b"C_GetFunctionList").ok()?;
        let mut functions: *mut CK_FUNCTION_LIST = std::ptr::null_mut();
        if get_function_list(&mut functions) != 0 || functions.is_null() {
            return None;
        }
        let get_mechanism_list = (*functions).C_GetMechanismList?;
        // CK_SLOT_ID тоже 32-битный на Windows.
        #[allow(clippy::useless_conversion)] // на Linux u64 → u64, на Windows u64 → u32
        let slot_id: CK_SLOT_ID = slot_id.try_into().ok()?;
        let mut count: CK_ULONG = 0;
        if get_mechanism_list(slot_id, std::ptr::null_mut(), &mut count) != 0 {
            return None;
        }
        let mut list: Vec<CK_MECHANISM_TYPE> = vec![0; count as usize];
        if get_mechanism_list(slot_id, list.as_mut_ptr(), &mut count) != 0 {
            return None;
        }
        list.truncate(count as usize);
        // CK_ULONG разной ширины: 32 бита на Windows, 64 на Unix, а
        // `GostMechanisms` работает с u64. На Linux приведение «лишнее»,
        // поэтому clippy его и пришлось заглушить — иначе сборка Windows
        // (там `CK_MECHANISM_TYPE` = u32) не скомпилируется.
        #[allow(clippy::useless_conversion)]
        Some(list.into_iter().map(u64::from).collect())
    }
}

/// Вид ГОСТ-ключа по SPKI сертификата.
///
/// `1.2.643.7.1.1.1.1` — ГОСТ Р 34.10-2012-256 (RFC 9215 §4.1),
/// `1.2.643.7.1.1.1.2` — ГОСТ Р 34.10-2012-512 (ТК 26).
fn kind_from_cert(cert_der: &[u8]) -> Result<TokenKeyKind> {
    const OID_GOST_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.1.1");
    const OID_GOST_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.1.2");

    let cert = Certificate::from_der(cert_der)
        .map_err(|e| CoreError::Cert(format!("сертификат с токена: {e}")))?;
    let oid = cert.tbs_certificate.subject_public_key_info.algorithm.oid;
    if oid == OID_GOST_256 {
        return Ok(TokenKeyKind::Gost256);
    }
    if oid == OID_GOST_512 {
        return Ok(TokenKeyKind::Gost512);
    }
    Err(CoreError::Sign(format!(
        "не удалось определить тип ключа: CKA_KEY_TYPE не читается, а в сертификате {oid}          (поддерживаются RSA, EC, ГОСТ 2012-256/512)"
    )))
}

/// Проверить ГОСТ-подпись токена открытым ключом из сертификата (256 бит).
///
/// Смысл: PKCS#11 обещает `s‖r`, но полагаться на слово модуля нельзя —
/// проверяем сами, прежде чем подпись попадёт в документ.
fn verify_gost_cert_signature(
    cert_der: &[u8],
    data: &[u8],
    signature: &[u8],
) -> std::result::Result<bool, String> {
    if signature.len() != pkcs11_gost::GOST256_SIGNATURE_LEN {
        return Err(format!(
            "ГОСТ-256 подпись должна быть {} байт, получено {}",
            pkcs11_gost::GOST256_SIGNATURE_LEN,
            signature.len()
        ));
    }
    let pk = crate::gost::cert_public_key(cert_der).map_err(|e| e.to_string())?;
    let digest = openesign_gost::streebog256(data);
    Ok(openesign_gost::verify_slice(
        &digest,
        &pk,
        signature,
        &openesign_gost::GOST_256_PARAM_SET_A,
    ))
}

/// То же для 512-битного ГОСТ-ключа: ключ из SPKI (`LE(x)‖LE(y)`, 128 байт).
fn verify_gost512_cert_signature(
    cert_der: &[u8],
    data: &[u8],
    signature: &[u8],
) -> std::result::Result<bool, String> {
    use openesign_gost::{PublicKey, GOST_512_PARAM_SET_A};

    if signature.len() != pkcs11_gost::GOST512_SIGNATURE_LEN {
        return Err(format!(
            "ГОСТ-512 подпись должна быть {} байт, получено {}",
            pkcs11_gost::GOST512_SIGNATURE_LEN,
            signature.len()
        ));
    }
    let cert = Certificate::from_der(cert_der).map_err(|e| e.to_string())?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let bits = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| "BIT STRING с ненулевыми неиспользуемыми битами".to_string())?;
    // Как и у 256 бит (RFC 9215 §4.3): BIT STRING → OCTET STRING(LE(x)‖LE(y)).
    let inner = der::asn1::OctetStringRef::from_der(bits).map_err(|e| e.to_string())?;
    let raw = inner.as_bytes();
    if raw.len() != 128 {
        return Err(format!(
            "ожидалось 128 байт ключа 512, получено {}",
            raw.len()
        ));
    }
    let pk = PublicKey::from_octets_slice(raw, &GOST_512_PARAM_SET_A).map_err(|e| e.to_string())?;
    let digest = openesign_gost::streebog512(data);
    Ok(openesign_gost::verify_slice(
        &digest,
        &pk,
        signature,
        &GOST_512_PARAM_SET_A,
    ))
}

fn find_private_key(session: &Session, label: &str) -> Result<ObjectHandle> {
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Label(label.as_bytes().to_vec()),
        ])
        .map_err(|e| CoreError::Sign(format!("поиск закрытого ключа ‘{label}’: {e}")))?;
    match handles.len() {
        0 => Err(CoreError::NotFound(format!(
            "на токене не найден закрытый ключ с меткой ‘{label}’ (см. openesign token-info)"
        ))),
        // Метки не обязаны быть уникальными — берём первый.
        n => {
            if n > 1 {
                eprintln!(
                    "! на токене {n} закрытых ключа с меткой ‘{label}’ — используется первый"
                );
            }
            Ok(handles[0])
        }
    }
}

fn detect_key_kind(session: &Session, key: ObjectHandle) -> Result<TokenKeyKind> {
    let attrs = session
        .get_attributes(key, &[AttributeType::KeyType, AttributeType::EcParams])
        .map_err(|e| CoreError::Sign(format!("чтение атрибутов ключа: {e}")))?;
    let mut kind = None;
    let mut ec_params = None;
    for a in &attrs {
        match a {
            Attribute::KeyType(KeyType::RSA) => kind = Some(TokenKeyKind::Rsa),
            Attribute::KeyType(KeyType::EC) => kind = Some(TokenKeyKind::EcdsaP256), // уточним ниже
            Attribute::EcParams(der) => ec_params = Some(der.clone()),
            _ => {}
        }
    }
    match kind {
        Some(TokenKeyKind::Rsa) => Ok(TokenKeyKind::Rsa),
        Some(_) => {
            let der = ec_params.ok_or_else(|| {
                CoreError::Sign("EC-ключ без атрибута EcParams — кривая неизвестна".to_string())
            })?;
            let oid = ObjectIdentifier::from_der(&der)
                .map_err(|e| CoreError::Sign(format!("EcParams (OID кривой): {e}")))?;
            if oid == SECP_256_R_1 {
                Ok(TokenKeyKind::EcdsaP256)
            } else if oid == SECP_384_R_1 {
                Ok(TokenKeyKind::EcdsaP384)
            } else {
                Err(CoreError::Sign(format!(
                    "неподдерживаемая кривая {oid} (поддерживаются P-256 и P-384)"
                )))
            }
        }
        None => Err(CoreError::Sign(
            "неподдерживаемый тип ключа (ожидаются RSA или EC)".to_string(),
        )),
    }
}

/// Сертификаты: из файла, если задан, иначе с токена.
/// В обоих случаях проверяется соответствие листа закрытому ключу.
fn load_certificates(
    session: &Session,
    key: ObjectHandle,
    key_label: &str,
    cert_path: Option<&Path>,
    key_kind: Option<TokenKeyKind>,
) -> Result<Vec<Vec<u8>>> {
    let key_attrs = session
        .get_attributes(
            key,
            &[
                AttributeType::Id,
                AttributeType::Modulus,
                AttributeType::EcPoint,
            ],
        )
        .unwrap_or_default();
    let key_id = attr_value(&key_attrs, |a| matches!(a, Attribute::Id(_)));

    if let Some(path) = cert_path {
        let raw = std::fs::read(path)
            .map_err(|e| CoreError::NotFound(format!("сертификат {}: {e}", path.display())))?;
        let ders = parse_cert_file(&raw)?;
        if ders.is_empty() {
            return Err(CoreError::Cert(format!(
                "в {} нет сертификата",
                path.display()
            )));
        }
        if !cert_matches_key(session, key, key_label, &ders[0], key_kind) {
            return Err(CoreError::Cert(format!(
                "сертификат {} не соответствует закрытому ключу ‘{key_label}’ на токене",
                path.display()
            )));
        }
        return Ok(ders);
    }

    // С токена.
    let handles = session
        .find_objects(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
        ])
        .map_err(|e| CoreError::Sign(format!("поиск сертификатов на токене: {e}")))?;
    if handles.is_empty() {
        return Err(CoreError::NotFound(format!(
            "на токене нет сертификата и не задан --cert (ключ ‘{key_label}’)"
        )));
    }
    let mut entries: Vec<(String, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    for h in handles {
        let attrs = session
            .get_attributes(
                h,
                &[
                    AttributeType::Value,
                    AttributeType::Label,
                    AttributeType::Id,
                ],
            )
            .map_err(|e| CoreError::Sign(format!("чтение сертификата: {e}")))?;
        let mut der = None;
        let mut label = String::new();
        let mut id = None;
        for a in &attrs {
            match a {
                Attribute::Value(d) => der = Some(d.clone()),
                Attribute::Label(l) => {
                    label = String::from_utf8_lossy(l).trim_end_matches(' ').to_string()
                }
                Attribute::Id(i) => id = Some(i.clone()),
                _ => {}
            }
        }
        // Молча пропускаем пустые/нечитаемые объекты: на токене могут оказаться
        // плейсхолдеры от прерванных операций (пустое CKA_VALUE) — они не должны
        // ломать всю цепочку.
        if let Some(der) = der {
            if !der.is_empty() && Certificate::from_der(&der).is_ok() {
                entries.push((label, der, id));
            }
        }
    }
    if entries.is_empty() {
        return Err(CoreError::NotFound(
            "на токене не нашлось читаемого X.509 сертификата".to_string(),
        ));
    }

    // Выбор листа: по CKA_ID, затем по метке, затем единственный сертификат.
    // (метка, DER сертификата, CKA_ID)
    type CertEntry = (String, Vec<u8>, Option<Vec<u8>>);
    let pick_by = |pred: &dyn Fn(&CertEntry) -> bool| entries.iter().position(pred);
    let leaf_idx = key_id
        .as_ref()
        .and_then(|kid| pick_by(&|e| e.2.as_ref() == Some(kid)))
        .or_else(|| pick_by(&|e| e.0 == key_label))
        .or(if entries.len() == 1 { Some(0) } else { None })
        .ok_or_else(|| {
            let labels: Vec<&str> = entries.iter().map(|e| e.0.as_str()).collect();
            CoreError::NotFound(format!(
                "не удалось сопоставить ключ ‘{key_label}’ с сертификатом на токене (есть: {}). Укажите --cert.",
                labels.join(", ")
            ))
        })?;

    // В подпись встраиваем только лист и его цепочку издателей: посторонние
    // сертификаты на токене (не связанные с листом) в .sig попадать не должны.
    let mut ordered: Vec<Vec<u8>> = vec![entries[leaf_idx].1.clone()];
    let mut used = vec![leaf_idx];
    let mut current = Certificate::from_der(&entries[leaf_idx].1)
        .map_err(|e| CoreError::Cert(format!("лист «{key_label}»: {e}")))?;
    loop {
        if current.tbs_certificate.issuer == current.tbs_certificate.subject {
            break; // самоподписанный — цепочка закончена
        }
        let issuer = current.tbs_certificate.issuer.clone();
        let next = entries.iter().enumerate().find_map(|(i, (_, der, _))| {
            if used.contains(&i) {
                return None;
            }
            let c = Certificate::from_der(der).ok()?;
            if c.tbs_certificate.subject == issuer {
                Some((i, c, der.clone()))
            } else {
                None
            }
        });
        match next {
            Some((i, cert, der)) => {
                used.push(i);
                ordered.push(der);
                current = cert;
            }
            None => break,
        }
    }
    if !cert_matches_key(session, key, key_label, &ordered[0], key_kind) {
        return Err(CoreError::Cert(format!(
            "сертификат на токене не соответствует закрытому ключу ‘{key_label}’"
        )));
    }
    Ok(ordered)
}

/// PEM (все сертификаты подряд) или одиночный DER.
fn parse_cert_file(raw: &[u8]) -> Result<Vec<Vec<u8>>> {
    if let Ok(text) = std::str::from_utf8(raw) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let ders: Vec<Vec<u8>> = pem::parse_many(text.as_bytes())
                .map_err(|e| CoreError::Cert(format!("разбор PEM: {e}")))?
                .into_iter()
                .map(|p| p.into_contents())
                .collect();
            if ders.is_empty() {
                return Err(CoreError::Cert(
                    "в файле нет сертификатов (PEM)".to_string(),
                ));
            }
            return Ok(ders);
        }
    }
    // DER: один сертификат.
    Certificate::from_der(raw).map_err(|e| CoreError::Cert(format!("разбор DER: {e}")))?;
    Ok(vec![raw.to_vec()])
}

fn cert_matches_key(
    session: &Session,
    key: ObjectHandle,
    key_label: &str,
    cert_der: &[u8],
    key_kind: Option<TokenKeyKind>,
) -> bool {
    let Ok(cert) = Certificate::from_der(cert_der) else {
        return false;
    };
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let pub_bits = spki.subject_public_key.raw_bytes();
    // Материал сравнения берём с ПУБЛИЧНОГО ключа с тем же CKA_ID (или меткой):
    // EC-приватный ключ не несёт CKA_EC_POINT (это атрибут публичного ключа).
    // RSA-приватный несёт CKA_MODULUS, но публичный объект — универсальный путь.
    let priv_attrs = session
        .get_attributes(key, &[AttributeType::Id])
        .unwrap_or_default();
    let key_id = attr_value(&priv_attrs, |a| matches!(a, Attribute::Id(_)));
    let pub_handle = key_id
        .as_ref()
        .and_then(|id| {
            session
                .find_objects(&[
                    Attribute::Class(ObjectClass::PUBLIC_KEY),
                    Attribute::Id(id.clone()),
                ])
                .ok()
                .and_then(|h| h.into_iter().next())
        })
        .or_else(|| {
            session
                .find_objects(&[
                    Attribute::Class(ObjectClass::PUBLIC_KEY),
                    Attribute::Label(key_label.as_bytes().to_vec()),
                ])
                .ok()
                .and_then(|h| h.into_iter().next())
        })
        .unwrap_or(key);
    let attrs = session
        .get_attributes(
            pub_handle,
            &[AttributeType::Modulus, AttributeType::EcPoint],
        )
        .unwrap_or_default();
    match key_kind {
        // Тип неизвестен (вероятно ГОСТ): сравнивать CKA_* нечем — у ГОСТ-ключей
        // нет ни Modulus, ни EcPoint, а CKA_VALUE у части модулей не читается.
        // Соответствие ключа и сертификата всё равно будет доказано строже —
        // самопроверкой подписи после C_Sign (см. `check_gost_signature`).
        None => true,
        Some(TokenKeyKind::Gost256) | Some(TokenKeyKind::Gost512) => true,
        Some(TokenKeyKind::Rsa) => {
            let Some(modulus) = attrs.iter().find_map(|a| match a {
                Attribute::Modulus(m) => Some(m.clone()),
                _ => None,
            }) else {
                return false;
            };
            // DER INTEGER может иметь ведущий ноль; сравниваем без ведущих нулей.
            fn trim(b: &[u8]) -> &[u8] {
                let mut start = 0;
                while start + 1 < b.len() && b[start] == 0 {
                    start += 1;
                }
                &b[start..]
            }
            // pub_bits — это BIT STRING содержимое SPKI: DER SEQUENCE { n INTEGER, e INTEGER }
            let Ok((cert_n, _)) = parse_rsa_public_key(pub_bits) else {
                return false;
            };
            trim(&cert_n) == trim(&modulus)
        }
        Some(TokenKeyKind::EcdsaP256) | Some(TokenKeyKind::EcdsaP384) => {
            let Some(point) = attrs.iter().find_map(|a| match a {
                Attribute::EcPoint(p) => Some(p.clone()),
                _ => None,
            }) else {
                return false;
            };
            pub_bits == ec_point_bytes(&point).as_slice()
        }
    }
}

/// Разобрать DER SEQUENCE { modulus INTEGER, publicExponent INTEGER } → (n, e).
fn parse_rsa_public_key(der: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    fn take_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
        if input.len() < 2 {
            return Err(CoreError::Cert("усечённый DER RSAPublicKey".to_string()));
        }
        let tag = input[0];
        let len_byte = input[1];
        let (len, header) = if len_byte & 0x80 == 0 {
            ((len_byte & 0x7f) as usize, 2)
        } else {
            let n = (len_byte & 0x7f) as usize;
            if input.len() < 2 + n {
                return Err(CoreError::Cert("усечённый DER RSAPublicKey".to_string()));
            }
            let mut len = 0usize;
            for b in &input[2..2 + n] {
                len = (len << 8) | (*b) as usize;
            }
            (len, 2 + n)
        };
        if input.len() < header + len {
            return Err(CoreError::Cert("усечённый DER RSAPublicKey".to_string()));
        }
        Ok((tag, &input[header..header + len], &input[header + len..]))
    }
    let (tag, body, _) = take_tlv(der)?;
    if tag != 0x30 {
        return Err(CoreError::Cert("RSAPublicKey: не SEQUENCE".to_string()));
    }
    let (n_tag, n, rest) = take_tlv(body)?;
    if n_tag != 0x02 {
        return Err(CoreError::Cert(
            "RSAPublicKey: modulus не INTEGER".to_string(),
        ));
    }
    let (e_tag, e, _rest) = take_tlv(rest)?;
    if e_tag != 0x02 {
        return Err(CoreError::Cert(
            "RSAPublicKey: exponent не INTEGER".to_string(),
        ));
    }
    Ok((n.to_vec(), e.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Самоподписанный сертификат (фикстура, сгенерирована OpenSSL).
    const FIXTURE_CERT_PEM: &str = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIDITCCAgmgAwIBAgIUWqEGUyQpVdlR2y5sOoRLF+01LEIwDQYJKoZIhvcNAQEL\n",
        "BQAwIDEeMBwGA1UEAwwVZXpwLXVuaXQtdGVzdC1maXh0dXJlMB4XDTI2MTIwOTA2\n",
        "MTgxNVoXDTM2MTIwNjA2MTgxNVowIDEeMBwGA1UEAwwVZXpwLXVuaXQtdGVzdC1m\n",
        "aXh0dXJlMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArOH7gm33LIUE\n",
        "9JKQ4BCdcOiPzaeGXoUMTT7TIKca7Nh4JH12+nKPtNrbJl/w8cH/TqO8c7t24mqS\n",
        "/LzvYvo3fEFM+TF0asm2RnQ8W9TFj7Dm2qS6AF/oUaKOUEK9U+tnbL0LdGh3FSk3\n",
        "gri+QoakxC28r7OaVZDyoHy9ptzK6vmy6gvT/1ciCP0oVVPdz9dE4bgD+zLQ+xW3\n",
        "gwzDojRfhE25NqVsZJzxoUb8QPo2UXP/Qu80Bo6XPfDaLq48Z13RKbTPToc/DO+6\n",
        "tq8RyjAb+aaO0zxlqVuHjU4DN8F4Z0HHOTft7hHOncPCAmrUfCG86CyADQ/RBXFB\n",
        "8q4OWrE7/QIDAQABo1MwUTAdBgNVHQ4EFgQUk/MgJWuJfhh3Qbx3FdZot89fyS0w\n",
        "HwYDVR0jBBgwFoAUk/MgJWuJfhh3Qbx3FdZot89fyS0wDwYDVR0TAQH/BAUwAwEB\n",
        "/zANBgkqhkiG9w0BAQsFAAOCAQEAgWLkp0YWMBBElLNc5/uVNAeJtBpVqDiwBTtA\n",
        "kLaYrJatYf34Hf57buAbjOFg51zj8Xk3zWuyq+G4BQj78rwSWuPGGRH0yIE5pC0w\n",
        "cr+NnCKEBdkY/NSRyCE7RAp9UC4uyXahw7FSwoKK3eHFDErP8SDdiEnM5tldeuUo\n",
        "WSqs/aS+hHlyA/jxvQHb6bslF3iXLgFFCCjckSaYC9uZX27JpQ//V7RXt9vDp8mF\n",
        "LFXvJV/iaJb0lUcIbUtgF0wQcvKARTRlguSvYBUef1RQzthocmGQyzPLin4OnKsY\n",
        "qOfgBtdPgMqD+JliI/OibvUslnwc2elSUCN+i5p7PhSEG23zPQ==\n",
        "-----END CERTIFICATE-----\n",
    );

    #[test]
    fn ecdsa_raw_to_der_passthrough_rsa() {
        let raw = b"\x01\x02\x03\x04";
        assert_eq!(ecdsa_raw_to_der(TokenKeyKind::Rsa, raw).unwrap(), raw);
    }

    #[test]
    fn ecdsa_raw_to_der_p256_roundtrip() {
        // Заведомо валидная пара R||S (64 байта).
        let raw = [7u8; 64];
        let der = ecdsa_raw_to_der(TokenKeyKind::EcdsaP256, &raw).unwrap();
        let parsed = p256::ecdsa::DerSignature::from_bytes(&der).expect("DER должен разбираться");
        assert_eq!(parsed.as_bytes(), der.as_slice());
    }

    #[test]
    fn ecdsa_raw_to_der_p384_roundtrip() {
        let raw = [9u8; 96];
        let der = ecdsa_raw_to_der(TokenKeyKind::EcdsaP384, &raw).unwrap();
        let parsed = p384::ecdsa::DerSignature::from_bytes(&der).expect("DER должен разбираться");
        assert_eq!(parsed.as_bytes(), der.as_slice());
    }

    #[test]
    fn ecdsa_raw_to_der_rejects_bad_len() {
        assert!(ecdsa_raw_to_der(TokenKeyKind::EcdsaP256, &[1u8; 10]).is_err());
        assert!(ecdsa_raw_to_der(TokenKeyKind::EcdsaP384, &[1u8; 10]).is_err());
    }

    #[test]
    fn parse_cert_file_pem_chain() {
        let pem = format!("{FIXTURE_CERT_PEM}{FIXTURE_CERT_PEM}");
        let ders = parse_cert_file(pem.as_bytes()).unwrap();
        assert_eq!(ders.len(), 2);
        for d in &ders {
            Certificate::from_der(d)
                .expect("каждый PEM-блок должен быть валидным DER-сертификатом");
        }
    }

    #[test]
    fn parse_cert_file_der_single() {
        // DER напрямую: тот же сертификат-фикстура, извлечённый из PEM.
        let pem_text = FIXTURE_CERT_PEM;
        let der_bytes = pem::parse_many(pem_text)
            .expect("фикстура декодируется")
            .into_iter()
            .next()
            .expect("ровно один блок")
            .into_contents();
        let ders = parse_cert_file(&der_bytes).unwrap();
        assert_eq!(ders, vec![der_bytes]);
    }

    #[test]
    fn parse_cert_file_rejects_garbage() {
        assert!(parse_cert_file(b"definitely not a cert").is_err());
        assert!(parse_cert_file(b"").is_err());
    }
}

#[cfg(test)]
mod ec_point_tests {
    use super::*;

    #[test]
    fn ec_point_bytes_unwraps_der_octet_string() {
        // Сырая SEC1-точка P-256: 04 || X || Y (65 байт).
        let point: Vec<u8> = std::iter::once(0x04)
            .chain(std::iter::repeat_n(0xAA, 64))
            .collect();
        assert_eq!(ec_point_bytes(&point), point);
        // DER OCTET STRING (0x04, len=0x41) с той же точкой — формат SoftHSM.
        let mut wrapped = vec![0x04, 0x41];
        wrapped.extend_from_slice(&point);
        assert_eq!(ec_point_bytes(&wrapped), point);
    }
}

#[cfg(test)]
mod gost_detect_tests {
    use super::*;

    /// Тип ГОСТ-ключа определяется по SPKI сертификата, а не по CKA_KEY_TYPE
    /// (криптоки не отдаёт вендорский `CKK_GOSTR3410*` в сравнимом виде).
    #[test]
    fn kind_from_cert_detects_gost2012_256() {
        let params = crate::gost::SelfSignedParams::new("Тест ГОСТ токен", 1);
        let identity = crate::gost::generate_identity(&params).expect("идентичность");
        assert_eq!(
            kind_from_cert(&identity.cert_der).expect("тип ключа"),
            TokenKeyKind::Gost256
        );
    }

    #[test]
    fn kind_from_cert_rejects_garbage() {
        let err = kind_from_cert(b"not a certificate").expect_err("ошибка ожидалась");
        assert!(format!("{err}").contains("сертификат"), "{err}");
    }

    /// Проверка подписи токена по сертификату: правильная подпись проходит,
    /// испорченная — нет. Это тот самый «самоконтроль перед документом».
    #[test]
    fn verify_gost_cert_signature_checks_digest() {
        let params = crate::gost::SelfSignedParams::new("Тест ГОСТ подпись", 1);
        let identity = crate::gost::generate_identity(&params).expect("идентичность");
        let data = b"payload for token signature check";

        let digest = openesign_gost::streebog256(data);
        let sig = openesign_gost::sign(
            &digest,
            &identity.secret,
            &openesign_gost::GOST_256_PARAM_SET_A,
            &mut rand::thread_rng(),
        );
        assert!(verify_gost_cert_signature(&identity.cert_der, data, &sig).expect("проверка"));
        assert!(!verify_gost_cert_signature(&identity.cert_der, b"other", &sig).expect("проверка"));

        // Чужая подпись (другой ключ) — тоже «не сходится», но без паники.
        let other = crate::gost::generate_identity(&params).expect("идентичность");
        let other_digest = openesign_gost::streebog256(data);
        let other_sig = openesign_gost::sign(
            &other_digest,
            &other.secret,
            &openesign_gost::GOST_256_PARAM_SET_A,
            &mut rand::thread_rng(),
        );
        assert!(
            !verify_gost_cert_signature(&identity.cert_der, data, &other_sig).expect("проверка")
        );

        // Неверная длина — явная ошибка, а не «false».
        assert!(verify_gost_cert_signature(&identity.cert_der, data, &[0u8; 10]).is_err());
    }
}
