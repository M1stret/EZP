//! ГОСТ-расширение PKCS#11: идентификаторы механизмов, типов ключей и атрибутов.
//!
//! Источники (сверены между собой — значения совпали):
//!
//! * ТК 26, «Расширение PKCS#11 для использования стандартов ГОСТ 34.12-2018,
//!   ГОСТ 34.13-2018, ГОСТ 34.10-2018, ГОСТ 34.11-2018» (Москва, 2024) —
//!   разделы 3.1 (`NSSCK_VENDOR_PKCS11_RU_TEAM`), 5.1 (`CKK_GOSTR3410_512`),
//!   5.4 (`CKM_GOSTR3411_2012_*`), 5.8 (`CKM_GOSTR3410_512_KEY_PAIR_GEN`),
//!   5.10 (`CKM_GOSTR3410_512`, `CKM_GOSTR3410_WITH_GOSTR3411_2012_*`);
//! * таблица механизмов в документации «Аладдин Р.Д.» (JaCarta PKCS#11) —
//!   те же числа для `512_KEY_PAIR_GEN = |0x005`, `512 = |0x006`,
//!   `WITH_GOSTR3411_2012_256 = |0x008`, `_512 = |0x009`, `GOSTR3411_2012_256 = |0x012`,
//!   `_512 = |0x013`, `_HMAC = |0x014`, `|0x015`;
//! * базовые (не вендорские) значения ГОСТ-механизмов и типов ключей — PKCS#11
//!   v2.40: `CKK_GOSTR3410 = 0x30`, `CKA_GOST{R3410,R3411,28147}_PARAMS =
//!   0x250…0x252`, `CKM_GOSTR3410 = 0x1201`, `CKM_GOSTR3411 = 0x1210`.
//!
//! ## Почему часть значений «вендорская»
//!
//! ГОСТ 2012 не попал в базовый набор PKCS#11, поэтому ТК 26 выделил собственное
//! пространство: `CK_VENDOR_PKCS11_RU_TEAM_TC26 = 0xD4321000`
//! (`0x80000000 | 0x54321000`). Всё, что относится к 512-битному ГОСТ и к
//! Стрибогу-2012, лежит в этом диапазоне — то есть формально это «вендорские»
//! механизмы, и модуль обязан их рекламировать в `C_GetMechanismList`.
//!
//! ## Формат подписи
//!
//! PKCS#11 v2.30 §2.14 (ГОСТ Р 34.10-2001) задаёт подпись как 64 байта —
//! конкатенацию `s` и `r`, каждая по 32 байта **big-endian**. ТК 26 сохраняет
//! ту же конвенцию для 256-битного ГОСТ 2012, а для 512 бит — 128 байт
//! (`s‖r` по 64 байта). Это ровно то, что требует RFC 9215 §2 для CMS, поэтому
//! байты токена можно класть в подпись без перестановок. Тем не менее
//! [`super::pkcs11`] после подписи **проверяет** результат своим верификатором
//! и, если порядок оказался обратным (встречается у части реализаций),
//! переставляет половины и сообщает об этом — молча подписывать «как получилось»
//! нельзя.

use std::fmt;

/// База вендорского пространства ТК 26: `0x80000000 | 0x54321000`.
pub const NSSCK_VENDOR_PKCS11_RU_TEAM: u64 = 0xD432_1000;

/// То же значение под именем из документа ТК 26.
pub const CK_VENDOR_PKCS11_RU_TEAM_TC26: u64 = NSSCK_VENDOR_PKCS11_RU_TEAM;

// ---------------------------------------------------------------------------
// Типы ключей (CKA_KEY_TYPE)
// ---------------------------------------------------------------------------

/// ГОСТ Р 34.10-2012, 256 бит (базовое значение PKCS#11 v2.40; алиас
/// `CKK_GOSTR3410_256`).
pub const CKK_GOSTR3410: u64 = 0x0000_0030;

/// ГОСТ Р 34.10-2012, 512 бит (ТК 26, раздел 5.1: `|0x003`).
pub const CKK_GOSTR3410_512: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x003;

// ---------------------------------------------------------------------------
// Атрибуты объектов
// ---------------------------------------------------------------------------

/// OID параметров кривой (`CKA_GOSTR3410_PARAMS`).
pub const CKA_GOSTR3410_PARAMS: u64 = 0x0000_0250;
/// OID параметров хэш-функции (`CKA_GOSTR3411_PARAMS`).
pub const CKA_GOSTR3411_PARAMS: u64 = 0x0000_0251;
/// OID параметров ГОСТ 28147-89 (`CKA_GOST28147_PARAMS`).
pub const CKA_GOST28147_PARAMS: u64 = 0x0000_0252;

// ---------------------------------------------------------------------------
// Механизмы подписи
// ---------------------------------------------------------------------------

/// Подпись предвычисленного 32-байтного хэш-кода ГОСТ Р 34.10-2012 (256 бит).
///
/// Базовое значение PKCS#11 v2.40 (`0x1201`); ТК 26 называет его же
/// `CKM_GOSTR3410_256`. Ниже `CKM_VENDOR_DEFINED`, поэтому `cryptoki` 0.12 не
/// даёт собрать такой механизм — используем комбинированный
/// [`CKM_GOSTR3410_WITH_GOSTR3411_2012_256`].
pub const CKM_GOSTR3410: u64 = 0x0000_1201;

/// Подпись 64-байтного хэш-кода ГОСТ Р 34.10-2012 (512 бит). ТК 26, раздел 5.10.
pub const CKM_GOSTR3410_512: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x006;

/// Генерация ключевой пары ГОСТ Р 34.10-2012 (512 бит). ТК 26, раздел 5.8.
pub const CKM_GOSTR3410_512_KEY_PAIR_GEN: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x005;

/// Стрибог-256 + подпись ГОСТ 2012-256 по входным данным (хэширует сам модуль).
/// ТК 26, раздел 5.10.
pub const CKM_GOSTR3410_WITH_GOSTR3411_2012_256: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x008;

/// Стрибог-512 + подпись ГОСТ 2012-512 по входным данным. ТК 26, раздел 5.10.
pub const CKM_GOSTR3410_WITH_GOSTR3411_2012_512: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x009;

/// Хэширование Стрибог-256 (`C_DigestInit`). ТК 26, раздел 5.4.
pub const CKM_GOSTR3411_2012_256: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x012;

/// Хэширование Стрибог-512 (`C_DigestInit`). ТК 26, раздел 5.4.
pub const CKM_GOSTR3411_2012_512: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x013;

/// HMAC на Стрибоге-256 (`C_SignInit`). ТК 26, раздел 5.5.
pub const CKM_GOSTR3411_2012_256_HMAC: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x014;

/// HMAC на Стрибоге-512 (`C_SignInit`). ТК 26, раздел 5.5.
pub const CKM_GOSTR3411_2012_512_HMAC: u64 = CK_VENDOR_PKCS11_RU_TEAM_TC26 | 0x015;

/// Длина подписи ГОСТ Р 34.10-2012-256 на проводе (`s‖r`, по 32 байта).
pub const GOST256_SIGNATURE_LEN: usize = 64;

/// Длина подписи ГОСТ Р 34.10-2012-512 на проводе (`s‖r`, по 64 байта).
pub const GOST512_SIGNATURE_LEN: usize = 128;

/// Что модуль умеет из ГОСТ-подписи — по его `C_GetMechanismList`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GostMechanisms {
    /// Есть комбинированный Стрибог-256 + подпись 2012-256.
    pub sign_256: bool,
    /// Есть комбинированный Стрибог-512 + подпись 2012-512.
    pub sign_512: bool,
    /// Есть «сырой» `CKM_GOSTR3410` (подпись готового хэш-кода, 256 бит).
    pub raw_sign_256: bool,
    /// Есть `CKM_GOSTR3410_512` (подпись готового хэш-кода, 512 бит).
    pub raw_sign_512: bool,
    /// Есть хэширование Стрибог-256 на токене.
    pub digest_256: bool,
    /// Есть хэширование Стрибог-512 на токене.
    pub digest_512: bool,
}

impl GostMechanisms {
    /// Разобрать список механизмов модуля (значения `CK_MECHANISM_TYPE`).
    pub fn from_list(mechanisms: &[u64]) -> Self {
        let has = |m: u64| mechanisms.contains(&m);
        Self {
            sign_256: has(CKM_GOSTR3410_WITH_GOSTR3411_2012_256),
            sign_512: has(CKM_GOSTR3410_WITH_GOSTR3411_2012_512),
            raw_sign_256: has(CKM_GOSTR3410),
            raw_sign_512: has(CKM_GOSTR3410_512),
            digest_256: has(CKM_GOSTR3411_2012_256),
            digest_512: has(CKM_GOSTR3411_2012_512),
        }
    }

    /// Есть ли хоть что-то ГОСТ-шное (для диагностики «токен вообще не ГОСТ»).
    pub fn any(&self) -> bool {
        self.sign_256
            || self.sign_512
            || self.raw_sign_256
            || self.raw_sign_512
            || self.digest_256
            || self.digest_512
    }

    /// Можем ли подписывать 256-битным ГОСТ-ключом этим модулем.
    pub fn can_sign_256(&self) -> bool {
        self.sign_256
    }

    /// Можем ли подписывать 512-битным ГОСТ-ключом этим модулем.
    pub fn can_sign_512(&self) -> bool {
        self.sign_512
    }

    /// Человекочитаемая сводка для `token-info` и `doctor`.
    pub fn summary(&self) -> String {
        if !self.any() {
            return "ГОСТ-механизмов нет (модуль поддерживает только RSA/ECDSA)".to_string();
        }
        let mark = |ok: bool| if ok { "есть" } else { "нет" };
        format!(
            "подпись 2012-256: {}; подпись 2012-512: {}; Стрибог-256: {}; Стрибог-512: {}",
            mark(self.sign_256),
            mark(self.sign_512),
            mark(self.digest_256),
            mark(self.digest_512)
        )
    }
}

/// Каким механизмом подписывать и сколько байт ждать на выходе.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GostSigningPlan {
    /// `CK_MECHANISM_TYPE`.
    pub mechanism: u64,
    /// Ожидаемая длина подписи (`s‖r`).
    pub signature_len: usize,
    /// Нужно ли сначала посчитать Стрибог самим (некомбинированный механизм).
    pub prehash_locally: bool,
}

impl fmt::Display for GostSigningPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "механизм {:#010x}, подпись {} байт{}",
            self.mechanism,
            self.signature_len,
            if self.prehash_locally {
                ", хэш считается локально"
            } else {
                ", хэширует токен"
            }
        )
    }
}

/// Выбрать механизм подписи для ГОСТ-ключа данной длины.
///
/// Приоритет — комбинированный механизм (`Стрибог + подпись`): он есть в
/// вендорском диапазоне, поэтому его можно собрать через `cryptoki`, и он
/// избавляет от передачи хэша отдельным вызовом. Если модуль умеет только
/// «сырой» механизм, возвращается ошибка с объяснением: `cryptoki` 0.12 не
/// позволяет собрать `CKM_GOSTR3410` (значение ниже `CKM_VENDOR_DEFINED`), и
/// притворяться, что подпись удалась, нельзя.
pub fn plan_for_256(mechs: &GostMechanisms) -> Result<GostSigningPlan, String> {
    if mechs.sign_256 {
        return Ok(GostSigningPlan {
            mechanism: CKM_GOSTR3410_WITH_GOSTR3411_2012_256,
            signature_len: GOST256_SIGNATURE_LEN,
            prehash_locally: false,
        });
    }
    if mechs.raw_sign_256 {
        return Err(
            "модуль умеет только CKM_GOSTR3410 (подпись готового хэш-кода), а библиотека \
             cryptoki 0.12 не даёт собрать механизм со значением ниже CKM_VENDOR_DEFINED; \
             нужен модуль с CKM_GOSTR3410_WITH_GOSTR3411_2012_256 \
             (Rutoken ЭЦП 2.0, JaCarta ГОСТ, КриптоПро CSP)"
                .to_string(),
        );
    }
    Err("модуль не рекламирует ни одного механизма подписи ГОСТ 2012-256".to_string())
}

/// То же для 512-битного ключа.
pub fn plan_for_512(mechs: &GostMechanisms) -> Result<GostSigningPlan, String> {
    if mechs.sign_512 {
        return Ok(GostSigningPlan {
            mechanism: CKM_GOSTR3410_WITH_GOSTR3411_2012_512,
            signature_len: GOST512_SIGNATURE_LEN,
            prehash_locally: false,
        });
    }
    if mechs.raw_sign_512 {
        return Err(
            "модуль умеет только CKM_GOSTR3410_512 (подпись готового хэш-кода); \
             поддержка «сырого» механизма в OpenESign пока не включена — нужен модуль \
             с CKM_GOSTR3410_WITH_GOSTR3411_2012_512"
                .to_string(),
        );
    }
    Err("модуль не рекламирует ни одного механизма подписи ГОСТ 2012-512".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_base_matches_spec() {
        // 0x80000000 | 0x54321000
        assert_eq!(NSSCK_VENDOR_PKCS11_RU_TEAM, 0x8000_0000 | 0x5432_1000);
        assert_eq!(CK_VENDOR_PKCS11_RU_TEAM_TC26, NSSCK_VENDOR_PKCS11_RU_TEAM);
        // Вендорский CKK обязан лежать в диапазоне vendor-defined.
        const { assert!(CKK_GOSTR3410_512 >= 0x8000_0000) };
    }

    #[test]
    fn constants_match_published_values() {
        // ТК 26 §5.1, §5.4, §5.8, §5.10 и таблица механизмов JaCarta.
        assert_eq!(CKK_GOSTR3410, 0x30);
        assert_eq!(CKK_GOSTR3410_512, 0xD432_1003);
        assert_eq!(CKM_GOSTR3410_512_KEY_PAIR_GEN, 0xD432_1005);
        assert_eq!(CKM_GOSTR3410_512, 0xD432_1006);
        assert_eq!(CKM_GOSTR3410_WITH_GOSTR3411_2012_256, 0xD432_1008);
        assert_eq!(CKM_GOSTR3410_WITH_GOSTR3411_2012_512, 0xD432_1009);
        assert_eq!(CKM_GOSTR3411_2012_256, 0xD432_1012);
        assert_eq!(CKM_GOSTR3411_2012_512, 0xD432_1013);
        assert_eq!(CKM_GOSTR3411_2012_256_HMAC, 0xD432_1014);
        assert_eq!(CKM_GOSTR3411_2012_512_HMAC, 0xD432_1015);
        // Базовые значения PKCS#11 v2.40.
        assert_eq!(CKM_GOSTR3410, 0x1201);
        assert_eq!(CKA_GOSTR3410_PARAMS, 0x250);
        assert_eq!(CKA_GOSTR3411_PARAMS, 0x251);
        assert_eq!(CKA_GOST28147_PARAMS, 0x252);
    }

    #[test]
    fn mechanism_list_is_parsed() {
        let all = [
            CKM_GOSTR3410_WITH_GOSTR3411_2012_256,
            CKM_GOSTR3410_WITH_GOSTR3411_2012_512,
            CKM_GOSTR3410,
            CKM_GOSTR3411_2012_256,
        ];
        let m = GostMechanisms::from_list(&all);
        assert!(m.sign_256 && m.sign_512 && m.raw_sign_256 && m.digest_256);
        assert!(!m.raw_sign_512 && !m.digest_512);
        assert!(m.any());
        assert!(m.summary().contains("Стрибог-256: есть"));

        let none = GostMechanisms::from_list(&[0x0000_0108, 0x0000_0104]);
        assert!(!none.any());
        assert!(none.summary().contains("ГОСТ-механизмов нет"));
    }

    #[test]
    fn signing_plan_prefers_combined_mechanism() {
        let combined = GostMechanisms {
            sign_256: true,
            ..Default::default()
        };
        let plan = plan_for_256(&combined).expect("комбинированный механизм");
        assert_eq!(plan.mechanism, CKM_GOSTR3410_WITH_GOSTR3411_2012_256);
        assert_eq!(plan.signature_len, 64);
        assert!(!plan.prehash_locally);
        assert!(plan.to_string().contains("хэширует токен"));

        let plan512 = plan_for_512(&GostMechanisms {
            sign_512: true,
            ..Default::default()
        })
        .expect("механизм 512");
        assert_eq!(plan512.mechanism, CKM_GOSTR3410_WITH_GOSTR3411_2012_512);
        assert_eq!(plan512.signature_len, 128);
    }

    #[test]
    fn raw_only_module_gives_actionable_error() {
        let raw_only = GostMechanisms {
            raw_sign_256: true,
            ..Default::default()
        };
        let err = plan_for_256(&raw_only).expect_err("без комбинированного механизма — отказ");
        assert!(
            err.contains("CKM_GOSTR3410_WITH_GOSTR3411_2012_256"),
            "{err}"
        );

        let nothing = GostMechanisms::default();
        assert!(plan_for_256(&nothing).is_err());
        assert!(plan_for_512(&nothing).is_err());
    }
}
