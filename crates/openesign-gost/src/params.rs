//! Параметры кривых ГОСТ Р 34.10-2012 (длина 256 и 512 бит).
//!
//! Кривая: `y² = x³ + a·x + b (mod p)`; подпись живёт в подгруппе простого
//! порядка `q`, порождённой базовой точкой `P = (base_x, base_y)`.
//!
//! Константы хранятся как **big-endian** значения, выровненные вправо в массиве
//! 64 байта (для 256-битных наборов левые 32 байта — нули). Это только
//! представление чисел: порядок байтов подписи и ключей задаётся отдельно
//! (RFC 9215) и к константам отношения не имеет.

use num_bigint::BigUint;

use crate::point::Point;

/// Максимальная длина значения в байтах (512-битные наборы).
pub(crate) const MAX_LEN: usize = 64;

/// Разбор hex-строки в 32 байта на этапе компиляции.
const fn hex32(s: &str) -> [u8; 32] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("недопустимый hex-символ"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 64, "ожидалось 64 hex-символа");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nibble(b[2 * i]) * 16 + nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// Разбор hex-строки в 64 байта на этапе компиляции.
const fn hex64(s: &str) -> [u8; 64] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("недопустимый hex-символ"),
        }
    }
    let b = s.as_bytes();
    assert!(b.len() == 128, "ожидалось 128 hex-символов");
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 64 {
        out[i] = nibble(b[2 * i]) * 16 + nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// Дополнить 32-байтное big-endian значение нулями слева до 64 байт.
const fn pad32(v: [u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < 32 {
        out[32 + i] = v[i];
        i += 1;
    }
    out
}

/// Параметры кривой — big-endian значения, выровненные вправо в 64 байта.
#[derive(Clone, Copy, Debug)]
pub struct CurveParams {
    /// Длина одного значения в байтах: 32 для 256-бит, 64 для 512.
    pub field_len: usize,
    /// Модуль поля.
    pub p: [u8; MAX_LEN],
    /// Коэффициент `a`.
    pub a: [u8; MAX_LEN],
    /// Коэффициент `b`.
    pub b: [u8; MAX_LEN],
    /// Порядок подгруппы (простое число).
    pub q: [u8; MAX_LEN],
    /// X базовой точки.
    pub base_x: [u8; MAX_LEN],
    /// Y базовой точки.
    pub base_y: [u8; MAX_LEN],
}

impl CurveParams {
    /// 256-битный набор: 32-байтные hex-константы, дополненные нулями слева.
    const fn new(p: &str, a: &str, b: &str, q: &str, base_x: &str, base_y: &str) -> Self {
        Self {
            field_len: 32,
            p: pad32(hex32(p)),
            a: pad32(hex32(a)),
            b: pad32(hex32(b)),
            q: pad32(hex32(q)),
            base_x: pad32(hex32(base_x)),
            base_y: pad32(hex32(base_y)),
        }
    }

    /// 512-битный набор: 64-байтные hex-константы.
    const fn new512(p: &str, a: &str, b: &str, q: &str, base_x: &str, base_y: &str) -> Self {
        Self {
            field_len: 64,
            p: hex64(p),
            a: hex64(a),
            b: hex64(b),
            q: hex64(q),
            base_x: hex64(base_x),
            base_y: hex64(base_y),
        }
    }

    /// Длина подписи на проводе: `2 × field_len` (RFC 9215 §2).
    pub const fn signature_len(&self) -> usize {
        2 * self.field_len
    }

    /// Рабочий контекст: числа `BigUint` и базовая точка.
    ///
    /// Считается один раз на операцию подписи/проверки, чтобы не разбирать
    /// константы на каждом шаге арифметики.
    pub fn ctx(&self) -> Ctx {
        Ctx {
            p: be(&self.p),
            a: be(&self.a),
            b: be(&self.b),
            q: be(&self.q),
            base: Point {
                x: be(&self.base_x),
                y: be(&self.base_y),
            },
        }
    }

    /// Базовая точка в виде [`Point`].
    pub fn base_point(&self) -> Point {
        Point {
            x: be(&self.base_x),
            y: be(&self.base_y),
        }
    }
}

/// Big-endian байты (до 64) → число.
pub(crate) fn be(bytes: &[u8; MAX_LEN]) -> BigUint {
    BigUint::from_bytes_be(bytes)
}

/// Число → `len` байт big-endian (дополняется нулями слева).
pub(crate) fn be_n(v: &BigUint, len: usize) -> Vec<u8> {
    let raw = v.to_bytes_be();
    let mut out = vec![0u8; len];
    if raw.len() >= len {
        out.copy_from_slice(&raw[raw.len() - len..]);
    } else {
        out[len - raw.len()..].copy_from_slice(&raw);
    }
    out
}

/// Число → 32 байта big-endian (дополняется нулями слева).
pub(crate) fn be32(v: &BigUint) -> [u8; 32] {
    let raw = v.to_bytes_be();
    let mut out = [0u8; 32];
    let n = raw.len().min(32);
    out[32 - n..].copy_from_slice(&raw[raw.len() - n..]);
    out
}

/// Контекст арифметики: модули `p` и `q`, коэффициенты и базовая точка.
#[derive(Clone, Debug)]
pub struct Ctx {
    pub p: BigUint,
    pub a: BigUint,
    pub b: BigUint,
    pub q: BigUint,
    pub base: Point,
}

impl Ctx {
    /// Сложение по модулю `p`.
    pub(crate) fn fadd(&self, x: &BigUint, y: &BigUint) -> BigUint {
        (x + y) % &self.p
    }

    /// Вычитание по модулю `p`.
    pub(crate) fn fsub(&self, x: &BigUint, y: &BigUint) -> BigUint {
        (x + &self.p - (y % &self.p)) % &self.p
    }

    /// Умножение по модулю `p`.
    pub(crate) fn fmul(&self, x: &BigUint, y: &BigUint) -> BigUint {
        (x * y) % &self.p
    }

    /// Обратный элемент по модулю `p` (малая теорема Ферма: `p` простое).
    pub(crate) fn finv(&self, x: &BigUint) -> BigUint {
        let exponent = &self.p - 2u32;
        x.modpow(&exponent, &self.p)
    }

    /// Сложение по модулю `q`.
    pub(crate) fn qadd(&self, x: &BigUint, y: &BigUint) -> BigUint {
        (x + y) % &self.q
    }

    /// Вычитание по модулю `q`.
    pub(crate) fn qsub(&self, x: &BigUint, y: &BigUint) -> BigUint {
        (x + &self.q - (y % &self.q)) % &self.q
    }

    /// Умножение по модулю `q`.
    pub(crate) fn qmul(&self, x: &BigUint, y: &BigUint) -> BigUint {
        (x * y) % &self.q
    }

    /// Обратный элемент по модулю `q` (`q` простое).
    pub(crate) fn qinv(&self, x: &BigUint) -> BigUint {
        let exponent = &self.q - 2u32;
        x.modpow(&exponent, &self.q)
    }

    /// `x mod q`.
    pub(crate) fn qmod(&self, x: &BigUint) -> BigUint {
        x % &self.q
    }
}

/// `id-tc26-gost-3410-2012-256-paramSetA` — RFC 7836, приложение A.2.
///
/// OID набора параметров: `1.2.643.7.1.2.1.1.1` (см. [`PARAM_SET_A_OID`]).
///
/// Кофактор этой кривой в доступных источниках формально не подтверждён и
/// нигде не используется: принадлежность подгруппе проверяется как `q·Q == ∞`.
pub const GOST_256_PARAM_SET_A: CurveParams = CurveParams::new(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97",
    "C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335",
    "295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513",
    "400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67",
    "91E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28",
    "32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C",
);

/// `id-tc26-gost-3410-2012-512-paramSetA` — набор параметров для ГОСТ Р 34.10-2012
/// с длиной 512 бит.
///
/// Константы сверены по двум независимым реализациям и совпали побайтово:
/// `gostcrypto` (`CURVES_R_1323565_1_024_2019`) и `gost-engine`
/// (`gost_params.c`, коммит `efe49cc4`). Базовая точка: `x = 3`.
///
/// `a = p − 3` — в этом наборе кривая в короткой форме Вейерштрасса.
pub const GOST_512_PARAM_SET_A: CurveParams = CurveParams::new512(
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
     FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7",
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
     FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC4",
    "E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265\
     EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760",
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
     27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275",
    "0000000000000000000000000000000000000000000000000000000000000000\
     0000000000000000000000000000000000000000000000000000000000000003",
    "7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921\
     DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4",
);

/// OID набора параметров `paramSetA` (RFC 9215 §4.2).
///
/// DER: `06 09 2A 85 03 07 01 02 01 01 01`.
pub const PARAM_SET_A_OID: &str = "1.2.643.7.1.2.1.1.1";

/// Тестовая кривая из RFC 7091 §7 (приложение A.1).
///
/// **Не** `paramSetA` и для реальных подписей не годится: нужна как независимый
/// эталон, на ней опубликованы контрольные примеры подписи. Базовая точка
/// `x_p = 2`; корректность `y_p` и точки подтверждена KAT подписи RFC 7091 §7.
#[cfg(test)]
pub(crate) const RFC7091_TEST_CURVE: CurveParams = CurveParams::new(
    "8000000000000000000000000000000000000000000000000000000000000431",
    "0000000000000000000000000000000000000000000000000000000000000007",
    "5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E",
    "8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3",
    "0000000000000000000000000000000000000000000000000000000000000002",
    "08E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8",
);
