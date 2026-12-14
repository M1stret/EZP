//! Параметры кривых ГОСТ Р 34.10-2012 (длина 256 бит).
//!
//! Кривая: `y² = x³ + a·x + b (mod p)`; подпись живёт в подгруппе простого
//! порядка `q`, порождённой базовой точкой `P = (base_x, base_y)`.
//!
//! Константы хранятся как 32-байтовые **big-endian** значения — ровно так, как
//! они опубликованы в RFC 7836 / RFC 7091. Это только представление чисел:
//! порядок байтов подписи и ключей задаётся отдельно (RFC 9215) и к константам
//! отношения не имеет.

use num_bigint::BigUint;

use crate::point::Point;

/// Разбор 64 hex-символов в 32 байта на этапе компиляции.
const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(b.len() == 64, "ожидалось 64 hex-символа");

    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("недопустимый hex-символ"),
        }
    }

    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = nibble(b[2 * i]) * 16 + nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// Параметры кривой (константы — big-endian).
#[derive(Clone, Copy, Debug)]
pub struct CurveParams {
    /// Модуль поля.
    pub p: [u8; 32],
    /// Коэффициент `a`.
    pub a: [u8; 32],
    /// Коэффициент `b`.
    pub b: [u8; 32],
    /// Порядок подгруппы (простое число).
    pub q: [u8; 32],
    /// X базовой точки.
    pub base_x: [u8; 32],
    /// Y базовой точки.
    pub base_y: [u8; 32],
}

impl CurveParams {
    const fn new(
        p: &str,
        a: &str,
        b: &str,
        q: &str,
        base_x: &str,
        base_y: &str,
    ) -> Self {
        Self {
            p: hex32(p),
            a: hex32(a),
            b: hex32(b),
            q: hex32(q),
            base_x: hex32(base_x),
            base_y: hex32(base_y),
        }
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

/// Big-endian байты → число.
pub(crate) fn be(bytes: &[u8; 32]) -> BigUint {
    BigUint::from_bytes_be(bytes)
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
