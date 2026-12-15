//! Подпись и проверка по ГОСТ Р 34.10-2012 (длина 256 бит).
//!
//! ## Порядок байтов — окончательные решения
//!
//! **α (хэш как число).** `α = int(digest, 'little') mod q`: первый октет
//! дайджеста — **младший**.
//!
//! Обоснование (RFC 7091 §5.3 и §6.1): двоичный вектор `H = (α_{l−1}, …, α_0)`,
//! «low-order bits are placed on the right-hand side of the notation, while the
//! high-order ones are placed on the left-hand side», `α = Σ αᵢ·2ⁱ`. Векторы в
//! ГОСТ печатаются от старшего к младшему, то есть печатный порядок байтов
//! **обратен** порядку октетов, который отдают реализации (это же видно на
//! Стрибоге: см. `M2_RFC`/`M2_HASH_RFC` в `lib.rs` — RFC печатает и сообщение,
//! и хэш в обратном порядке). Отсюда `α = int_be(печатный порядок) =
//! int_le(октеты)`, и `gost-engine` делает ровно это: `BN_lebin2bn`.
//!
//! **История.** До 2026-12-14 здесь стояло `from_bytes_be` с комментарием
//! «менять нельзя»; независимая проверка третьим арбитром (OpenSSL +
//! `gost-engine`, см. `docs/ZADACHA2_INTEROP.md` §10) показала, что такая
//! подпись не проверяется ни одним CryptoPro-совместимым стеком. Первые два
//! арбитра (`наш код` и `gostcrypto`) ошибались одинаково, поэтому «интероп»
//! был зелёным.
//!
//! **Подпись на проводе** (RFC 9215 §2): 64 байта `BE(s) ‖ BE(r)` — сначала
//! 32 байта `s`, затем 32 байта `r`. Именно это возвращает [`sign`].
//!
//! **Скаляр закрытого ключа** (RFC 9548 §5.3, PKCS#8): 32 байта **little-endian**.
//! **Открытый ключ** (RFC 9215 §4.3): `LE(x) ‖ LE(y)`, 64 байта.
//!
//! ## Область применения
//!
//! УНЭП, не УКЭП: программный ключ, реализация не constant-time.

use crate::params::{be32, be_n, Ctx, CurveParams};
use crate::point::{self, Point};
use crate::{GostError, Result, GOST_256_PARAM_SET_A};
use num_bigint::BigUint;
use rand_core::CryptoRngCore;
use zeroize::Zeroize;

/// Длина дайджеста, байт (Стрибог-256).
pub const DIGEST_LEN: usize = 32;
/// Длина скаляра ключа, байт.
pub const KEY_LEN: usize = 32;
/// Длина подписи на проводе, байт (`s ‖ r`).
pub const SIGNATURE_LEN: usize = 64;
/// Длина дайджеста для 512-битного варианта (Стрибог-512).
pub const DIGEST_LEN_512: usize = 64;
/// Длина скаляра ключа для 512-битного варианта.
pub const KEY_LEN_512: usize = 64;
/// Длина подписи 512-битного варианта (`BE(s) ‖ BE(r)`, по 64 байта).
pub const SIGNATURE_LEN_512: usize = 128;

/// OID подписи `id-tc26-signwithdigest-gost3410-12-256` (RFC 9215 §2);
/// параметры алгоритма обязаны быть опущены.
///
/// DER: `06 08 2A 85 03 07 01 01 03 02`.
pub const SIGN_256_OID: &str = "1.2.643.7.1.1.3.2";

/// OID открытого ключа `id-tc26-gost3410-12-256` (RFC 9215 §4.1).
pub const PUBLIC_KEY_256_OID: &str = "1.2.643.7.1.1.1.1";

/// `α = int(digest, 'little') mod q` — RFC 7091 §5.3, §6.1.
///
/// Дайджест читается как little-endian: первый октет — младший. Обоснование —
/// в док-комментарии модуля; кратко: печатный порядок ГОСТ обратен порядку
/// октетов, поэтому `int_le(октеты) = int_be(печатный вектор)`, и так же
/// считает `gost-engine` (`BN_lebin2bn`).
pub fn digest_to_e(digest: &[u8; DIGEST_LEN], c: &CurveParams) -> BigUint {
    digest_to_e_slice(digest, c)
}

/// `α = int(digest, 'little') mod q` для дайджеста любой длины (32 или 64 байта).
///
/// Единственная реализация α на весь крейт: и 256-, и 512-битные подписи
/// проходят через неё, чтобы конвенция не разъехалась (историю см. в шапке
/// модуля и `docs/ZADACHA2_INTEROP.md` §10).
pub fn digest_to_e_slice(digest: &[u8], c: &CurveParams) -> BigUint {
    let ctx = c.ctx();
    ctx.qmod(&BigUint::from_bytes_le(digest))
}

fn one() -> BigUint {
    BigUint::from(1u32)
}

/// Закрытый ключ — скаляр `d ∈ [1, q−1]`, хранится little-endian, длина — по
/// набору параметров (32 байта для 256, 64 для 512; это же содержимое PKCS#8,
/// RFC 9548 §5.3).
///
/// Байты затираются при разрушении.
#[derive(Clone)]
pub struct SecretKey {
    d_le: Vec<u8>,
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        self.d_le.zeroize();
    }
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretKey(<скрыт>)")
    }
}

impl SecretKey {
    /// Скаляр из 32 байт little-endian (формат PKCS#8, только 256-битный набор).
    pub fn from_le_bytes(bytes: &[u8; KEY_LEN], c: &CurveParams) -> Result<Self> {
        Self::from_le_slice(bytes, c)
    }

    /// Скаляр из произвольной длины little-endian (32 или 64 байта).
    ///
    /// Длина обязана совпадать с набором параметров: скаляр 256 ≠ скаляр 512.
    pub fn from_le_slice(bytes: &[u8], c: &CurveParams) -> Result<Self> {
        if bytes.len() != c.field_len {
            return Err(GostError::BadScalar);
        }
        let d = BigUint::from_bytes_le(bytes);
        if d < one() || d >= c.ctx().q {
            return Err(GostError::BadScalar);
        }
        Ok(Self {
            d_le: bytes.to_vec(),
        })
    }

    /// Скаляр из big-endian байт той же длины, что и набор параметров.
    pub fn from_be_slice(bytes: &[u8], c: &CurveParams) -> Result<Self> {
        let mut le = bytes.to_vec();
        le.reverse();
        Self::from_le_slice(&le, c)
    }

    /// Скаляр из 32 байт big-endian (для сверки с RFC и диагностики).
    pub fn from_be_bytes(bytes: &[u8; KEY_LEN], c: &CurveParams) -> Result<Self> {
        Self::from_be_slice(bytes, c)
    }

    /// 32 байта little-endian — ровно содержимое PKCS#8 (`privateKey`).
    pub fn to_le_bytes(&self) -> [u8; KEY_LEN] {
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(&self.d_le);
        out
    }

    /// Байты little-endian произвольной длины (32 или 64).
    pub fn to_le_vec(&self) -> Vec<u8> {
        self.d_le.clone()
    }

    /// 32 байта big-endian (только диагностика/сверка с RFC).
    pub fn to_be_bytes(&self) -> [u8; KEY_LEN] {
        let mut be = self.to_le_bytes();
        be.reverse();
        be
    }

    /// Случайный скаляр из `[1, q−1]` для набора параметров `c`.
    pub fn generate(c: &CurveParams, rng: &mut impl CryptoRngCore) -> Self {
        let ctx = c.ctx();
        let len = c.field_len;
        loop {
            let mut buf = vec![0u8; len];
            rng.fill_bytes(&mut buf);
            let d = BigUint::from_bytes_be(&buf);
            if d >= one() && d < ctx.q {
                let mut le = vec![0u8; len];
                let raw = d.to_bytes_le();
                le[..raw.len()].copy_from_slice(&raw);
                buf.zeroize();
                return Self { d_le: le };
            }
            buf.zeroize();
        }
    }

    fn scalar(&self) -> BigUint {
        BigUint::from_bytes_le(&self.d_le)
    }

    /// Открытый ключ `Q = d·P`.
    pub fn public_key(&self, c: &CurveParams) -> PublicKey {
        let ctx = c.ctx();
        let mut q = point::mul(&self.scalar(), &ctx.base, &ctx)
            .expect("порядок q простой, d ≠ 0 ⇒ d·P ≠ ∞");
        // Координаты приводим к нормальному виду (они уже < p).
        q.x %= &ctx.p;
        q.y %= &ctx.p;
        PublicKey { point: q }
    }
}

/// Открытый ключ `Q`; проверен: точка на кривой и `q·Q == ∞`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    point: Point,
}

impl PublicKey {
    /// Открытый ключ из `LE(x) ‖ LE(y)` (RFC 9215 §4.3) с полной проверкой.
    ///
    /// Кофактор не используется (он не подтверждён); вместо него проверка
    /// `q·Q == ∞`: порядок `q` простой и `Q ≠ ∞`, значит порядок `Q` равен `q`.
    pub fn from_octets_le(octets: &[u8; 64], c: &CurveParams) -> Result<Self> {
        Self::from_octets_slice(octets, c)
    }

    /// То же для произвольной длины: `2 × field_len` байт `LE(x) ‖ LE(y)`.
    ///
    /// Для 512-битного набора это 128 байт. Длина проверяется: подсунуть
    /// 64-байтную точку в 512-битный набор нельзя.
    pub fn from_octets_slice(octets: &[u8], c: &CurveParams) -> Result<Self> {
        let len = c.field_len;
        if octets.len() != 2 * len {
            return Err(GostError::PointNotOnCurve);
        }
        let ctx = c.ctx();

        let mut x_le = octets[..len].to_vec();
        let mut y_le = octets[len..].to_vec();
        x_le.reverse();
        y_le.reverse();

        let point = Point {
            x: BigUint::from_bytes_be(&x_le),
            y: BigUint::from_bytes_be(&y_le),
        };

        if point.x >= ctx.p || point.y >= ctx.p || !point.on_curve(&ctx) {
            return Err(GostError::PointNotOnCurve);
        }
        if !point::is_infinity(point::mul(&ctx.q, &point, &ctx)) {
            return Err(GostError::NotInSubgroup);
        }
        Ok(Self { point })
    }

    /// Открытый ключ из координат big-endian (`[u8;32]`, как в RFC 9215 D.2).
    pub fn from_coords_be(x: &[u8; 32], y: &[u8; 32], c: &CurveParams) -> Result<Self> {
        let mut x_le = *x;
        let mut y_le = *y;
        x_le.reverse();
        y_le.reverse();
        let mut octets = [0u8; 64];
        octets[..KEY_LEN].copy_from_slice(&x_le);
        octets[KEY_LEN..].copy_from_slice(&y_le);
        Self::from_octets_le(&octets, c)
    }

    /// `LE(x) ‖ LE(y)` — содержимое BIT STRING в SPKI (RFC 9215 §4.3).
    pub fn to_octets_le(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(&self.to_octets_le_vec(&GOST_256_PARAM_SET_A));
        out
    }

    /// `LE(x) ‖ LE(y)` произвольной длины (`2 × field_len` байт).
    pub fn to_octets_le_vec(&self, c: &CurveParams) -> Vec<u8> {
        let len = c.field_len;
        let mut x = be_n(&self.point.x, len);
        let mut y = be_n(&self.point.y, len);
        x.reverse();
        y.reverse();
        let mut out = Vec::with_capacity(2 * len);
        out.extend_from_slice(&x);
        out.extend_from_slice(&y);
        out
    }

    /// Точка открытого ключа лежит на кривой (диагностика/тесты).
    pub fn point_on_curve(&self, c: &CurveParams) -> bool {
        self.point.on_curve(&c.ctx())
    }

    /// Координаты в виде big-endian `[u8;32]` (для отчётов и тестов).
    pub fn coords_be(&self) -> ([u8; 32], [u8; 32]) {
        (be32(&self.point.x), be32(&self.point.y))
    }

    /// Координаты big-endian произвольной длины (32 или 64 байта).
    pub fn coords_be_vec(&self, c: &CurveParams) -> (Vec<u8>, Vec<u8>) {
        (
            be_n(&self.point.x, c.field_len),
            be_n(&self.point.y, c.field_len),
        )
    }
}

/// Подпись дайджеста со случайным `k` — RFC 7091 §6.1.
///
/// Возвращает 64 байта `BE(s) ‖ BE(r)` (RFC 9215 §2).
pub fn sign(
    digest: &[u8; DIGEST_LEN],
    key: &SecretKey,
    c: &CurveParams,
    rng: &mut impl CryptoRngCore,
) -> [u8; SIGNATURE_LEN] {
    let sig = sign_slice(digest, key, c, rng);
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(&sig);
    out
}

/// Подпись дайджеста любой длины (32 или 64 байта) — общая реализация.
///
/// Возвращает `2 × field_len` байт `BE(s) ‖ BE(r)`.
pub fn sign_slice(
    digest: &[u8],
    key: &SecretKey,
    c: &CurveParams,
    rng: &mut impl CryptoRngCore,
) -> Vec<u8> {
    loop {
        let k = SecretKey::generate(c, rng);
        if let Ok(sig) = sign_with_k_slice(digest, key, &k, c) {
            return sig;
        }
        // r = 0 или s = 0 — по RFC берём новое k.
    }
}

/// Подпись с заданным `k` — для контрольных примеров RFC 7091 §7.
///
/// В обычном коде не использовать: фиксированное `k` раскрывает ключ.
pub fn sign_with_k(
    digest: &[u8; DIGEST_LEN],
    key: &SecretKey,
    k: &SecretKey,
    c: &CurveParams,
) -> Result<[u8; SIGNATURE_LEN]> {
    let sig = sign_with_k_slice(digest, key, k, c)?;
    let mut out = [0u8; SIGNATURE_LEN];
    out.copy_from_slice(&sig);
    Ok(out)
}

/// Подпись с заданным `k`, дайджест любой длины — общая реализация.
pub fn sign_with_k_slice(
    digest: &[u8],
    key: &SecretKey,
    k: &SecretKey,
    c: &CurveParams,
) -> Result<Vec<u8>> {
    let ctx = c.ctx();
    let e = digest_to_e_slice(digest, c);
    if e < one() {
        return Err(GostError::BadScalar);
    }

    let cp = point::mul(&k.scalar(), &ctx.base, &ctx).ok_or(GostError::BadScalar)?;

    // r = x_C mod q
    let r = ctx.qmod(&cp.x);
    if r < one() {
        return Err(GostError::BadScalar);
    }

    // s = (r·d + k·e) mod q
    let rd = ctx.qmul(&r, &key.scalar());
    let ke = ctx.qmul(&k.scalar(), &e);
    let s = ctx.qadd(&rd, &ke);
    if s < one() {
        return Err(GostError::BadScalar);
    }

    let mut out = be_n(&s, c.field_len);
    out.extend_from_slice(&be_n(&r, c.field_len));
    Ok(out)
}

/// Разбор подписи на `(r, s)` — оба в big-endian `[u8;32]`.
pub fn parse_signature(sig: &[u8; SIGNATURE_LEN]) -> ([u8; 32], [u8; 32]) {
    let mut s = [0u8; 32];
    let mut r = [0u8; 32];
    s.copy_from_slice(&sig[..KEY_LEN]);
    r.copy_from_slice(&sig[KEY_LEN..]);
    (r, s)
}

/// Разбор подписи произвольной длины на `(r, s)` в big-endian.
pub fn parse_signature_slice(sig: &[u8], c: &CurveParams) -> (Vec<u8>, Vec<u8>) {
    let len = c.field_len;
    (sig[len..].to_vec(), sig[..len].to_vec())
}

/// Проверка подписи — RFC 7091 §6.2.
pub fn verify(
    digest: &[u8; DIGEST_LEN],
    key: &PublicKey,
    sig: &[u8; SIGNATURE_LEN],
    c: &CurveParams,
) -> bool {
    verify_slice(digest, key, sig, c)
}

/// Проверка подписи любой длины (32/64-байтный дайджест, `2 × field_len` подпись).
pub fn verify_slice(digest: &[u8], key: &PublicKey, sig: &[u8], c: &CurveParams) -> bool {
    let ctx = c.ctx();
    let len = c.field_len;
    if sig.len() != 2 * len {
        return false;
    }

    let s = BigUint::from_bytes_be(&sig[..len]);
    let r = BigUint::from_bytes_be(&sig[len..]);

    if r < one() || s < one() || r >= ctx.q || s >= ctx.q {
        return false;
    }

    let e = digest_to_e_slice(digest, c);
    if e < one() {
        return false;
    }

    // v = e⁻¹ mod q; z₁ = s·v mod q; z₂ = (−r·v) mod q
    let v = ctx.qinv(&e);
    let z1 = ctx.qmul(&s, &v);
    let z2 = ctx.qsub(&BigUint::from(0u32), &ctx.qmul(&r, &v));

    let c1 = point::mul(&z1, &ctx.base, &ctx);
    let c2 = point::mul(&z2, &key.point, &ctx);
    let cp = match point::add(c1, c2, &ctx) {
        Some(p) => p,
        None => return false,
    };

    // R = x_C mod q
    ctx.qmod(&cp.x) == r
}

/// Рабочий контекст кривой (для внешнего кода, которому нужны `Ctx`).
pub fn ctx_of(c: &CurveParams) -> Ctx {
    c.ctx()
}
