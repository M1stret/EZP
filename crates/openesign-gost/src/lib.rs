//! `openesign-gost` — ГОСТ Р 34.10-2012 (256 и 512 бит) и Стрибог-256/512.
//!
//! Крейт даёт недостающие для УНЭП-класса примитивы:
//!
//! * [`streebog256`] — ГОСТ Р 34.11-2012, выход 256 бит;
//! * [`SecretKey`] / [`PublicKey`] — ключи с проверкой принадлежности подгруппе;
//! * [`sign`] / [`verify`] — подпись и проверка по RFC 7091;
//! * [`parse_signature`], [`digest_to_e`] — разбор подписи и α (256 бит);
//! * [`sign_slice`], [`verify_slice`], [`digest_to_e_slice`], [`streebog512`],
//!   [`GOST_512_PARAM_SET_A`] — то же для 512 бит (Стрибог-512);
//! * кодировки провода по RFC 9215/9548: подпись `BE(s)‖BE(r)`, открытый ключ
//!   `LE(x)‖LE(y)`, скаляр `LE`.
//!
//! ## Что зафиксировано по RFC (а не по свободному тексту задания)
//!
//! | Что | Как | Источник |
//! |---|---|---|
//! | α (дайджест → число) | **little-endian** (первый октет — младший), `mod q` | RFC 7091 §5.3/§6.1; сверено с `gost-engine` (`BN_lebin2bn`), см. `ZADACHA2_INTEROP.md` §10–11 |
//! | подпись на проводе | `BE(s) ‖ BE(r)`, 64 байта | RFC 9215 §2 |
//! | OID подписи | `1.2.643.7.1.1.3.2`, params опущены | RFC 9215 §2 |
//! | OID Стрибог-256 | `1.2.643.7.1.1.2.2`, params опущены | RFC 9215 §3 |
//! | открытый ключ в SPKI | BIT STRING → OCTET STRING(64) = `LE(x)‖LE(y)` | RFC 9215 §4.3 |
//! | params SPKI | `SEQUENCE{ paramSetA }`, digestParamSet опущен | RFC 9215 §4.2 |
//! | скаляр в PKCS#8 | OCTET STRING, 32 байта LE, version=1 | RFC 9548 §5.3 |
//!
//! ## Что реализовано для 512 бит, а что нет
//!
//! Есть примитивы: Стрибог-512, подпись и проверка на `512-paramSetA`, ключи и
//! их кодировки произвольной длины (`sign_slice`, `verify_slice`,
//! `SecretKey::from_le_slice`, `PublicKey::from_octets_slice`).
//!
//! В `openesign-core` на 512-битном наборе работают: PKCS#8 (в том числе
//! зашифрованный), сертификат по RFC 9215, отсоединённая CMS и её проверка, CLI
//! (`--algo gost2012-512`). Не поддерживаются: подпись PDF (PAdES) и ГОСТ-512 на
//! токене — там прямой отказ с подсказкой, а не тихая подмена профиля.
//!
//! Отклонение от первоначального текста задания (там предполагались `LE r‖s`
//! и `params = NULL`) задокументировано в отчёте ЗАДАЧИ 1.
//!
//! ## Область применения
//!
//! УНЭП, **не** УКЭП: программные ключи, реализация не constant-time, кофактор
//! `paramSetA` не используется (защита — проверка `q·Q == ∞`).
//!
//! ## Пример
//!
//! ```
//! use openesign_gost::{sign, streebog256, verify, SecretKey, GOST_256_PARAM_SET_A};
//! use rand_core::OsRng;
//!
//! let c = &GOST_256_PARAM_SET_A;
//! let key = SecretKey::generate(c, &mut OsRng);
//! let pk = key.public_key(c);
//!
//! let digest = streebog256(b"sample document");
//! let sig = sign(&digest, &key, c, &mut OsRng);
//! assert!(verify(&digest, &pk, &sig, c));
//! ```

pub mod params;
pub mod point;
pub mod sign;
pub mod streebog;

pub use params::{Ctx, CurveParams, GOST_256_PARAM_SET_A, GOST_512_PARAM_SET_A, PARAM_SET_A_OID};
pub use point::Point;
pub use sign::{
    digest_to_e, digest_to_e_slice, parse_signature, parse_signature_slice, sign, sign_slice,
    sign_with_k, sign_with_k_slice, verify, verify_slice, PublicKey, SecretKey, DIGEST_LEN,
    DIGEST_LEN_512, KEY_LEN, KEY_LEN_512, PUBLIC_KEY_256_OID, SIGNATURE_LEN, SIGNATURE_LEN_512,
    SIGN_256_OID,
};
pub use streebog::{streebog256, streebog512, STREEBOG256_OID, STREEBOG512_OID};

use thiserror::Error;

/// Ошибки разбора и проверки ключей.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum GostError {
    #[error("точка не лежит на кривой")]
    PointNotOnCurve,
    #[error("точка не принадлежит подгруппе простого порядка q")]
    NotInSubgroup,
    #[error("некорректный скаляр (0 или ≥ q)")]
    BadScalar,
    #[error("некорректная длина: ожидалось {expected} байт, получено {actual}")]
    BadLength { expected: usize, actual: usize },
    #[error("r или s вне диапазона [1, q−1]")]
    BadSignature,
}

pub type Result<T> = std::result::Result<T, GostError>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::point;
    use num_bigint::BigUint;
    use params::RFC7091_TEST_CURVE;
    use rand_core::{CryptoRng, RngCore};

    /// Детерминированный ГПСЧ для тестов (xorshift64*).
    ///
    /// Реализуем `CryptoRng`, а не `CryptoRngCore`: у последнего есть
    /// бланкет-импл `impl<T: RngCore + CryptoRng>`, и явная реализация
    /// конфликтует с ним.
    struct TestRng(u64);

    impl RngCore for TestRng {
        fn next_u32(&mut self) -> u32 {
            (self.next_u64() >> 32) as u32
        }
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn fill_bytes(&mut self, dst: &mut [u8]) {
            let mut i = 0;
            while i < dst.len() {
                let v = self.next_u64().to_le_bytes();
                let n = core::cmp::min(8, dst.len() - i);
                dst[i..i + n].copy_from_slice(&v[..n]);
                i += n;
            }
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
            self.fill_bytes(dst);
            Ok(())
        }
    }

    impl CryptoRng for TestRng {}

    fn unhex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(clean.len().is_multiple_of(2), "нечётная длина hex");
        (0..clean.len() / 2)
            .map(|i| u8::from_str_radix(&clean[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn arr32(hex_str: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&unhex(hex_str));
        out
    }

    fn arr64(hex_str: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(&unhex(hex_str));
        out
    }

    fn hex_rev(hex_str: &str) -> String {
        let v = unhex(hex_str);
        v.iter().rev().map(|b| format!("{b:02x}")).collect()
    }

    /// Стрибог-256, эталон RFC 6986 §10.2.2: сообщение M2 (72 байта).
    ///
    /// **Внимание к порядку байтов.** RFC 6986 печатает векторы в порядке,
    /// принятом в самом стандарте: крайний правый байт — старший, поэтому
    /// печатная форма — обратная к обычному порядку октетов, который отдают
    /// библиотеки (и `gost-engine`, и RustCrypto `streebog`). Проверено
    /// численно: `streebog256(reverse(M2)) = reverse(508f7e55…)`, а байт-в-байт
    /// совпадает с независимым эталоном `gost-engine` (см. тест ниже).
    const M2_RFC: &str = "fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2\
                          f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202c\
                          e8f0f2e5e220e5d1";

    /// H₂₅₆(M2) по RFC 6986 §10.2.2 — **в печатном порядке RFC**.
    const M2_HASH_RFC: &str = "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d";

    /// Эталон `gost-engine` (`/etalon/streebog256`): 128 × "12345670".
    ///
    /// Хорош тем, что сравнивается побайтово, без какой-либо перестановки.
    const GOST_ENGINE_HASH: &str =
        "1906512b86a1283c68cec8419e57113efc562a1d0e95d8f4809542900c416fe4";

    fn rev(v: &[u8]) -> Vec<u8> {
        let mut r = v.to_vec();
        r.reverse();
        r
    }

    #[test]
    fn streebog256_rfc6986_m2() {
        // Печатная форма RFC: 72 байта.
        let m2_printed = unhex(M2_RFC);
        assert_eq!(m2_printed.len(), 72, "M2 должен быть 72 байта");

        // Обычный порядок октетов — обратный печатному (см. док константы M2_RFC).
        let digest = streebog256(&rev(&m2_printed));

        assert_eq!(
            digest,
            arr32(&hex_rev(M2_HASH_RFC)),
            "H₂₅₆(M2) не совпал с RFC 6986 §10.2.2 (обычный порядок октетов)"
        );
        assert_eq!(
            rev(&digest),
            unhex(M2_HASH_RFC),
            "H₂₅₆(M2) в печатном порядке RFC"
        );

        // Независимый якорь: эталон gost-engine, сравнение без перестановок.
        let mut buf = Vec::new();
        for _ in 0..128 {
            buf.extend_from_slice(b"12345670");
        }
        assert_eq!(
            streebog256(&buf),
            arr32(GOST_ENGINE_HASH),
            "эталон gost-engine не совпал"
        );
    }

    #[test]
    fn param_set_a_base_point_on_curve_and_order() {
        let c = &GOST_256_PARAM_SET_A;
        let ctx = c.ctx();
        let base = c.base_point();

        assert!(base.on_curve(&ctx), "базовая точка не на кривой");
        assert!(
            point::is_infinity(point::mul(&ctx.q, &base, &ctx)),
            "q·P должно быть бесконечно удалённой точкой"
        );
    }

    #[test]
    fn rfc9215_d2_public_key_octets() {
        let c = &GOST_256_PARAM_SET_A;

        // RFC 9215, приложение D.2.
        let d_be = "3A929ADE789BB9BE10ED359DD39A72C10B87C83F80BE18B85C041F4325B62EC1";
        let x_expected = "99C3DF265EA59350640BA69D1DE04418AF3FEA03EC0F85F2DD84E8BED4952774";
        let y_expected = "E218631A69C47C122E2D516DA1C09E6BD19344D94389D1F16C0C4D4DCF96F578";

        let sk = SecretKey::from_be_bytes(&arr32(d_be), c).expect("d корректно");
        let pk = sk.public_key(c);

        let (x, y) = pk.coords_be();
        assert_eq!(x, arr32(x_expected), "x не совпал с RFC 9215 D.2");
        assert_eq!(y, arr32(y_expected), "y не совпал с RFC 9215 D.2");

        // subjectPublicKey = LE(x) ‖ LE(y) (RFC 9215 §4.3)
        let expected = format!("{}{}", hex_rev(x_expected), hex_rev(y_expected));
        assert_eq!(pk.to_octets_le().to_vec(), unhex(&expected));

        // Обратный разбор с полной проверкой (на кривой + q·Q == ∞).
        let parsed = PublicKey::from_octets_le(&pk.to_octets_le(), c).expect("ключ корректен");
        assert_eq!(parsed, pk);
    }

    #[test]
    fn rfc7091_sign_kat() {
        let c = &RFC7091_TEST_CURVE;

        let d = "7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28";
        let e = "2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5";
        let k = "77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3";

        let sk = SecretKey::from_be_bytes(&arr32(d), c).expect("d корректен");
        let kk = SecretKey::from_be_bytes(&arr32(k), c).expect("k корректен");

        // В RFC 7091 §7 сразу задано α = e (число). Наши октеты дайджеста —
        // обратный печатному порядок (см. sign.rs, «Порядок байтов»), поэтому
        // подаём байты числа e в реверсе: int_le(reverse(BE(e))) = e.
        let digest = {
            let mut d = arr32(e);
            d.reverse();
            d
        };
        assert_eq!(
            sign::digest_to_e(&digest, c),
            BigUint::from_bytes_be(&arr32(e)),
            "α = int_le(наши октеты) должен дать напечатанное в RFC число e"
        );
        assert_ne!(
            sign::digest_to_e(&digest, c),
            BigUint::from_bytes_le(&arr32(e)),
            "α не должен читаться как big-endian от печатного порядка"
        );

        let sig = sign_with_k(&digest, &sk, &kk, c).expect("подпись построена");
        let (r, s) = parse_signature(&sig);

        assert_eq!(
            r,
            arr32("41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493"),
            "r не совпал с RFC 7091 §7"
        );
        assert_eq!(
            s,
            arr32("01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40"),
            "s не совпал с RFC 7091 §7 (у s ведущий ноль!)"
        );

        // На проводе: сначала s, затем r (RFC 9215 §2).
        assert_eq!(
            &sig[..32],
            arr32("01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40").as_slice()
        );
        assert_eq!(
            &sig[32..],
            arr32("41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493").as_slice()
        );
    }

    #[test]
    fn rfc7091_verify_kat() {
        let c = &RFC7091_TEST_CURVE;
        let ctx = c.ctx();

        // Q = d·P; сверено независимым эталоном (Python, произвольная точность).
        let qx = "7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B";
        let qy = "26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA";

        let mut oct = [0u8; 64];
        oct[..32].copy_from_slice(&unhex(&hex_rev(qx)));
        oct[32..].copy_from_slice(&unhex(&hex_rev(qy)));
        let pk = PublicKey::from_octets_le(&oct, c).expect("Q на кривой и в подгруппе");

        // α = e из RFC 7091 §7 подаём октетами в обратном печатному порядке:
        // int_le(эти октеты) = e (см. sign.rs, «Порядок байтов»).
        let digest = {
            let mut d = arr32("2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5");
            d.reverse();
            d
        };
        let sig = arr64(
            "01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40\
             41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493",
        );

        assert!(
            verify(&digest, &pk, &sig, c),
            "эталонная подпись RFC 7091 не прошла проверку"
        );

        // Промежуточная величина RFC 7091 §7: z₂ = (−r·v) mod q.
        let e = sign::digest_to_e(&digest, c);
        let (r_bytes, _s) = parse_signature(&sig);
        let r = BigUint::from_bytes_be(&r_bytes);
        let v = ctx.qinv(&e);
        let z2 = ctx.qsub(&BigUint::from(0u32), &ctx.qmul(&r, &v));
        assert_eq!(
            params::be32(&z2),
            arr32("03221B4FBBF6D101074EC14AFAC2D4F7EFAC4CF9FEC1ED11BAE336D27D527665"),
            "z₂ не совпал с RFC 7091 §7"
        );

        // Любое искажение — отказ.
        let mut bad = sig;
        bad[63] ^= 1;
        assert!(!verify(&digest, &pk, &bad, c), "искажённая подпись принята");

        let mut bad_digest = digest;
        bad_digest[0] ^= 1;
        assert!(
            !verify(&bad_digest, &pk, &sig, c),
            "искажённый дайджест принят"
        );
    }

    /// M1 из RFC 6986 §10.1 — 63 байта ASCII «012345…012» **в печатном порядке
    /// RFC** (то есть обратном порядку октетов, как и M2 у 256-битного варианта).
    const M1: &str = "3031323334353637383930313233343536373839303132333435363738393031\
                      32333435363738393031323334353637383930313233343536373839303132";

    /// H₅₁₂(M1) по RFC 6986 §10.1 — **в печатном порядке RFC**.
    const M1_HASH_512_RFC: &str = "53d3a3a02b2834eec06bbd9857ca7732c838f3a333f1d6c97761132736505ab8\
                                   22c05b8387749b18e9a51663f02badaa2225cd9ffcb15382e77a3441d1d40f15";

    #[test]
    fn streebog512_rfc6986_m1() {
        // Как и у 256-битного варианта, RFC печатает вектор в обратном порядке.
        let m1 = rev(&unhex(M1));
        assert_eq!(m1.len(), 63, "M1 должен быть 63 байта");

        let mut digest = [0u8; 64];
        digest.copy_from_slice(&streebog512(&m1));
        assert_eq!(
            digest,
            arr64(&hex_rev(M1_HASH_512_RFC)),
            "E2E: Стрибог-512 на M1 (RFC 6986 §10.1)"
        );

        // Печатная форма RFC — обратная к октетам библиотеки (та же ловушка,
        // что и у M2 для 256 бит).
        assert_ne!(digest.as_slice(), unhex(M1_HASH_512_RFC).as_slice());
    }

    #[test]
    fn param_set_a_512_curve_is_sane() {
        let c = &GOST_512_PARAM_SET_A;
        assert_eq!(c.field_len, 64);
        assert_eq!(c.signature_len(), 128);

        let ctx = c.ctx();
        // Базовая точка на кривой и q·P = ∞.
        let base = c.base_point();
        assert!(base.on_curve(&ctx), "базовая точка 512 не на кривой");
        assert!(
            point::is_infinity(point::mul(&ctx.q, &base, &ctx)),
            "q·P ≠ ∞ для 512-битного набора"
        );
        // a = p − 3 в этом наборе (короткая форма Вейерштрасса).
        assert_eq!(ctx.a, &ctx.p - 3u32, "a ≠ p − 3 в 512-paramSetA");
    }

    #[test]
    fn roundtrip_sign_verify_param_set_a_512() {
        let c = &GOST_512_PARAM_SET_A;
        let mut rng = TestRng(0xC0FF_EE51_2000_0001);

        for i in 0..3u8 {
            let sk = SecretKey::generate(c, &mut rng);
            let pk = sk.public_key(c);
            assert!(pk.point_on_curve(c), "открытый ключ 512 вне кривой");

            // Ключ переживает кодировку LE(x)‖LE(y) длиной 128 байт.
            let octets = pk.to_octets_le_vec(c);
            assert_eq!(octets.len(), 128, "длина открытого ключа 512");
            let restored = PublicKey::from_octets_slice(&octets, c).expect("ключ 512 разбирается");
            assert_eq!(restored.coords_be_vec(c), pk.coords_be_vec(c));

            let digest = streebog512(&[i; 71]);
            let sig = sign_slice(&digest, &sk, c, &mut rng);
            assert_eq!(sig.len(), SIGNATURE_LEN_512);
            assert!(
                verify_slice(&digest, &pk, &sig, c),
                "итерация {i}: 512-подпись не проверилась"
            );

            // Чужая подпись/ключ — отказ.
            let other = SecretKey::generate(c, &mut rng).public_key(c);
            assert!(
                !verify_slice(&digest, &other, &sig, c),
                "512: подпись прошла под чужим ключом"
            );
            let mut bad = sig.clone();
            bad[127] ^= 1;
            assert!(
                !verify_slice(&digest, &pk, &bad, c),
                "512: искажённая подпись принята"
            );

            // r, s строго в [1, q−1].
            let (r, s) = parse_signature_slice(&sig, c);
            assert_eq!(r.len(), 64);
            assert!(BigUint::from_bytes_be(&r) < c.ctx().q);
            assert!(BigUint::from_bytes_be(&s) < c.ctx().q);
        }
    }

    #[test]
    fn sizes_do_not_mix() {
        // Нельзя подсунуть 256-битную подпись/ключ/скаляр в 512-битный набор.
        let c256 = &GOST_256_PARAM_SET_A;
        let c512 = &GOST_512_PARAM_SET_A;
        let mut rng = TestRng(0x1122_3344_5566_7788);
        let sk = SecretKey::generate(c256, &mut rng);

        assert!(
            SecretKey::from_le_slice(&sk.to_le_vec(), c512).is_err(),
            "32-байтный скаляр принят как 512-битный"
        );
        let pk = sk.public_key(c256);
        assert!(
            PublicKey::from_octets_slice(&pk.to_octets_le(), c512).is_err(),
            "64-байтная точка принята как 512-битная"
        );
        // И наоборот: подпись неверной длины просто не проверяется.
        let digest512 = streebog512(b"x");
        let sig256 = [0u8; SIGNATURE_LEN];
        assert!(!verify_slice(&digest512, &pk, &sig256, c512));
    }

    #[test]
    fn roundtrip_sign_verify_param_set_a() {
        let c = &GOST_256_PARAM_SET_A;
        let ctx = c.ctx();
        let mut rng = TestRng(0x0DDB_1A5E_5BAD_5EED);

        for i in 0..8u8 {
            let sk = SecretKey::generate(c, &mut rng);
            let pk = sk.public_key(c);
            assert!(pk.point_on_curve(c), "открытый ключ вне кривой");

            let digest = streebog256(&[i; 37]);
            let sig = sign(&digest, &sk, c, &mut rng);
            assert!(
                verify(&digest, &pk, &sig, c),
                "итерация {i}: подпись не проверилась"
            );

            // Ключ переживает сериализацию в обе стороны (LE ↔ BE).
            let le = sk.to_le_bytes();
            let sk2 = SecretKey::from_le_bytes(&le, c).expect("скаляр корректен");
            assert_eq!(sk2.to_le_bytes(), le);
            let mut be = le;
            be.reverse();
            let sk3 = SecretKey::from_be_bytes(&be, c).expect("BE тоже");
            assert_eq!(sk3.to_be_bytes(), be, "BE-скаляр переживает разбор");

            // Подпись не должна проходить под другим ключом.
            let other = SecretKey::generate(c, &mut rng).public_key(c);
            assert!(
                !verify(&digest, &other, &sig, c),
                "подпись прошла под чужим ключом"
            );

            // r, s строго в [1, q−1].
            let (r, s) = parse_signature(&sig);
            assert!(BigUint::from_bytes_be(&r) < ctx.q && BigUint::from_bytes_be(&s) < ctx.q);
        }
    }

    #[test]
    fn e2e_kat_streebog256_m2_and_roundtrip() {
        // Полная цепочка: Стрибог-256 → α (LE) → подпись → проверка.
        let c = &GOST_256_PARAM_SET_A;
        let mut rng = TestRng(0x5EED_1234_5678_9ABC);

        // Дайджест M2 в обычном порядке октетов (обратный печатному порядку RFC).
        let digest = streebog256(&rev(&unhex(M2_RFC)));
        assert_eq!(digest, arr32(&hex_rev(M2_HASH_RFC)), "E2E-KAT: хэш M2");

        let sk = SecretKey::generate(c, &mut rng);
        let pk = sk.public_key(c);
        let sig = sign(&digest, &sk, c, &mut rng);

        assert!(
            verify(&digest, &pk, &sig, c),
            "E2E-KAT: подпись M2 не проверилась"
        );

        // α = int(digest,'little') mod q — как в RFC 7091 §5.3/§6.1 и в
        // gost-engine (BN_lebin2bn). Big-endian-прочтение дало бы другое число:
        // именно оно раньше ломало проверку подписи третьим арбитром.
        let ctx = c.ctx();
        let e_le = BigUint::from_bytes_le(&digest) % &ctx.q;
        assert_eq!(
            digest_to_e(&digest, c),
            e_le,
            "α = int(digest,'little') mod q"
        );
        let e_be = BigUint::from_bytes_be(&digest) % &ctx.q;
        assert_ne!(e_be, e_le, "α не должен читаться как big-endian");
    }
}
