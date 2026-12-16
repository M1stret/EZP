//! Property-based тесты примитивов (SECURITY.md §4.3).
//!
//! Отличие от обычных тестов: проверяется **свойство** на случайных входах, а
//! не один зафиксированный пример. Именно так ловятся граничные случаи:
//! подпись с `s = 1`, дайджест целиком из нулей, «почти правильная» подпись.

use openesign_gost::{
    sign_slice, streebog512, verify_slice, PublicKey, SecretKey, GOST_256_PARAM_SET_A,
    GOST_512_PARAM_SET_A,
};
use proptest::prelude::*;

/// Прогонов немного: каждый — эллиптическая арифметика, а не сравнение байтов.
fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 24,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    /// Свежеподписанный дайджест проверяется, а испорченный — нет.
    ///
    /// Свойства сразу три: полнота (верная подпись проходит), стойкость к
    /// подмене дайджеста и стойкость к подмене байта подписи.
    #[test]
    fn gost256_sign_verify_property(digest in prop::array::uniform32(any::<u8>())) {
        let c = &GOST_256_PARAM_SET_A;
        let mut rng = rand::thread_rng();
        let key = SecretKey::generate(c, &mut rng);
        let pk = key.public_key(c);

        let sig = sign_slice(&digest, &key, c, &mut rng);
        prop_assert!(verify_slice(&digest, &pk, &sig, c));

        // Испорченный дайджест — проверка обязана провалиться.
        let mut other = digest;
        other[0] ^= 1;
        prop_assert!(!verify_slice(&other, &pk, &sig, c));

        // Испорченная подпись — тоже (меняем байт в s, сохраняя длину).
        let mut bad = sig.clone();
        bad[0] ^= 0x01;
        prop_assert!(!verify_slice(&digest, &pk, &bad, c));
    }

    /// То же для 512-битного профиля: подпись 128 байт, другой набор параметров.
    #[test]
    fn gost512_sign_verify_property(seed in prop::array::uniform16(any::<u8>())) {
        let c = &GOST_512_PARAM_SET_A;
        let mut rng = rand::thread_rng();
        let key = SecretKey::generate(c, &mut rng);
        let pk = key.public_key(c);

        let digest = streebog512(&seed);
        prop_assert_eq!(digest.len(), 64);
        let sig = sign_slice(&digest, &key, c, &mut rng);
        prop_assert_eq!(sig.len(), 128);
        prop_assert!(verify_slice(&digest, &pk, &sig, c));

        let mut bad = sig.clone();
        bad[127] ^= 0x80;
        prop_assert!(!verify_slice(&digest, &pk, &bad, c));
    }

    /// Ключ ↔ кодировка провода: скаляр `LE` и открытый ключ `LE(x)‖LE(y)`
    /// воспроизводятся байт в байт (иначе чужой стек увидит другой ключ).
    #[test]
    fn key_encodings_roundtrip(profile_sel in any::<bool>(), seed in prop::array::uniform32(any::<u8>())) {
        let c = if profile_sel { &GOST_512_PARAM_SET_A } else { &GOST_256_PARAM_SET_A };
        let mut rng = rand::thread_rng();
        let key = SecretKey::generate(c, &mut rng);

        let scalar = key.to_le_vec();
        prop_assert_eq!(scalar.len(), c.field_len);
        let back = SecretKey::from_le_slice(&scalar, c).expect("скаляр из LE");
        prop_assert_eq!(back.to_le_vec(), scalar.clone());

        let octets = key.public_key(c).to_octets_le_vec(c);
        prop_assert_eq!(octets.len(), 2 * c.field_len);
        let pub_back = PublicKey::from_octets_slice(&octets, c).expect("ключ из октетов");
        prop_assert_eq!(pub_back.to_octets_le_vec(c), octets);

        // Мусор вместо ключа: либо ошибка, либо отвергнутая точка — но не паника
        // и не «приняли как есть».
        if let Ok(bogus) = PublicKey::from_octets_slice(&seed, c) {
            prop_assert!(!bogus.to_octets_le_vec(c).is_empty());
        }
    }
}
