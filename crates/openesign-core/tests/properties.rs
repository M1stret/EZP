//! Property-тесты ядра: DER-круг сертификатов/ключей/CMS и «подделка не
//! проходит» (SECURITY.md §4.3).
//!
//! Здесь проверяется то, что важнее скорости: любой испорченный байт либо
//! отвергается, либо меняет результат проверки, но **никогда** не приводит к
//! панике и не превращает подделку в «верно».

use openesign_core::gost::{
    generate_identity_for, parse_pkcs8_for, parse_spki_for, pkcs8_der_for, sign_detached_cms_for,
    spki_der_for, verify_detached_cms, verify_self_signed_for, GostAlg, SelfSignedParams,
};
use proptest::prelude::*;

fn params() -> SelfSignedParams {
    SelfSignedParams::new("Property Test", 30)
}

/// Профиль по флагу — чтобы один тест покрывал оба набора параметров.
fn alg(flag: bool) -> GostAlg {
    if flag {
        GostAlg::A512
    } else {
        GostAlg::A256
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 12, ..ProptestConfig::default() })]

    /// PKCS#8 и SPKI: разбор собранного DER возвращает тот же ключ.
    #[test]
    fn pkcs8_and_spki_roundtrip(is512 in any::<bool>()) {
        let profile = alg(is512);
        let id = generate_identity_for(&params(), profile).expect("идентичность");

        let pkcs8 = pkcs8_der_for(&id.secret, profile).expect("PKCS#8");
        let sk2 = parse_pkcs8_for(&pkcs8, profile).expect("разбор PKCS#8");
        prop_assert_eq!(
            sk2.public_key(profile.curve()).to_octets_le_vec(profile.curve()),
            id.public.to_octets_le_vec(profile.curve())
        );

        let spki = spki_der_for(&id.public, profile).expect("SPKI");
        let pk2 = parse_spki_for(&spki, profile).expect("разбор SPKI");
        prop_assert_eq!(
            pk2.to_octets_le_vec(profile.curve()),
            id.public.to_octets_le_vec(profile.curve())
        );
    }

    /// Сертификат проверяется, а испорченный байт ломает проверку (или разбор),
    /// но не вызывает панику.
    #[test]
    fn cert_tamper_never_verifies(is512 in any::<bool>(), pos in 0usize..400, mask in 1u8..=255) {
        let profile = alg(is512);
        let id = generate_identity_for(&params(), profile).expect("идентичность");
        prop_assert!(verify_self_signed_for(&id.cert_der, profile).expect("проверка"));

        let mut bad = id.cert_der.clone();
        let idx = pos % bad.len();
        bad[idx] ^= mask;
        // Ошибка разбора — тоже корректный исход; опасно только `Ok(true)`.
        if let Ok(ok) = verify_self_signed_for(&bad, profile) {
            prop_assert!(!ok, "испорченный сертификат принят как верный (байт {idx})");
        }
    }

    /// Отсоединённая CMS: верные данные проходят, изменённые — нет.
    #[test]
    fn cms_detached_detects_tampering(is512 in any::<bool>(), data in prop::collection::vec(any::<u8>(), 0..64)) {
        let profile = alg(is512);
        let id = generate_identity_for(&params(), profile).expect("идентичность");
        let sig = sign_detached_cms_for(&data, &id.secret, &id.cert_der, profile).expect("CMS");
        prop_assert!(verify_detached_cms(&data, &sig).expect("проверка CMS"));

        let mut other = data.clone();
        other.push(0x01);
        let verdict = verify_detached_cms(&other, &sig);
        prop_assert!(matches!(verdict, Ok(false) | Err(_)), "подмена данных принята");
    }

    /// Любой мусор на входе парсеров — ошибка, а не паника. Профиль подписи
    /// выбирается по OID, поэтому «случайные байты» бьют ровно по тем веткам,
    /// которые вызываются из CLI при проверке чужого файла.
    #[test]
    fn arbitrary_bytes_are_rejected(blob in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = openesign_core::gost::parse_spki_auto(&blob);
        let _ = openesign_core::gost::parse_pkcs8_auto(&blob);
        let _ = openesign_core::gost::cert_alg(&blob);
        let _ = openesign_core::gost::verify_self_signed_auto(&blob);
        let _ = verify_detached_cms(b"payload", &blob);
    }
}
