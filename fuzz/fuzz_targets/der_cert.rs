//! Фаззинг разбора сертификатов: DER и PEM, ГОСТ и RSA.
//!
//! Проверяется контракт «на любом входе — либо ошибка, либо корректный ответ,
//! но не паника и не переполнение»: именно сюда приходит чужой файл, когда
//! пользователь проверяет подпись от незнакомого человека.

#![no_main]

use libfuzzer_sys::fuzz_target;
use openesign_core::gost;

fuzz_target!(|data: &[u8]| {
    // Разбор SPKI и PKCS#8 в обе стороны от профиля.
    let _ = gost::parse_spki_auto(data);
    let _ = gost::cert_alg(data);
    let _ = gost::cert_public_key_for(data, gost::GostAlg::A256);
    let _ = gost::cert_public_key_for(data, gost::GostAlg::A512);

    // Проверку самоподписи гоняем только для того, что разобралось как
    // сертификат: иначе фаззер тратит время на эллиптику заведомо мусора.
    if gost::cert_alg(data).is_ok() {
        let _ = gost::verify_self_signed_auto(data);
    }
});
