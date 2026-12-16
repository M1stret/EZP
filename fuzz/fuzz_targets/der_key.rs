//! Фаззинг разбора закрытых ключей: PKCS#8 (в том числе зашифрованный PBES2)
//! и открытых ключей SPKI.

#![no_main]

use libfuzzer_sys::fuzz_target;
use openesign_core::gost;

fuzz_target!(|data: &[u8]| {
    let _ = gost::is_encrypted_pkcs8(data);
    let _ = gost::parse_pkcs8_auto(data);
    // Без пароля: зашифрованный ключ обязан дать ошибку, а не панику.
    let _ = gost::parse_pkcs8_file_auto(data, None);
    // Пароль из данных: путь «пользователь ввёл пароль» тоже фаззим, но
    // ограничиваем длину, чтобы PBKDF2 не съел весь бюджет прогона.
    if data.len() > 64 {
        let (pw, rest) = data.split_at(16);
        if let Ok(pw) = std::str::from_utf8(pw) {
            let _ = gost::parse_pkcs8_file_auto(rest, Some(pw));
        }
    }
    let _ = gost::parse_spki_auto(data);
});
