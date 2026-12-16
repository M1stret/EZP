//! Фаззинг проверки отсоединённой подписи CMS/PKCS#7.
//!
//! Так выглядит основной сценарий «мне прислали файл и .sig»: содержимое
//! считаем известным, а подпись — враждебной.

#![no_main]

use libfuzzer_sys::fuzz_target;
use openesign_core::gost::verify_detached_cms;

fuzz_target!(|data: &[u8]| {
    let _ = verify_detached_cms(b"hello", data);
    let _ = verify_detached_cms(data, data);
});
