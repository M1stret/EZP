//! Фаззинг разбора PDF: структура документа, ByteRange, подписи.
//!
//! API работы с PDF принимает путь, поэтому данные пишутся во временный файл.
//! Это медленнее байтового интерфейса, зато фаззит ровно тот путь, который
//! вызывается из CLI и GUI.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::io::Write;

fuzz_target!(|data: &[u8]| {
    let dir = std::env::temp_dir().join("openesign-fuzz-pdf");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("input.pdf");
    let Ok(mut f) = std::fs::File::create(&path) else {
        return;
    };
    if f.write_all(data).is_err() {
        return;
    }
    drop(f);

    let cfg = openesign_core::config::Config::default();
    let _ = openesign_pdf::verify::check_pdf(&path, &cfg);
    let _ = openesign_pdf::scan::scan_pdf_active(&path);
    let _ = std::fs::remove_file(&path);
});
