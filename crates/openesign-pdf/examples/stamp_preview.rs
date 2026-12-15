//! Отрисовать штамп по текущему config.json в PNG (инструмент разработчика).
//!
//! ```bash
//! OPENESIGN_DATA_DIR=/путь/к/данным cargo run -p openesign-pdf --example stamp_preview -- out.png
//! ```
//! Учитывает сертификат (отпечаток), QR, логотип и дополнительные строки.

use std::path::Path;

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "stamp_preview.png".to_string());
    let cfg = openesign_core::config::Config::load().unwrap_or_else(|e| {
        eprintln!("config: {e}");
        std::process::exit(1);
    });
    match openesign_pdf::stamp::render_for_config(&cfg) {
        Ok((png, w, h)) => {
            std::fs::write(Path::new(&out), &png).expect("write png");
            println!("{} — {w:.1}×{h:.1} pt, {} байт", out, png.len());
        }
        Err(e) => {
            eprintln!("ошибка: {e}");
            std::process::exit(1);
        }
    }
}
