//! Подпись и проверка PDF — порт `sign_pdf.py` + `verify_pdf.py`.
//!
//! Ядро подписи — крейт `pdf_signer` (чистый Rust, PAdES B-B → B-LTA,
//! инкрементальные обновления, TSA по RFC 3161, DSS/LTV).
//! Штамп с кириллицей и QR-кодом рисуется целиком в PNG (модуль `stamp`):
//! pdf_signer кодирует текст в WinAnsi и не умеет цвет, поэтому текст+QR+рамка
//! отрисовываются ab_glyph'ом и вставляются одной картинкой — как pyHanko.
//!
//! Совместимость: PDF, подписанные Python-версией (pyHanko), проверяются
//! этим модулем, и наоборот (проверяется тестом `tests/interop`).

pub mod report;
pub mod scan;
pub mod sign;
pub mod stamp;
pub mod verify;

pub use report::write_text_pdf;
pub use scan::scan_pdf_active;
pub use sign::{count_signatures, page_info, sign_one, sign_one_external, SignResult};
pub use verify::{check_pdf, PdfCheckResult, SignatureInfo};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PdfError {
    #[error("ошибка ядра: {0}")]
    Core(#[from] esign_core::CoreError),
    #[error("ошибка подписи PDF: {0}")]
    Sign(String),
    #[error("в документе активное содержимое: {0}")]
    ActiveContent(String),
    #[error("ошибка проверки: {0}")]
    Verify(String),
    #[error("ошибка ввода-вывода: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, PdfError>;
