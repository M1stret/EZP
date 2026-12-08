//! Сканер активного содержимого PDF — порт `common.scan_pdf`.
//!
//! В Python это был обход всех xref-объектов через PyMuPDF.
//! В Rust — прямой обход через `lopdf`: ищем ключи
//! `/JavaScript`, `/JS`, `/Launch`, `/AA`, `/RichMedia`,
//! `/EmbeddedFiles`, `/OpenAction`, `/URI` в словарях объектов.

use std::path::Path;

use lopdf::{Document, Object};

use crate::Result;

const ACTIVE_KEYS: &[&str] = &[
    "/JavaScript",
    "/JS",
    "/Launch",
    "/AA",
    "/RichMedia",
    "/EmbeddedFiles",
    "/OpenAction",
    "/URI",
];

/// Возвращает отсортированный список найденных активных ключей.
/// Пустой список — документ чистый.
pub fn scan_pdf_active(path: &Path) -> Result<Vec<String>> {
    let doc = Document::load(path.to_string_lossy().as_ref())
        .map_err(|e| crate::PdfError::Sign(format!("не удалось открыть PDF: {e}")))?;
    let mut found = std::collections::HashSet::new();
    for (_id, obj) in doc.objects.iter() {
        collect_keys(obj, &mut found);
    }
    let mut out: Vec<String> = found.into_iter().collect();
    out.sort();
    Ok(out)
}

fn collect_keys(obj: &Object, found: &mut std::collections::HashSet<String>) {
    match obj {
        Object::Dictionary(dict) => collect_dict(dict, found),
        Object::Array(arr) => {
            for item in arr {
                collect_keys(item, found);
            }
        }
        Object::Stream(stream) => collect_dict(&stream.dict, found),
        _ => {}
    }
}

fn collect_dict(dict: &lopdf::Dictionary, found: &mut std::collections::HashSet<String>) {
    for (key, value) in dict.iter() {
        let k = format!("/{}", String::from_utf8_lossy(key));
        if ACTIVE_KEYS.contains(&k.as_str()) {
            found.insert(k);
        }
        collect_keys(value, found);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_pdf_is_clean() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/interop/demo.pdf");
        if p.exists() {
            let flags = scan_pdf_active(&p).unwrap();
            assert!(flags.is_empty(), "demo.pdf должен быть чистым: {flags:?}");
        }
    }
}
