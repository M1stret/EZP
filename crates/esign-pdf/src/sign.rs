//! Подпись одного PDF — порт `sign_pdf.sign_one`.
//!
//! * видимая подпись со штампом (текст + кириллица + QR) или невидимая;
//! * TSA (RFC 3161) и уровень PAdES: B-B / B-T / B-LT / B-LTA;
//! * защита от активного содержимого (код 5, как в Python);
//! * запись в журнал с хэшем подписи.

use std::path::{Path, PathBuf};

use chrono::Utc;
use esign_core::config::{self, Config};
use pdf_signer::{Appearance, PadesLevel, SignOptions};

use crate::{PdfError, Result};

#[derive(Debug, Clone, serde::Serialize)]
pub struct SignResult {
    pub dst: PathBuf,
    pub invisible: bool,
    pub tsa: String,
    pub pades: String,
}

/// Подписать `src` → `dst`. `password` — пароль ключа (из `SecretHolder`).
/// `invisible` — без штампа. `allow_active` — разрешить активное содержимое.
pub fn sign_one(
    src: &Path,
    dst: &Path,
    cfg: &Config,
    password: Option<&str>,
    invisible: bool,
    allow_active: bool,
) -> Result<SignResult> {
    if !allow_active && !cfg.allow_active_content {
        let flags = crate::scan::scan_pdf_active(src)?;
        if !flags.is_empty() {
            return Err(PdfError::ActiveContent(flags.join(", ")));
        }
    }

    let invisible = invisible || cfg.invisible_signature;
    let pfx = cfg.pfx_path();
    if !pfx.exists() {
        return Err(PdfError::Sign(format!(
            "нет ключа: {} — сначала создайте сертификат",
            pfx.display()
        )));
    }
    let pw = password.unwrap_or("");

    // Уровень PAdES по настройкам (как в Python: LTV только с TSA).
    let tsa_url = cfg.tsa_url.trim().to_string();
    let (pades_level, pades_name) = if !tsa_url.is_empty() && cfg.pades_lta {
        (PadesLevel::Blta, "B-LTA")
    } else if !tsa_url.is_empty() && cfg.embed_validation_info {
        (PadesLevel::Blt, "B-LT")
    } else if !tsa_url.is_empty() {
        (PadesLevel::Bt, "B-T")
    } else {
        (PadesLevel::Bb, "B-B")
    };

    // Отпечаток для штампа и QR.
    let fp = fingerprint_for_stamp(cfg);
    let fp_groups: Vec<String> = fp
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();

    let appearance = if invisible {
        None
    } else {
        Some(build_appearance(cfg, &fp, &fp_groups)?)
    };

    let opts = SignOptions {
        signature_capacity: 16384,
        reason: None,
        name: Some(cfg.common_name.clone()),
        location: Some(format!("{}, {}", cfg.city, cfg.region)),
        contact_info: if cfg.email.is_empty() || cfg.email.contains("CHANGE-ME") {
            None
        } else {
            Some(cfg.email.clone())
        },
        signing_time: None, // pdf_signer сам пишет текущее UTC
        appearance,
        tsa_url: if tsa_url.is_empty() { None } else { Some(tsa_url.clone()) },
        pades_level,
    };

    pdf_signer::sign_pdf_file(src, dst, &pfx, pw, &opts)
        .map_err(|e| PdfError::Sign(format!("подпись PDF: {e}")))?;

    // Журнал: хэш подписанного файла как идентификатор подписи.
    let sig_hash = config::sha256_file(dst).unwrap_or_default();
    if let Ok(audit) = esign_core::audit::Audit::open() {
        let _ = audit.log(
            "sign_pdf",
            &src.to_string_lossy(),
            &dst.to_string_lossy(),
            &sig_hash,
            "ok",
            &format!("invisible={invisible} tsa={} pades={pades_name}", !tsa_url.is_empty()),
            Some(cfg),
        );
    }

    Ok(SignResult {
        dst: dst.to_path_buf(),
        invisible,
        tsa: tsa_url,
        pades: pades_name.to_string(),
    })
}

/// Штамп — точная копия Python-версии: заголовок, подписант, дата/время,
/// «Сертификат (SHA-256):» + отпечаток двумя строками по 8 групп,
/// «Самоподписанный сертификат». Рисуется в PNG (см. stamp.rs):
/// кириллица, QR слева (если задан verify_url), рамка и цвет из конфига.
fn build_appearance(cfg: &Config, fp: &str, fp_groups: &[String]) -> Result<Appearance> {
    let now = Utc::now().format("%d.%m.%Y %H:%M UTC");
    let header = if cfg.stamp_header.is_empty() {
        "Документ подписан электронной подписью"
    } else {
        &cfg.stamp_header
    };
    let groups: Vec<String> = (0..16)
        .map(|i| fp_groups.get(i).cloned().unwrap_or_else(|| "    ".to_string()))
        .collect();
    let text = format!(
        "{header}\n{}\n{now}\nСертификат (SHA-256):\n{}\n{}\nСамоподписанный сертификат",
        cfg.common_name,
        groups[..8].join(" "),
        groups[8..].join(" "),
    );

    let [x, y, w, h] = cfg.stamp_box;
    let qr_url = if !cfg.verify_url.is_empty() && !fp.is_empty() {
        Some(format!("{}#{}", cfg.verify_url.trim_end_matches('/'), fp))
    } else {
        None
    };
    let png = crate::stamp::render_stamp(cfg, &text, w as f32, h as f32, qr_url.as_deref())
        .map_err(PdfError::Sign)?;

    Ok(Appearance {
        page: 1,
        x: x as f64,
        y: y as f64,
        width: w as f64,
        height: h as f64,
        font_size: cfg.stamp_font_size as f64,
        text: String::new(),
        border: false,
        font: None,
        image: Some(png),
        image_rect: Some([0.0, 0.0, w as f64, h as f64]),
    })
}

/// Отпечаток вашего сертификата для штампа (пусто, если сертификата нет).
pub(crate) fn fingerprint_for_stamp(cfg: &Config) -> String {
    esign_core::trust::own_fingerprint(cfg).unwrap_or_default()
}
