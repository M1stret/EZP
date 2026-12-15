//! Подпись одного PDF — порт `sign_pdf.sign_one`.
//!
//! * видимая подпись со штампом (текст + кириллица + QR) или невидимая;
//! * TSA (RFC 3161) и уровень PAdES: B-B / B-T / B-LT / B-LTA;
//! * защита от активного содержимого (код 5, как в Python);
//! * запись в журнал с хэшем подписи.

use std::path::{Path, PathBuf};

use openesign_core::config::{self, Config};
use pdf_signer::{Appearance, PadesLevel, SignOptions};

use crate::{PdfError, Result};

#[derive(Debug, Clone, serde::Serialize)]
pub struct SignResult {
    pub dst: PathBuf,
    pub invisible: bool,
    pub tsa: String,
    pub pades: String,
}

/// Сколько подписей (`/Type /Sig` или `/DocTimeStamp`) уже есть в PDF.
/// Публичная — для GUI (бейдж «в документе уже есть N подписей»).
pub fn count_signatures(path: &std::path::Path) -> crate::Result<usize> {
    let bytes = std::fs::read(path)?;
    Ok(count_existing_signatures(&bytes))
}

/// Сколько словарей подписи (`/Type /Sig`) уже есть в документе.
/// Нужно, чтобы DocMDP применялся только к первой (сертифицирующей) подписи.
fn count_existing_signatures(bytes: &[u8]) -> usize {
    lopdf::Document::load_mem(bytes)
        .map(|doc| {
            doc.objects
                .values()
                .filter(|o| {
                    o.as_dict()
                        .ok()
                        .and_then(|d| d.get(b"Type").ok())
                        .and_then(|t| {
                            t.as_name()
                                .ok()
                                .map(|n| n == b"Sig" || n == b"DocTimeStamp")
                        })
                        .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0)
}

/// Обёрнутый токен: реализует `pdf_signer::ExternalSigner` поверх сессии PKCS#11.
struct TokenExternal<'a> {
    session: &'a openesign_core::pkcs11::TokenSession,
}

impl pdf_signer::ExternalSigner for TokenExternal<'_> {
    fn certificate_ders(&self) -> &[Vec<u8>] {
        self.session.certificate_ders()
    }

    fn sign_attrs(&self, attrs_der: &[u8]) -> std::result::Result<Vec<u8>, String> {
        self.session.sign_attrs(attrs_der)
    }
}

/// Обёртка ГОСТ-ключа под `pdf_signer::ExternalSigner`.
///
/// PDF-библиотека собирает CMS `SignedAttributes` сама; ГОСТ-подпись по их DER
/// считает `openesign_core::gost::GostSigner` (Стрибог-256 + RFC 7091).
struct GostExternal<'a> {
    signer: &'a openesign_core::gost::GostSigner,
}

impl pdf_signer::ExternalSigner for GostExternal<'_> {
    fn certificate_ders(&self) -> &[Vec<u8>] {
        self.signer.certificate_ders()
    }

    fn sign_attrs(&self, attrs_der: &[u8]) -> std::result::Result<Vec<u8>, String> {
        Ok(self.signer.sign_attrs(attrs_der).to_vec())
    }
}

/// Ключ подписания: классический PKCS#12, токен по PKCS#11 или ГОСТ-ключ.
enum SigningKey<'a> {
    /// Пароль для cert.pfx (из `SecretHolder`); `None` — ключ без пароля.
    Pfx(Option<&'a str>),
    /// Открытая сессия токена (PIN уже принят токеном).
    Token(&'a openesign_core::pkcs11::TokenSession),
    /// ГОСТ Р 34.10-2012-256 + Стрибог-256 (УНЭП), файлы `gost_key.der`/`gost_cert.der`.
    Gost(&'a openesign_core::gost::GostSigner),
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
    sign_one_impl(
        src,
        dst,
        cfg,
        invisible,
        allow_active,
        SigningKey::Pfx(password),
    )
}

/// Подписать `src` → `dst` ключом на токене (PKCS#11); закрытый ключ не покидает устройство.
/// `invisible` — без штампа. `allow_active` — разрешить активное содержимое.
pub fn sign_one_external(
    src: &Path,
    dst: &Path,
    cfg: &Config,
    token: &openesign_core::pkcs11::TokenSession,
    invisible: bool,
    allow_active: bool,
) -> Result<SignResult> {
    sign_one_impl(
        src,
        dst,
        cfg,
        invisible,
        allow_active,
        SigningKey::Token(token),
    )
}

/// Подписать `src` → `dst` ГОСТ-ключом (ГОСТ Р 34.10-2012-256 + Стрибог-256).
///
/// Ключ и сертификат берутся из `cfg.cert_dir()` (`gost_key.der`, `gost_cert.der`) —
/// их создаёт `openesign generate --algo gost2012-256`. `password` — пароль ключа
/// (из `SecretHolder`), `None` для ключа без пароля.
pub fn sign_one_gost(
    src: &Path,
    dst: &Path,
    cfg: &Config,
    password: Option<&str>,
    invisible: bool,
    allow_active: bool,
) -> Result<SignResult> {
    let dir = cfg.cert_dir();
    let signer =
        openesign_core::gost::GostSigner::from_cert_dir(&dir, password).map_err(|e| match e {
            // Неверный пароль должен доехать до CLI отдельным кодом возврата (4).
            openesign_core::CoreError::BadPassword => {
                PdfError::Core(openesign_core::CoreError::BadPassword)
            }
            e => PdfError::Sign(format!(
                "ГОСТ-ключ ({}): {e} — сначала: openesign generate --algo gost2012-256",
                dir.display()
            )),
        })?;
    sign_one_impl(
        src,
        dst,
        cfg,
        invisible,
        allow_active,
        SigningKey::Gost(&signer),
    )
}

fn sign_one_impl(
    src: &Path,
    dst: &Path,
    cfg: &Config,
    invisible: bool,
    allow_active: bool,
    key: SigningKey<'_>,
) -> Result<SignResult> {
    if !allow_active && !cfg.allow_active_content {
        let flags = crate::scan::scan_pdf_active(src)?;
        if !flags.is_empty() {
            return Err(PdfError::ActiveContent(flags.join(", ")));
        }
    }

    let invisible = invisible || cfg.invisible_signature;
    // Проверяем ключ заранее (только для PKCS#12), чтобы упасть до отрисовки штампа.
    if let SigningKey::Pfx(_) = key {
        let pfx = cfg.pfx_path();
        if !pfx.exists() {
            return Err(PdfError::Sign(format!(
                "нет ключа: {} — сначала создайте сертификат",
                pfx.display()
            )));
        }
    }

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

    let appearance = if invisible {
        None
    } else {
        Some(build_appearance(cfg, src)?)
    };

    let prior_sigs = std::fs::read(src)
        .ok()
        .map(|b| count_existing_signatures(&b))
        .unwrap_or(0);
    let docmdp = if cfg.docmdp_no_changes && prior_sigs == 0 {
        Some(1u8)
    } else {
        if cfg.docmdp_no_changes && prior_sigs > 0 {
            eprintln!(
                "примечание: в документе уже {prior_sigs} подпис(и/ей) — DocMDP применяется только первой, сертифицирующей"
            );
        }
        None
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
        tsa_url: if tsa_url.is_empty() {
            None
        } else {
            Some(tsa_url.clone())
        },
        pades_level,
        docmdp,
    };

    match &key {
        SigningKey::Pfx(password) => {
            let pfx = cfg.pfx_path();
            let pw = password.unwrap_or("");
            pdf_signer::sign_pdf_file(src, dst, &pfx, pw, &opts)
                .map_err(|e| PdfError::Sign(format!("подпись PDF: {e}")))?;
        }
        SigningKey::Token(session) => {
            let adapter = TokenExternal { session };
            pdf_signer::sign_pdf_file_external(src, dst, &adapter, &opts)
                .map_err(|e| PdfError::Sign(format!("подпись PDF (токен): {e}")))?;
        }
        SigningKey::Gost(signer) => {
            let adapter = GostExternal { signer };
            pdf_signer::sign_pdf_file_external(src, dst, &adapter, &opts)
                .map_err(|e| PdfError::Sign(format!("подпись PDF (ГОСТ): {e}")))?;
        }
    }

    // Журнал: хэш подписанного файла как идентификатор подписи.
    let sig_hash = config::sha256_file(dst).unwrap_or_default();
    let key_detail = match &key {
        SigningKey::Pfx(_) => String::new(),
        SigningKey::Token(session) => {
            format!(
                " token={} slot={}",
                session.token_label(),
                session.slot_id()
            )
        }
        SigningKey::Gost(_) => " algo=gost2012-256".to_string(),
    };
    if let Ok(audit) = openesign_core::audit::Audit::open() {
        let _ = audit.log(
            "sign_pdf",
            &src.to_string_lossy(),
            &dst.to_string_lossy(),
            &sig_hash,
            "ok",
            &format!(
                "invisible={invisible} tsa={} pades={pades_name} docmdp={}{key_detail}",
                !tsa_url.is_empty(),
                docmdp.map(|_| "P1").unwrap_or("нет")
            ),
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

/// Видимый штамп: PNG из `stamp::render_for_config` (текст по настройкам,
/// QR, логотип), страница из `stamp_page`, позиция — `stamp_box`; если штамп
/// с выросшей высотой вылезает за край страницы, он сдвигается внутрь.
fn build_appearance(cfg: &Config, src: &Path) -> Result<Appearance> {
    let (png, w, h) = crate::stamp::render_for_config(cfg).map_err(PdfError::Sign)?;
    let total_pages = std::fs::read(src)
        .ok()
        .and_then(|b| lopdf::Document::load_mem(&b).ok())
        .map(|d| d.get_pages().len())
        .unwrap_or(1)
        .max(1);
    let page = crate::stamp::page_number(cfg, total_pages).map_err(PdfError::Sign)?;
    let (mut x, mut y) = (
        cfg.stamp_box[0].max(0) as f64,
        cfg.stamp_box[1].max(0) as f64,
    );
    if let Some((pw, ph)) = page_size(src, page) {
        if x + w as f64 > pw {
            x = (pw - w as f64).max(0.0);
        }
        if y + h as f64 > ph {
            y = (ph - h as f64).max(0.0);
        }
    }
    Ok(Appearance {
        page,
        x,
        y,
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

/// Ширина и высота страницы (pt), число страниц — для визуального редактора.
pub fn page_info(src: &Path, page_no: usize) -> std::result::Result<(f64, f64, usize), String> {
    let bytes = std::fs::read(src).map_err(|e| format!("не открыть {}: {e}", src.display()))?;
    let doc = lopdf::Document::load_mem(&bytes).map_err(|e| format!("это не читаемый PDF: {e}"))?;
    let pages = doc.get_pages();
    let total = pages.len().max(1);
    let n = page_no.clamp(1, total);
    let (w, h) = page_size(src, n)
        .ok_or_else(|| "не удалось определить размер страницы (MediaBox)".to_string())?;
    Ok((w, h, total))
}

/// Ширина и высота страницы (pt) из `/MediaBox` — чтобы штамп не вышел за край.
fn page_size(src: &Path, page_no: usize) -> Option<(f64, f64)> {
    let bytes = std::fs::read(src).ok()?;
    let doc = lopdf::Document::load_mem(&bytes).ok()?;
    let pages = doc.get_pages();
    let (_, page_id) = pages.iter().find(|(n, _)| **n == page_no as u32)?;
    let page = doc.get_dictionary(*page_id).ok()?;
    let parent = page.get(b"Parent").ok().and_then(|o| o.as_reference().ok());
    let dict: &lopdf::Dictionary = match page.get(b"MediaBox") {
        Ok(_) => page,
        Err(_) => parent.and_then(|p| doc.get_dictionary(p).ok())?,
    };
    let arr = dict.get(b"MediaBox").ok()?.as_array().ok()?;
    let nums: Vec<f64> = arr
        .iter()
        .take(4)
        .map(|o| {
            o.as_f32()
                .ok()
                .map(f64::from)
                .or_else(|| o.as_i64().ok().map(|v| v as f64))
                .unwrap_or(0.0)
        })
        .collect();
    if nums.len() == 4 {
        Some(((nums[2] - nums[0]).abs(), (nums[3] - nums[1]).abs()))
    } else {
        None
    }
}
