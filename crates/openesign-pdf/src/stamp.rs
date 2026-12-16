//! Штамп подписи — копия штампа Python-версии (pyHanko `QRStampStyle`),
//! отрисованная в PNG: кириллический текст, QR-код слева, цветная рамка.
//!
//! Почему PNG, а не встроенный `Appearance.text` в pdf_signer:
//!
//!   * pdf_signer кодирует текст в WinAnsi — кириллица превращается в «?»;
//!   * у него нет настройки цвета текста/рамки (в Python — `stamp_color`).
//!
//! Поэтому весь штамп рисуется здесь (ab_glyph + qrcode) и вставляется одной
//! картинкой: та же геометрия (поля 9/5/5/5 pt, рамка 1 pt, размер/интерлиньяж
//! из конфига), те же цвета, тот же текст.
//!
//! Дополнительно к Python-версии (ключи config.json с `stamp_…`, Python их
//! игнорирует): выбор строк штампа, свободный текст, логотип PNG одним цветом
//! (цветом текста), страница штампа, автоматическая высота, перенос строк.

use ab_glyph::{point, Font, FontRef, PxScale, ScaleFont};
use openesign_core::config::Config;
use std::path::Path;

/// Пикселей на пункт (3 ≈ 216 dpi): чётко при печати и умеренный размер.
pub const SCALE: f32 = 3.0;

/// Поля внутри рамки, pt (как в Python: left=9, right=5, top=5, bottom=5).
const M_LEFT: f32 = 9.0;
const M_RIGHT: f32 = 5.0;
const M_TOP: f32 = 5.0;
const M_BOTTOM: f32 = 5.0;

/// Запасной шрифт (DejaVu Sans, свободная лицензия — см. assets/DejaVu-LICENSE.txt),
/// чтобы штамп с кириллицей работал даже без системных шрифтов.
const FALLBACK_FONT: &[u8] = include_bytes!("../assets/DejaVuSans.ttf");

/// Текст штампа по умолчанию — заголовок, если `stamp_header` пуст.
pub const DEFAULT_HEADER: &str = "Документ подписан электронной подписью";

// ---------------------------------------------------------------------------
// Текст штампа
// ---------------------------------------------------------------------------

/// Составить строки штампа по настройкам. `fp_grouped` — отпечаток сертификата,
/// сгруппированный по 4 символа (пусто, если сертификата нет).
/// По умолчанию получается ровно текст Python-версии:
/// заголовок, подписант, дата/время, «Сертификат (SHA-256):» + отпечаток
/// двумя строками по 8 групп, «Самоподписанный сертификат».
pub fn compose_lines(cfg: &Config, fp_grouped: &str) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    if cfg.stamp_show_header {
        v.push(if cfg.stamp_header.trim().is_empty() {
            DEFAULT_HEADER.to_string()
        } else {
            cfg.stamp_header.trim().to_string()
        });
    }
    v.push(if cfg.common_name.trim().is_empty() {
        "—".to_string()
    } else {
        cfg.common_name.trim().to_string()
    });
    let push_if = |v: &mut Vec<String>, on: bool, s: &str| {
        if on && !s.trim().is_empty() {
            v.push(s.trim().to_string());
        }
    };
    push_if(&mut v, cfg.stamp_show_title, &cfg.title);
    push_if(&mut v, cfg.stamp_show_organization, &cfg.organization);
    push_if(&mut v, cfg.stamp_show_unit, &cfg.unit);
    if cfg.stamp_show_email && !cfg.email.trim().is_empty() && !cfg.email.contains("CHANGE-ME") {
        v.push(cfg.email.trim().to_string());
    }
    if cfg.stamp_show_city {
        let mut parts: Vec<&str> = Vec::new();
        if !cfg.city.trim().is_empty() {
            parts.push(cfg.city.trim());
        }
        if !cfg.region.trim().is_empty() {
            parts.push(cfg.region.trim());
        }
        if !parts.is_empty() {
            v.push(parts.join(", "));
        }
    }
    if cfg.stamp_show_date {
        v.push(chrono::Utc::now().format("%d.%m.%Y %H:%M UTC").to_string());
    }
    if cfg.stamp_show_validity || cfg.stamp_show_serial {
        if let Some(info) = openesign_core::trust::own_cert_info(cfg) {
            if cfg.stamp_show_validity {
                v.push(format!("Действует до {}", rus_date(&info.not_after)));
            }
            if cfg.stamp_show_serial && !info.serial_hex.is_empty() {
                let s = &info.serial_hex;
                v.push(format!(
                    "Сертификат № {}",
                    if s.len() > 16 { &s[s.len() - 16..] } else { s }
                ));
            }
        }
    }
    let fp_parts: Vec<&str> = fp_grouped.split_whitespace().collect();
    if cfg.stamp_show_fingerprint && !fp_parts.is_empty() {
        v.push("Сертификат (SHA-256):".to_string());
        let groups: Vec<String> = (0..16)
            .map(|i| {
                fp_parts
                    .get(i)
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "    ".to_string())
            })
            .collect();
        v.push(groups[..8].join(" "));
        v.push(groups[8..].join(" "));
    }
    if cfg.stamp_show_selfsigned {
        v.push("Самоподписанный сертификат".to_string());
    }
    for line in cfg.stamp_extra.lines().take(3) {
        v.push(line.trim_end().to_string());
    }
    v
}

/// «2028-12-07 06:30:00Z» → «07.12.2028»; незнакомый формат — как есть.
fn rus_date(s: &str) -> String {
    let b: Vec<char> = s.trim().chars().collect();
    if b.len() >= 10 && b[4] == '-' && b[7] == '-' {
        let d: String = b[8..10].iter().collect();
        let m: String = b[5..7].iter().collect();
        let y: String = b[0..4].iter().collect();
        return format!("{d}.{m}.{y}");
    }
    s.trim().to_string()
}

/// Адрес для QR-кода: `verify_url#<отпечаток>`, если задан `verify_url`.
pub fn qr_url_for(cfg: &Config, fp: &str) -> Option<String> {
    if cfg.verify_url.trim().is_empty() || fp.is_empty() {
        return None;
    }
    Some(format!(
        "{}#{}",
        cfg.verify_url.trim().trim_end_matches('/'),
        fp
    ))
}

/// Номер страницы для штампа (1-based) по `stamp_page`: 0 — первая,
/// -1 — последняя, N — страница N.
pub fn page_number(cfg: &Config, total_pages: usize) -> Result<usize, String> {
    let n = total_pages;
    if n == 0 {
        return Err("в документе нет страниц".into());
    }
    let p = cfg.stamp_page;
    if p < -1 {
        return Err(format!(
            "stamp_page: ожидается 0 (первая), -1 (последняя) или номер страницы, получено {p}"
        ));
    }
    let idx = if p == -1 {
        n
    } else if p == 0 {
        1
    } else {
        p as usize
    };
    if idx > n {
        return Err(format!(
            "в документе {n} стр., а штамп назначен на стр. {idx}"
        ));
    }
    Ok(idx)
}

// ---------------------------------------------------------------------------
// Шрифт и перенос строк
// ---------------------------------------------------------------------------

fn glyph_of(font: &FontRef, ch: char) -> ab_glyph::GlyphId {
    let mut gid = font.glyph_id(ch);
    if gid.0 == 0 {
        gid = font.glyph_id('?');
    }
    gid
}

fn text_width(font: &FontRef, px: PxScale, s: &str) -> f32 {
    let sf = font.as_scaled(px);
    s.chars().map(|ch| sf.h_advance(glyph_of(font, ch))).sum()
}

/// Перенос по словам под ширину `max_w` (px); слово длиннее строки рубится по символам.
fn wrap_line(font: &FontRef, px: PxScale, line: &str, max_w: f32) -> Vec<String> {
    if line.trim().is_empty() {
        return vec![String::new()];
    }
    let sf = font.as_scaled(px);
    let space = sf.h_advance(font.glyph_id(' '));
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0.0f32;
    for word in line.split(' ').filter(|w| !w.is_empty()) {
        let ww = text_width(font, px, word);
        if !cur.is_empty() && cur_w + space + ww > max_w {
            out.push(std::mem::take(&mut cur));
            cur_w = 0.0;
        }
        if cur.is_empty() && ww > max_w {
            let mut chunk = String::new();
            let mut cw = 0.0f32;
            for ch in word.chars() {
                let adv = sf.h_advance(glyph_of(font, ch));
                if !chunk.is_empty() && cw + adv > max_w {
                    out.push(std::mem::take(&mut chunk));
                    cw = 0.0;
                }
                chunk.push(ch);
                cw += adv;
            }
            cur = chunk;
            cur_w = cw;
            continue;
        }
        if !cur.is_empty() {
            cur.push(' ');
            cur_w += space;
        }
        cur.push_str(word);
        cur_w += ww;
    }
    out.push(cur);
    out
}

// ---------------------------------------------------------------------------
// Логотип: PNG → маска «чернил» → рисуется цветом штампа
// ---------------------------------------------------------------------------

struct InkMask {
    w: usize,
    h: usize,
    ink: Vec<f32>,
}

/// Прочитать PNG и получить маску 0..1: 1 — «чернила» (будут цвета текста),
/// 0 — прозрачное/фоновое. Цветной, чёрно-белый логотип или логотип с
/// прозрачностью дают один результат — силуэт в цвете штампа.
fn load_ink_mask(path: &Path) -> Result<InkMask, String> {
    let (w, h, ch, data) = decode_png(path)?;
    let px = |x: usize, y: usize| -> [f32; 4] {
        let i = (y * w + x) * ch;
        let f = |k: usize| data[i + k] as f32 / 255.0;
        match ch {
            1 => [f(0), f(0), f(0), 1.0],
            2 => [f(0), f(0), f(0), f(1)],
            3 => [f(0), f(1), f(2), 1.0],
            _ => [f(0), f(1), f(2), f(3)],
        }
    };
    let has_alpha = ch == 2 || ch == 4;
    // Опорный цвет «фона»: для прозрачных изображений — белый или чёрный
    // (если непрозрачные пиксели в основном светлые, фон чёрный), иначе —
    // цвет углов картинки.
    let mut refc = [1.0f32, 1.0, 1.0];
    if has_alpha {
        let (mut sum, mut n) = (0.0f32, 0usize);
        for y in 0..h {
            for x in 0..w {
                let p = px(x, y);
                if p[3] > 0.25 {
                    sum += 0.2126 * p[0] + 0.7152 * p[1] + 0.0722 * p[2];
                    n += 1;
                }
            }
        }
        if n > 0 && sum / n as f32 > 0.65 {
            refc = [0.0, 0.0, 0.0];
        }
    } else {
        // Фон — самый частый цвет углов; при равенстве — более светлый
        // (фон обычно светлее рисунка).
        let corners = [px(0, 0), px(w - 1, 0), px(0, h - 1), px(w - 1, h - 1)];
        let mut best: Option<(usize, f32, [f32; 3])> = None;
        for c in corners {
            let same = corners
                .iter()
                .filter(|o| (0..3).all(|k| (o[k] - c[k]).abs() < 0.08))
                .count();
            let lum = 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
            let cand = (same, lum, [c[0], c[1], c[2]]);
            let better = match best {
                None => true,
                Some((n, l, _)) => same > n || (same == n && lum > l),
            };
            if better {
                best = Some(cand);
            }
        }
        if let Some((_, _, c)) = best {
            refc = c;
        }
    }
    let mut ink = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let p = px(x, y);
            let d = (0..3)
                .map(|k| (p[k] - refc[k]).abs())
                .fold(0.0f32, f32::max);
            let a = if has_alpha { p[3] } else { 1.0 };
            let v = (a * d).min(1.0);
            ink.push(if v < 0.04 { 0.0 } else { v });
        }
    }
    Ok(InkMask { w, h, ink })
}

/// Декодировать PNG в 8-битные Gray/GrayA/RGB/RGBA (палитра и tRNS разворачиваются).
fn decode_png(path: &Path) -> Result<(usize, usize, usize, Vec<u8>), String> {
    let file = std::fs::File::open(path)
        .map_err(|e| format!("логотип: не открыть {}: {e}", path.display()))?;
    let mut decoder = png::Decoder::new(std::io::BufReader::new(file));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("логотип PNG: {e}"))?;
    let size = reader
        .output_buffer_size()
        .ok_or("логотип PNG слишком большой")?;
    let mut buf = vec![0u8; size];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("логотип PNG: {e}"))?;
    let ch = match reader.output_color_type().0 {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => 1,
    };
    if info.width == 0 || info.height == 0 {
        return Err("логотип PNG: пустое изображение".into());
    }
    Ok((info.width as usize, info.height as usize, ch, buf))
}

fn sample_bilinear(m: &InkMask, fx: f32, fy: f32) -> f32 {
    let x0 = fx.floor().clamp(0.0, (m.w - 1) as f32);
    let y0 = fy.floor().clamp(0.0, (m.h - 1) as f32);
    let x1 = (x0 + 1.0).min((m.w - 1) as f32);
    let y1 = (y0 + 1.0).min((m.h - 1) as f32);
    let tx = fx - x0;
    let ty = fy - y0;
    let g = |x: f32, y: f32| m.ink[y as usize * m.w + x as usize];
    let a = g(x0, y0) * (1.0 - tx) + g(x1, y0) * tx;
    let b = g(x0, y1) * (1.0 - tx) + g(x1, y1) * tx;
    a * (1.0 - ty) + b * ty
}

fn blend(canvas: &mut [u8], cw: u32, ch: u32, x: i32, y: i32, a: f32, color: [u8; 3]) {
    if x < 0 || y < 0 || x >= cw as i32 || y >= ch as i32 {
        return;
    }
    let idx = ((y as u32 * cw + x as u32) * 3) as usize;
    for k in 0..3 {
        canvas[idx + k] = (canvas[idx + k] as f32 * (1.0 - a) + color[k] as f32 * a).round() as u8;
    }
}

/// Нарисовать маску в высоту `th` px (ширина — по пропорции) цветом `color`.
///
/// Аргументы — координаты и размеры: сворачивать их в структуру пришлось бы
/// в каждом вызове, а вызывается функция из одного места.
#[allow(clippy::too_many_arguments)]
fn draw_mask(
    canvas: &mut [u8],
    cw: u32,
    ch: u32,
    mask: &InkMask,
    x0: i32,
    y0: i32,
    th: u32,
    color: [u8; 3],
) -> u32 {
    let tw = ((th as f32 * mask.w as f32 / mask.h as f32).round() as u32).max(1);
    for ty in 0..th {
        for tx in 0..tw {
            let sx = (tx as f32 + 0.5) / tw as f32 * mask.w as f32 - 0.5;
            let sy = (ty as f32 + 0.5) / th as f32 * mask.h as f32 - 0.5;
            let a = sample_bilinear(mask, sx.max(0.0), sy.max(0.0));
            if a > 0.0 {
                blend(canvas, cw, ch, x0 + tx as i32, y0 + ty as i32, a, color);
            }
        }
    }
    tw
}

// ---------------------------------------------------------------------------
// Раскладка и отрисовка
// ---------------------------------------------------------------------------

struct Layout {
    w: u32,
    h: u32,
    bw: u32,
    qr: Option<(u32, u32, u32, u32, qrcode::QrCode)>, // x, y, side, module, code
    logo: Option<(u32, u32, u32, InkMask)>,           // x, y, h, mask
    text_x: f32,
    text_top: f32, // верхняя граница текстового блока (абсолютная)
    lines: Vec<String>,
    px: PxScale,
    leading: f32,
}

/// Многострочный блок текста: перенос по словам + высота в пикселях.
fn text_block(
    font: &FontRef,
    fs_pt: f32,
    lead_pt: f32,
    text: &str,
    col_w: f32,
) -> (Vec<String>, f32) {
    let px = PxScale {
        x: fs_pt * SCALE,
        y: fs_pt * SCALE,
    };
    let mut lines = Vec::new();
    for line in text.lines() {
        lines.extend(wrap_line(font, px, line, col_w));
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    let sf = font.as_scaled(px);
    let text_h = (lines.len() as f32 - 1.0) * (lead_pt * SCALE) + sf.ascent() - sf.descent();
    (lines, text_h)
}

/// QR-код при масштабе `f` (f = 1 → настроенный размер).
struct ScaledQr {
    module: u32,
    side: u32,
}

/// Логотип при масштабе `f`.
struct ScaledLogo {
    lw: f32,
    lh: f32,
}

/// Размещение рядовых элементов (QR + логотип) относительно внутренней области.
struct Placement {
    stacked: bool,
    text_x: f32,
    col_w: f32,
    row_h: f32,
    qr: Option<ScaledQr>,
    logo: Option<ScaledLogo>,
    qr_x: u32,
    logo_x: u32,
    logo_rel_y: f32, // в штабеле: y внутри верхнего ряда
    qr_rel_y: f32,
}

/// Разместить QR и логотип в выбранном режиме.
/// `stacked = true`: элементы верхним рядом по центру, текст — всю ширину.
#[allow(clippy::too_many_arguments)]
fn place(
    stacked: bool,
    inner_x: f32,
    max_x: f32,
    inner_w: f32,
    cap_h: f32,
    qr: Option<ScaledQr>,
    logo: Option<ScaledLogo>,
    logo_ratio: f32,
) -> Placement {
    const GAP: f32 = 6.0 * SCALE;
    let min_text = 40.0 * SCALE;
    if stacked {
        let lw = logo.as_ref().map(|l| l.lw).unwrap_or(0.0);
        let qw = qr.as_ref().map(|q| q.side as f32).unwrap_or(0.0);
        let n = logo.is_some() as usize + qr.is_some() as usize;
        let gap = if n == 2 { GAP } else { 0.0 };
        let row_h = logo
            .as_ref()
            .map(|l| l.lh)
            .unwrap_or(0.0)
            .max(qr.as_ref().map(|q| q.side as f32).unwrap_or(0.0));
        let total = lw + gap + qw;
        let mut x = inner_x + ((inner_w - total).max(0.0)) / 2.0;
        let logo_rel_y = logo.as_ref().map(|l| (row_h - l.lh) / 2.0).unwrap_or(0.0);
        let qr_rel_y = qr
            .as_ref()
            .map(|q| (row_h - q.side as f32) / 2.0)
            .unwrap_or(0.0);
        let logo_x = x as u32;
        if let Some(l) = &logo {
            x += l.lw + gap;
        }
        let qr_x = x as u32;
        Placement {
            stacked: true,
            text_x: inner_x,
            col_w: inner_w,
            row_h,
            qr,
            logo,
            qr_x,
            logo_x,
            logo_rel_y,
            qr_rel_y,
        }
    } else {
        let mut tx = inner_x;
        let qr_x = tx as u32;
        if let Some(q) = &qr {
            tx += q.side as f32 + GAP;
        }
        let logo_x = tx as u32;
        // Логотип: не шире остатка колонки; если не влезает — не рисуем.
        let logo = logo.and_then(|l| {
            let avail = max_x - tx - GAP - min_text;
            if avail <= 12.0 * SCALE {
                return None;
            }
            let mut lh = l.lh.min(cap_h);
            let mut lw = lh * logo_ratio;
            if lw > avail {
                lh = (lh * avail / lw).max(12.0 * SCALE);
                lw = (lh * logo_ratio).max(1.0);
            }
            if lw > max_x - tx - GAP {
                return None;
            }
            Some(ScaledLogo { lw, lh })
        });
        if let Some(l) = &logo {
            tx += l.lw + GAP;
        }
        Placement {
            stacked: false,
            text_x: tx,
            col_w: (max_x - tx).max(8.0 * SCALE),
            row_h: 0.0,
            qr,
            logo,
            qr_x,
            logo_x,
            logo_rel_y: 0.0,
            qr_rel_y: 0.0,
        }
    }
}

/// Результат раскладки при масштабе `f`.
struct Work {
    f: f32,
    placement: Placement,
    lines: Vec<String>,
    text_h: f32,
    row_extra: f32,
    needed: f32,
    longest_ok: bool,
}

/// Полная раскладка при масштабе `f` (f=1 → настроенный кегль) в обоих режимах.
#[allow(clippy::too_many_arguments)]
fn eval_layout(
    font: &FontRef,
    text: &str,
    mode_stacked: bool,
    f: f32,
    inner_x: f32,
    max_x: f32,
    inner_w: f32,
    cap_h: f32,
    qr_raw: &Option<(qrcode::QrCode, u32, u32)>, // код, total, base_module
    logo_base_lh: Option<f32>,
    logo_ratio: f32,
    cfg_fs: f32,
    cfg_lead: f32,
    base_longest: f32,
) -> Work {
    let scale = SCALE;
    let fs = cfg_fs * f;
    let lead = (cfg_lead * f).max(fs + 0.5);
    let gap = 6.0 * scale;

    let qr = qr_raw.as_ref().map(|(_code, total, base_module)| {
        let cap = cap_h.max(24.0 * scale);
        let module = ((*base_module as f32 * f).floor() as u32).max(1);
        let side = module * *total;
        if side as f32 > cap {
            let m = ((cap / *total as f32).floor() as u32).max(1);
            ScaledQr {
                module: m,
                side: m * *total,
            }
        } else {
            ScaledQr { module, side }
        }
    });
    let logo = logo_base_lh.map(|lh0| {
        let lh = (lh0 * f).clamp(6.0 * scale, cap_h);
        ScaledLogo {
            lw: (lh * logo_ratio).max(1.0),
            lh,
        }
    });

    // Выбор режима делается снаружи через `mode_stacked`; здесь — оценка колонки.
    let longest = base_longest * f;
    let placement = place(
        mode_stacked,
        inner_x,
        max_x,
        inner_w,
        cap_h,
        qr,
        logo,
        logo_ratio,
    );
    let (lines, text_h) = text_block(font, fs, lead, text, placement.col_w);
    let longest_ok = longest <= placement.col_w + 1.0;
    let has_items = placement.qr.is_some() || placement.logo.is_some();
    let row_extra = if placement.stacked && has_items {
        placement.row_h + gap
    } else {
        0.0
    };
    let needed = (M_TOP + M_BOTTOM) * scale + 2.0 * scale + row_extra + text_h + 2.0 * scale;
    Work {
        f,
        placement,
        lines,
        text_h,
        row_extra,
        needed,
        longest_ok,
    }
}

/// Лучший из вариантов: влезающий и более заполненный — лучше.
fn pick_better(a: Work, b: Work, target: f32) -> Work {
    let a_ok = a.longest_ok && a.needed <= target;
    let b_ok = b.longest_ok && b.needed <= target;
    match (a_ok, b_ok) {
        (true, true) => {
            if a.needed >= b.needed {
                a
            } else {
                b
            }
        }
        (true, false) => a,
        (false, true) => b,
        (false, false) => {
            if a.needed <= b.needed {
                a
            } else {
                b
            }
        }
    }
}

/// Раскладка целиком: элементы масштабируются вместе с текстом ВНУТРЬ
/// настроенной коробки. Высота коробки увеличивается только если даже
/// минимальный кегль не спасает (и только при `stamp_auto_height`).
///
/// Всё в пикселях (SCALE на пункт).
fn compute_layout(
    font: &FontRef,
    cfg: &Config,
    text: &str,
    width_pt: f32,
    height_pt: f32,
    qr_url: Option<&str>,
) -> Result<Layout, String> {
    let scale = SCALE;
    let w = (width_pt * scale).round().max(1.0) as u32;
    let cfg_h = (height_pt * scale).round().max(1.0) as u32;
    let inner_x = M_LEFT * scale + scale.ceil();
    let inner_y = M_TOP * scale + scale.ceil();
    let bw = scale.ceil() as u32;
    // QR/логотип отсчитываются от *настроенной* высоты штампа.
    let cfg_inner_h = ((cfg.stamp_box[3].max(8) as f32) * scale
        - 2.0 * scale.ceil()
        - (M_TOP + M_BOTTOM) * scale)
        .max(16.0);
    let cap_h = cfg_inner_h;
    let max_x = w as f32 - bw as f32 - M_RIGHT * scale;
    let inner_w = max_x - inner_x;

    let cfg_fs = cfg.stamp_font_size.max(4) as f32;
    let cfg_lead = cfg.stamp_leading.max(cfg.stamp_font_size).max(1) as f32;
    const MIN_FS: f32 = 5.0;
    let min_f = MIN_FS / cfg_fs;
    let step = 0.5 / cfg_fs;

    // --- QR: строим один раз; размер зависит от f ---
    let qr_raw: Option<(qrcode::QrCode, u32, u32)> = qr_url
        .filter(|u| !u.is_empty())
        .map(|url| -> Result<(qrcode::QrCode, u32, u32), String> {
            let code = qrcode::QrCode::new(url.as_bytes()).map_err(|e| format!("QR-код: {e}"))?;
            let total = code.width() as u32 + 4; // quiet zone 2 модуля с каждой стороны
            let qr_cap = cap_h
                .min(52.0 * scale) // QR не должен занимать полштампа: 52 pt достаточно для сканера
                .min(inner_w - 40.0 * scale - 6.0 * scale)
                .max(24.0 * scale);
            let module = ((qr_cap / total as f32).floor() as u32).max(1);
            Ok((code, total, module))
        })
        .transpose()?;

    // --- Логотип: маска один раз; высота зависит от f ---
    let mut logo_ratio = 1.0f32;
    let mut logo_base_lh: Option<f32> = None;
    let mut mask_slot: Option<InkMask> = None;
    let logo_path = cfg.stamp_logo_path.trim();
    if !logo_path.is_empty() {
        let mask = load_ink_mask(Path::new(logo_path))?;
        logo_ratio = mask.w as f32 / mask.h.max(1) as f32;
        let mut lh = ((cfg.stamp_logo_height.max(8) as f32) * scale)
            .min(cap_h)
            .max(1.0);
        let avail = inner_w.min(cap_h * 2.5);
        let lw = lh * logo_ratio;
        if lw > avail {
            lh = (lh * avail / lw).max(8.0 * scale);
        }
        logo_base_lh = Some(lh);
        mask_slot = Some(mask);
    }

    // Самая длинная лексема при f=1 (для оценки влезания в колонку).
    let base_longest = {
        let px = PxScale {
            x: cfg_fs * scale,
            y: cfg_fs * scale,
        };
        text.split_whitespace()
            .map(|w| text_width(font, px, w))
            .fold(0.0f32, f32::max)
    };

    let target = cfg_h as f32;
    let eval = |f: f32, stacked: bool| {
        eval_layout(
            font,
            text,
            stacked,
            f,
            inner_x,
            max_x,
            inner_w,
            cap_h,
            &qr_raw,
            logo_base_lh,
            logo_ratio,
            cfg_fs,
            cfg_lead,
            base_longest,
        )
    };

    // Сжатие, пока влезает (или до минимального кегля).
    let mut f = 1.0f32;
    let mut best = pick_better(eval(f, false), eval(f, true), target);
    loop {
        if (best.longest_ok && best.needed <= target) || f <= min_f {
            break;
        }
        f = (f - step).max(min_f);
        best = pick_better(eval(f, false), eval(f, true), target);
    }
    // Дозаполнение: увеличиваем до 1.5× настроенного кегля (не крупнее 16 pt), пока влезает.
    let f_max = 1.5f32.min(16.0 / cfg_fs);
    let mut fu = f + step;
    while fu <= f_max + 1e-6 {
        let cand = pick_better(eval(fu, false), eval(fu, true), target);
        if cand.longest_ok && cand.needed <= target {
            best = cand;
            fu += step;
        } else {
            break;
        }
    }

    // --- Итоговая высота ---
    let needed = best.needed;
    let h = if cfg.stamp_auto_height {
        cfg_h.max(needed.round() as u32)
    } else {
        cfg_h
    };
    let inner_h = h as f32 - 2.0 * bw as f32 - (M_TOP + M_BOTTOM) * scale;
    let p = &best.placement;
    let (text_top, block_top) = if p.stacked {
        let block = best.row_extra + best.text_h;
        let pad = ((inner_h - block).max(0.0)) / 2.0;
        (inner_y + pad + best.row_extra, inner_y + pad)
    } else {
        let pad = ((inner_h - best.text_h.max(0.0)).max(0.0)) / 2.0;
        (inner_y + pad, inner_y + pad)
    };

    // --- Позиции элементов (абсолютные Y) ---
    let mut qr = None;
    if let Some(q) = &p.qr {
        let (module, side) = (q.module, q.side);
        let y = if p.stacked {
            block_top + p.qr_rel_y
        } else {
            inner_y + ((inner_h - side as f32).max(0.0)) / 2.0
        };
        qr = Some((
            p.qr_x,
            y as u32,
            side,
            module,
            qr_raw.map(|q| q.0).expect("qr exists"),
        ));
    }
    let mut logo = None;
    if let (Some(l), Some(mask)) = (&p.logo, mask_slot) {
        let lh = l.lh;
        let y = if p.stacked {
            block_top + p.logo_rel_y
        } else {
            inner_y + ((inner_h - lh).max(0.0)) / 2.0
        };
        logo = Some((p.logo_x, y as u32, lh.round() as u32, mask));
    }

    let fs = cfg_fs * best.f;
    let px = PxScale {
        x: fs * scale,
        y: fs * scale,
    };
    let leading = (cfg_lead * best.f).max(fs + 0.5) * scale;

    Ok(Layout {
        w,
        h,
        bw,
        qr,
        logo,
        text_x: p.text_x,
        text_top,
        lines: best.lines,
        px,
        leading,
    })
}

/// Рамка, QR-код и логотип. Текст рисуется в `render_stamp` (там живёт шрифт).
fn draw(layout: &Layout, cfg: &Config) -> Vec<u8> {
    let Layout { w, h, bw, .. } = *layout;
    let color = hex_rgb(&cfg.stamp_color);
    let mut canvas = vec![255u8; (w * h * 3) as usize];

    // Рамка 1 pt цветом штампа (border_width=1, border_color=stamp_color).
    fill_rect(&mut canvas, w, h, 0, 0, w, bw, color);
    fill_rect(&mut canvas, w, h, 0, h - bw, w, bw, color);
    fill_rect(&mut canvas, w, h, 0, bw, bw, h - 2 * bw, color);
    fill_rect(&mut canvas, w, h, w - bw, bw, bw, h - 2 * bw, color);

    if let Some((qx, qy, _side, module, code)) = &layout.qr {
        let qy = *qy;
        let n = code.width();
        let quiet = 2usize;
        for (i, c) in code.to_colors().iter().enumerate() {
            if *c == qrcode::Color::Dark {
                let cx = (i % n) as u32;
                let cy = (i / n) as u32;
                fill_rect(
                    &mut canvas,
                    w,
                    h,
                    qx + (cx + quiet as u32) * module,
                    qy + (cy + quiet as u32) * module,
                    *module,
                    *module,
                    [0, 0, 0],
                );
            }
        }
    }

    if let Some((lx, ly, lh, mask)) = &layout.logo {
        draw_mask(&mut canvas, w, h, mask, *lx as i32, *ly as i32, *lh, color);
    }
    canvas
}

/// «#21305F» → [33, 48, 95]. При ошибке — тёмно-синий по умолчанию.
fn hex_rgb(s: &str) -> [u8; 3] {
    let t: String = s
        .trim()
        .trim_start_matches('#')
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if t.len() == 6 {
        let v = |a: usize| u8::from_str_radix(&t[a..a + 2], 16).unwrap_or(0);
        return [v(0), v(2), v(4)];
    }
    [0x21, 0x30, 0x5F]
}

#[allow(clippy::too_many_arguments)]
fn fill_rect(canvas: &mut [u8], w: u32, h: u32, x: u32, y: u32, rw: u32, rh: u32, color: [u8; 3]) {
    for yy in y..(y + rh).min(h) {
        for xx in x..(x + rw).min(w) {
            let idx = ((yy * w + xx) * 3) as usize;
            canvas[idx..idx + 3].copy_from_slice(&color);
        }
    }
}

fn encode_png_rgb(data: &[u8], w: u32, h: u32) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_compression(png::Compression::Fast);
        let mut writer = enc.write_header().map_err(|e| format!("PNG: {e}"))?;
        writer
            .write_image_data(data)
            .map_err(|e| format!("PNG: {e}"))?;
    }
    Ok(out)
}

/// Шрифт с кириллицей: `font_path` из конфига → системные (Windows/Linux/macOS)
/// → встроенный DejaVu Sans. Возвращает байты TTF/OTF.
pub fn find_font(cfg: &Config) -> Result<Vec<u8>, String> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if !cfg.font_path.is_empty() {
        candidates.push(std::path::PathBuf::from(&cfg.font_path));
    }
    let win = [
        "arial.ttf",
        "times.ttf",
        "tahoma.ttf",
        "segoeui.ttf",
        "calibri.ttf",
    ];
    for f in win {
        candidates.push(std::path::PathBuf::from(format!("C:/Windows/Fonts/{f}")));
    }
    candidates.push(std::path::PathBuf::from(
        "/System/Library/Fonts/Supplemental/Arial.ttf",
    ));
    candidates.push(std::path::PathBuf::from(
        "/System/Library/Fonts/Helvetica.ttc",
    ));
    let linux = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSerif-Regular.ttf",
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/freefont/FreeSans.ttf",
        "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
    ];
    for f in linux {
        candidates.push(std::path::PathBuf::from(f));
    }
    for p in candidates {
        if let Ok(bytes) = std::fs::read(&p) {
            if FontRef::try_from_slice_and_index(&bytes, 0).is_ok() {
                return Ok(bytes);
            }
        }
    }
    Ok(FALLBACK_FONT.to_vec())
}

/// Отрисовать штамп. `text` — многострочный текст (`\n`), длинные строки
/// переносятся по словам; `width_pt`/`height_pt` — размер штампа в пунктах
/// (при `stamp_auto_height` высота увеличивается под текст); `qr_url` — если
/// задан, слева рисуется QR-код на страницу проверки. Логотип PNG из
/// `stamp_logo_path` рисуется цветом текста.
pub fn render_stamp(
    cfg: &Config,
    text: &str,
    width_pt: f32,
    height_pt: f32,
    qr_url: Option<&str>,
) -> Result<Vec<u8>, String> {
    let font_bytes = find_font(cfg)?;
    let font = FontRef::try_from_slice_and_index(&font_bytes, 0)
        .map_err(|e| format!("не удалось прочитать шрифт: {e}"))?;
    let layout = compute_layout(&font, cfg, text, width_pt, height_pt, qr_url)?;
    let mut canvas = draw(&layout, cfg);

    // Текст рисуется здесь, где живёт шрифт.
    let sf = font.as_scaled(layout.px);
    let color = hex_rgb(&cfg.stamp_color);
    let ascent = sf.ascent();
    let descent = sf.descent();
    let max_x = layout.w as f32 - layout.bw as f32 - M_RIGHT * SCALE;
    let _ = descent;
    let mut baseline = layout.text_top + ascent;
    for line in &layout.lines {
        if baseline - ascent > layout.h as f32 {
            break;
        }
        let mut x = layout.text_x;
        for ch in line.chars() {
            let gid = glyph_of(&font, ch);
            let adv = sf.h_advance(gid);
            if x + adv > max_x {
                break;
            }
            if let Some(og) =
                sf.outline_glyph(gid.with_scale_and_position(layout.px, point(x, baseline)))
            {
                let b = og.px_bounds();
                let min_x = b.min.x.floor() as i32;
                let min_y = b.min.y.floor() as i32;
                og.draw(|gx, gy, c| {
                    if c <= 0.0 {
                        return;
                    }
                    blend(
                        &mut canvas,
                        layout.w,
                        layout.h,
                        min_x + gx as i32,
                        min_y + gy as i32,
                        c,
                        color,
                    );
                });
            }
            x += adv;
        }
        baseline += layout.leading;
    }

    encode_png_rgb(&canvas, layout.w, layout.h)
}

/// Размер штампа в пунктах с учётом переноса строк и авто-высоты
/// (столько же займёт картинка, вставленная в PDF).
pub fn measure_stamp(cfg: &Config, text: &str, qr_url: Option<&str>) -> Result<(f32, f32), String> {
    let font_bytes = find_font(cfg)?;
    let font = FontRef::try_from_slice_and_index(&font_bytes, 0)
        .map_err(|e| format!("не удалось прочитать шрифт: {e}"))?;
    let l = compute_layout(
        &font,
        cfg,
        text,
        cfg.stamp_box[2] as f32,
        cfg.stamp_box[3] as f32,
        qr_url,
    )?;
    Ok((l.w as f32 / SCALE, l.h as f32 / SCALE))
}

/// Готовый штамп для текущих настроек и сертификата: PNG + размер в пунктах.
/// Используется и при подписании, и для предпросмотра в интерфейсе.
pub fn render_for_config(cfg: &Config) -> Result<(Vec<u8>, f32, f32), String> {
    let fp = openesign_core::trust::own_fingerprint(cfg).unwrap_or_default();
    let text = compose_lines(cfg, &openesign_core::config::fp_grouped(&fp)).join("\n");
    let qr = qr_url_for(cfg, &fp);
    let (w, h) = measure_stamp(cfg, &text, qr.as_deref())?;
    let png = render_stamp(cfg, &text, w, h, qr.as_deref())?;
    Ok((png, w, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(cfg: &Config) -> Vec<String> {
        compose_lines(cfg, "ABCD EFGH 1234 5678 9ABC DEF0 1122 3344")
    }

    #[test]
    fn default_text_matches_python() {
        let cfg = Config::default();
        let l = lines(&cfg);
        assert_eq!(l.len(), 7);
        assert_eq!(l[0], DEFAULT_HEADER);
        assert_eq!(l[3], "Сертификат (SHA-256):");
        assert_eq!(l[4].split_whitespace().count(), 8);
        assert_eq!(l[6], "Самоподписанный сертификат");
        assert!(l[2].ends_with(" UTC"));
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // так читается понятнее, чем литерал на 40 полей
    fn optional_lines_and_extra_text() {
        let mut cfg = Config::default();
        cfg.common_name = "Иванов И. И.".into();
        cfg.title = "Директор".into();
        cfg.organization = "ООО «Ромашка»".into();
        cfg.email = "CHANGE-ME@example.ru".into();
        cfg.stamp_show_title = true;
        cfg.stamp_show_organization = true;
        cfg.stamp_show_email = true;
        cfg.stamp_show_fingerprint = false;
        cfg.stamp_extra = "Документ № 12\nСтрока 2\nСтрока 3\nСтрока 4".into();
        let l = lines(&cfg);
        assert!(l.contains(&"Директор".to_string()));
        assert!(l.contains(&"ООО «Ромашка»".to_string()));
        assert!(!l.iter().any(|s| s.contains("CHANGE-ME")));
        assert!(!l.iter().any(|s| s.contains("Сертификат (SHA-256)")));
        assert_eq!(l.iter().filter(|s| s.starts_with("Строка")).count(), 2);
        assert!(l.contains(&"Документ № 12".to_string()));
    }

    #[test]
    fn stamp_png_renders_with_cyrillic_and_qr() {
        let cfg = Config::default();
        let png = render_stamp(
            &cfg,
            "Документ подписан электронной подписью\nИванов Иван\n08.12.2026 10:00 UTC\nСертификат (SHA-256):\nABCD EFGH\nIJKL\nСамоподписанный сертификат",
            240.0,
            120.0,
            Some("https://example.invalid/verify#ABCD"),
        )
        .expect("stamp render");
        assert_eq!(&png[1..4], b"PNG");
        assert!(png.len() > 1000);
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)] // см. выше
    fn auto_height_grows_for_many_lines_and_wraps_long_lines() {
        let mut cfg = Config::default();
        cfg.stamp_box = [40, 56, 110, 60]; // узкий штамп — текст обязан перенестись
        cfg.stamp_extra = "Очень длинная строка с многими словами, которая обязана перенестись на несколько строк в узком штампе\nЕщё одна".into();
        let text = lines(&cfg).join("\n");
        let (w, h) = measure_stamp(&cfg, &text, None).unwrap();
        assert_eq!(w, 110.0);
        assert!(h > 60.0, "auto height should grow, got {h}");
        cfg.stamp_auto_height = false;
        assert_eq!(measure_stamp(&cfg, &text, None).unwrap().1, 60.0);
        let font_bytes = find_font(&cfg).unwrap();
        let font = FontRef::try_from_slice_and_index(&font_bytes, 0).unwrap();
        let wrapped = wrap_line(
            &font,
            PxScale { x: 24.0, y: 24.0 },
            "aaaa bbbb cccc dddd",
            text_width(&font, PxScale { x: 24.0, y: 24.0 }, "aaaa bbbb") + 1.0,
        );
        assert_eq!(
            wrapped,
            vec!["aaaa bbbb".to_string(), "cccc dddd".to_string()]
        );
    }

    #[test]
    fn page_number_rules() {
        let mut cfg = Config::default();
        assert_eq!(page_number(&cfg, 3).unwrap(), 1);
        cfg.stamp_page = -1;
        assert_eq!(page_number(&cfg, 3).unwrap(), 3);
        cfg.stamp_page = 2;
        assert_eq!(page_number(&cfg, 3).unwrap(), 2);
        cfg.stamp_page = 4;
        assert!(page_number(&cfg, 3).is_err());
    }

    #[test]
    fn rus_date_formats() {
        assert_eq!(rus_date("2028-12-07 06:30:00Z"), "07.12.2028");
        assert_eq!(rus_date("sometime"), "sometime");
    }

    #[test]
    fn logo_tint_ignores_original_color() {
        // 4×4: слева непрозрачный красный, справа прозрачный → маска 1 и 0.
        let mut img = vec![0u8; 4 * 4 * 4];
        for y in 0..4 {
            for x in 0..2 {
                let i = (y * 4 + x) * 4;
                img[i] = 255; // красный
                img[i + 3] = 255;
            }
        }
        let path = std::env::temp_dir().join("openesign_logo_test.png");
        {
            let mut enc = png::Encoder::new(std::fs::File::create(&path).unwrap(), 4, 4);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header().unwrap().write_image_data(&img).unwrap();
        }
        let m = load_ink_mask(&path).unwrap();
        assert_eq!(m.ink[0], 1.0);
        assert_eq!(m.ink[2], 0.0); // x=2 — прозрачный
                                   // Чёрно-белый логотип на белом фоне без прозрачности: чёрное → 1, белое → 0.
        let rgb: Vec<u8> = (0..16)
            .flat_map(|i| {
                if i % 4 < 2 {
                    [0u8, 0, 0]
                } else {
                    [255u8, 255, 255]
                }
            })
            .collect();
        {
            let mut enc = png::Encoder::new(std::fs::File::create(&path).unwrap(), 4, 4);
            enc.set_color(png::ColorType::Rgb);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header().unwrap().write_image_data(&rgb).unwrap();
        }
        let m = load_ink_mask(&path).unwrap();
        assert_eq!(m.ink[0], 1.0);
        assert_eq!(m.ink[2], 0.0); // x=2 — белый фон
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn hex_rgb_parses() {
        assert_eq!(hex_rgb("#21305F"), [0x21, 0x30, 0x5F]);
        assert_eq!(hex_rgb("FFFFFF"), [255, 255, 255]);
        assert_eq!(hex_rgb("bad"), [0x21, 0x30, 0x5F]);
    }
}
