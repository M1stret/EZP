//! Штамп подписи — точная копия штампа Python-версии (pyHanko `QRStampStyle`),
//! отрисованная в PNG: кириллический текст, QR-код слева, цветная рамка.
//!
//! Почему PNG, а не встроенный `Appearance.text` в pdf_signer:
//!  * pdf_signer кодирует текст в WinAnsi — кириллица превращается в «?»;
//!  * у него нет настройки цвета текста/рамки (в Python — `stamp_color`).
//! Поэтому весь штамп рисуется здесь (ab_glyph + qrcode) и вставляется одной
//! картинкой: та же геометрия (поля 9/5/5/5 pt, рамка 1 pt, размер/интерлиньяж
//! из конфига), те же цвета, тот же текст.

use ab_glyph::{Font, FontRef, PxScale, ScaleFont, point};
use esign_core::config::Config;

/// Пикселей на пункт (3 ≈ 216 dpi): чётко при печати и умеренный размер.
pub const SCALE: f32 = 3.0;

/// Запасной шрифт (DejaVu Sans, свободная лицензия — см. assets/DejaVu-LICENSE.txt),
/// чтобы штамп с кириллицей работал даже без системных шрифтов.
const FALLBACK_FONT: &[u8] = include_bytes!("../assets/DejaVuSans.ttf");

/// Отрисовать штамп. `text` — уже готовый многострочный текст,
/// `width_pt`/`height_pt` — размер штампа в пунктах (stamp_box),
/// `qr_url` — если задан, слева рисуется QR-код на страницу проверки.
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
    let color = hex_rgb(&cfg.stamp_color);

    let scale = SCALE;
    let w = (width_pt * scale).round().max(1.0) as u32;
    let h = (height_pt * scale).round().max(1.0) as u32;
    let mut canvas = vec![255u8; (w * h * 3) as usize];

    // Рамка 1 pt цветом штампа (border_width=1, border_color=stamp_color).
    let bw = scale.ceil() as u32;
    fill_rect(&mut canvas, w, h, 0, 0, w, bw, color);
    fill_rect(&mut canvas, w, h, 0, h - bw, w, bw, color);
    fill_rect(&mut canvas, w, h, 0, bw, bw, h - 2 * bw, color);
    fill_rect(&mut canvas, w, h, w - bw, bw, bw, h - 2 * bw, color);

    // Поля внутреннего содержимого: left=9, right=5, top=5, bottom=5 (pt).
    let m_left = 9.0 * scale;
    let m_right = 5.0 * scale;
    let m_top = 5.0 * scale;
    let m_bottom = 5.0 * scale;
    let inner_x = bw as f32 + m_left;
    let inner_y = bw as f32 + m_top;
    let _inner_w = w as f32 - 2.0 * bw as f32 - m_left - m_right;
    let inner_h = h as f32 - 2.0 * bw as f32 - m_top - m_bottom;

    let mut text_x = inner_x;

    // QR-код слева, текст правее него.
    if let Some(url) = qr_url.filter(|u| !u.is_empty()) {
        let code = qrcode::QrCode::new(url.as_bytes()).map_err(|e| format!("QR-код: {e}"))?;
        let n = code.width();
        let quiet = 2usize; // тихая зона в модулях
        let total = n + quiet * 2;
        let module = ((inner_h / total as f32).floor() as u32).max(1);
        let qr_side = module * total as u32;
        let qr_x = inner_x as u32;
        let qr_y = inner_y as u32 + ((inner_h - qr_side as f32).max(0.0) / 2.0) as u32;
        for (i, c) in code.to_colors().iter().enumerate() {
            if *c == qrcode::Color::Dark {
                let cx = (i % n) as u32;
                let cy = (i / n) as u32;
                fill_rect(
                    &mut canvas,
                    w,
                    h,
                    qr_x + (cx + quiet as u32) * module,
                    qr_y + (cy + quiet as u32) * module,
                    module,
                    module,
                    [0, 0, 0],
                );
            }
        }
        text_x = qr_x as f32 + qr_side as f32 + 6.0 * scale;
    }

    // Текст: размер и интерлиньяж из конфига, цвет штампа.
    let fs = cfg.stamp_font_size.max(4) as f32 * scale;
    let leading = cfg.stamp_leading.max(cfg.stamp_font_size) as f32 * scale;
    let px = PxScale { x: fs, y: fs };
    let sf = font.as_scaled(px);
    let ascent = sf.ascent();
    let max_x = w as f32 - bw as f32 - m_right;
    let mut baseline = inner_y + ascent;

    for line in text.lines() {
        if baseline > h as f32 {
            break;
        }
        let mut x = text_x;
        for ch in line.chars() {
            let mut gid = font.glyph_id(ch);
            if gid.0 == 0 {
                gid = font.glyph_id('?');
            }
            let adv = sf.h_advance(gid);
            if x + adv > max_x {
                break; // длинная строка обрезается по ширине штампа
            }
            if let Some(og) = sf.outline_glyph(gid.with_scale_and_position(px, point(x, baseline))) {
                let b = og.px_bounds();
                let min_x = b.min.x.floor() as i32;
                let min_y = b.min.y.floor() as i32;
                og.draw(|gx, gy, c| {
                    if c <= 0.0 {
                        return;
                    }
                    let px_x = min_x + gx as i32;
                    let px_y = min_y + gy as i32;
                    if px_x < 0 || px_y < 0 || px_x >= w as i32 || px_y >= h as i32 {
                        return;
                    }
                    let idx = ((px_y as u32 * w + px_x as u32) * 3) as usize;
                    for k in 0..3 {
                        canvas[idx + k] =
                            (canvas[idx + k] as f32 * (1.0 - c) + color[k] as f32 * c).round() as u8;
                    }
                });
            }
            x += adv;
        }
        baseline += leading;
    }

    encode_png_rgb(&canvas, w, h)
}

/// «#21305F» → [33, 48, 95]. При ошибке — тёмно-синий по умолчанию.
fn hex_rgb(s: &str) -> [u8; 3] {
    let t: String = s.trim().trim_start_matches('#').chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if t.len() == 6 {
        let v = |a: usize| u8::from_str_radix(&t[a..a + 2], 16).unwrap_or(0);
        return [v(0), v(2), v(4)];
    }
    [0x21, 0x30, 0x5F]
}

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
        writer.write_image_data(data).map_err(|e| format!("PNG: {e}"))?;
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
    let win = ["arial.ttf", "times.ttf", "tahoma.ttf", "segoeui.ttf", "calibri.ttf"];
    for f in win {
        candidates.push(std::path::PathBuf::from(format!("C:/Windows/Fonts/{f}")));
    }
    candidates.push(std::path::PathBuf::from("/System/Library/Fonts/Supplemental/Arial.ttf"));
    candidates.push(std::path::PathBuf::from("/System/Library/Fonts/Helvetica.ttc"));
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn hex_rgb_parses() {
        assert_eq!(hex_rgb("#21305F"), [0x21, 0x30, 0x5F]);
        assert_eq!(hex_rgb("FFFFFF"), [255, 255, 255]);
        assert_eq!(hex_rgb("bad"), [0x21, 0x30, 0x5F]);
    }
}
