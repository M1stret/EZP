//! PDF-отчёт о проверке подписи.
//!
//! Кириллица в отчёте — как в штампе: текст растеризуется в растровую
//! канву (ab_glyph), страница вставляется в PDF как изображение.
//! Профессионально выглядит, открывается в любом просмотрщике.

use ab_glyph::{point, Font, FontRef, PxScale, ScaleFont};
use lopdf::{dictionary, Object};

/// Пункты A4.
const PAGE_W: u32 = 595;
const PAGE_H: u32 = 842;
/// Пикселей на пункт (2 ≈ 144 dpi).
const SCALE: f32 = 2.0;
const MARGIN_X: f32 = 54.0;
const MARGIN_TOP: f32 = 46.0;
const MARGIN_BOTTOM: f32 = 46.0;
const TITLE_PT: f32 = 16.5;
const BODY_PT: f32 = 9.5;
const LEADING: f32 = 15.0;
pub const RULE: &str = "────────────────────────────────────────────────────────────────";

const ACCENT: [u8; 3] = [0x21, 0x30, 0x5F]; // #21305F, как в штампе
const TEXT: [u8; 3] = [0x21, 0x21, 0x21];
const OK: [u8; 3] = [0x1B, 0x7A, 0x2E];
const BAD: [u8; 3] = [0xB0, 0x1E, 0x1E];

/// Строка отчёта: уровень важности влияет только на цвет.
#[derive(Clone, Copy, PartialEq)]
pub enum Tone {
    Normal,
    Accent,
    Good,
    Bad,
}

struct Canvas {
    w: u32,
    h: u32,
    px: Vec<u8>, // RGB
}

impl Canvas {
    fn new() -> Self {
        let w = (PAGE_W as f32 * SCALE) as u32;
        let h = (PAGE_H as f32 * SCALE) as u32;
        Canvas {
            w,
            h,
            px: vec![255u8; (w * h * 3) as usize],
        }
    }
    fn blend(&mut self, x: i32, y: i32, a: f32, color: [u8; 3]) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 {
            return;
        }
        let i = ((y as u32 * self.w + x as u32) * 3) as usize;
        for k in 0..3 {
            self.px[i + k] =
                (self.px[i + k] as f32 * (1.0 - a) + color[k] as f32 * a).round() as u8;
        }
    }
    fn fill_rect(&mut self, x: f32, y: f32, w: f32, h: f32, color: [u8; 3]) {
        for yy in (y.round() as i32)..((y + h).round() as i32) {
            for xx in (x.round() as i32)..((x + w).round() as i32) {
                self.blend(xx, yy, 1.0, color);
            }
        }
    }
}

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

/// Перенос по словам (как в штампе).
fn wrap(font: &FontRef, px: PxScale, line: &str, max_w: f32) -> Vec<String> {
    if line.trim().is_empty() {
        return vec![String::new()];
    }
    let sf = font.as_scaled(px);
    let space = sf.h_advance(font.glyph_id(' '));
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0.0f32;
    for word in line.split(' ').filter(|w| !w.is_empty()) {
        let ww = text_width(font, px, word);
        if !cur.is_empty() && cur_w + space + ww > max_w {
            out.push(std::mem::take(&mut cur));
            cur_w = 0.0;
        }
        if cur_w == 0.0 && ww > max_w {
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
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn draw_text(
    font: &FontRef,
    canvas: &mut Canvas,
    x: f32,
    y_baseline: f32,
    size_pt: f32,
    color: [u8; 3],
    s: &str,
) {
    let fs = size_pt * SCALE;
    let px = PxScale { x: fs, y: fs };
    let sf = font.as_scaled(px);
    let mut x = x * SCALE;
    let baseline = y_baseline * SCALE;
    for ch in s.chars() {
        let gid = glyph_of(font, ch);
        let adv = sf.h_advance(gid);
        if let Some(og) = sf.outline_glyph(gid.with_scale_and_position(px, point(x, baseline))) {
            let b = og.px_bounds();
            let min_x = b.min.x.floor() as i32;
            let min_y = b.min.y.floor() as i32;
            og.draw(|gx, gy, c| {
                if c > 0.0 {
                    canvas.blend(min_x + gx as i32, min_y + gy as i32, c.min(1.0), color);
                }
            });
        }
        x += adv;
    }
}

struct PageDoc {
    rgb: Vec<u8>,
}

/// Собрать PDF из растеризованных страниц.
fn write_pdf(out: &std::path::Path, pages: Vec<PageDoc>) -> Result<(), String> {
    let mut doc = lopdf::Document::with_version("1.7");

    let catalog_id = doc.new_object_id();
    let pages_id = doc.new_object_id();
    let mut page_ids: Vec<Object> = Vec::new();

    for (i, page) in pages.iter().enumerate() {
        let img_id = doc.new_object_id();
        let content_id = doc.new_object_id();
        let page_id = doc.new_object_id();

        let width_px = (((PAGE_W as f32) * SCALE) as u32) as i64;
        let height_px = (((PAGE_H as f32) * SCALE) as u32) as i64;
        let img_dict = dictionary! {
            "Type" => "XObject",
            "Subtype" => "Image",
            "Width" => Object::Integer(width_px),
            "Height" => Object::Integer(height_px),
            "ColorSpace" => "DeviceRGB",
            "BitsPerComponent" => Object::Integer(8),
        };
        let mut stream = lopdf::Stream::new(img_dict, page.rgb.clone());
        stream
            .compress()
            .map_err(|e| format!("сжатие изображения: {e}"))?;
        doc.objects.insert(img_id, Object::Stream(stream));

        let name = format!("Im{}", i + 1);
        let content = format!("q {} 0 0 {} 0 0 cm /{} Do Q\n", PAGE_W, PAGE_H, name).into_bytes();
        let mut content_stream = lopdf::Stream::new(dictionary! {}, content);
        content_stream
            .compress()
            .map_err(|e| format!("сжатие содержимого: {e}"))?;
        doc.objects
            .insert(content_id, Object::Stream(content_stream));

        let page_dict = dictionary! {
            "Type" => "Page",
            "Parent" => Object::Reference(pages_id),
            "MediaBox" => Object::Array(vec![
                Object::Integer(0),
                Object::Integer(0),
                Object::Integer(PAGE_W as i64),
                Object::Integer(PAGE_H as i64),
            ]),
            "Resources" => dictionary! {
                "XObject" => dictionary! {
                    name.as_str() => Object::Reference(img_id),
                },
            },
            "Contents" => Object::Reference(content_id),
        };
        doc.objects.insert(page_id, Object::Dictionary(page_dict));
        page_ids.push(Object::Reference(page_id));
    }

    let pages_dict = dictionary! {
        "Type" => "Pages",
        "Kids" => Object::Array(page_ids),
        "Count" => Object::Integer(pages.len() as i64),
    };
    doc.objects.insert(pages_id, Object::Dictionary(pages_dict));
    let catalog_dict = dictionary! {
        "Type" => "Catalog",
        "Pages" => Object::Reference(pages_id),
    };
    doc.objects
        .insert(catalog_id, Object::Dictionary(catalog_dict));
    doc.trailer.set("Root", catalog_id);
    doc.save(out).map_err(|e| format!("сохранение PDF: {e}"))?;
    Ok(())
}

/// Записать PDF-отчёт: `title` — крупная шапка, `lines` — тело.
/// `tone_of` необязателен: строки, начинающиеся с «ИТОГ», автоматически
/// красятся зелёным/красным по результату (наличие подстроки «ВЕРНА»/«OK»).
pub fn write_text_pdf(out: &std::path::Path, title: &str, lines: &[String]) -> Result<(), String> {
    let font_bytes = crate::stamp::find_font(&openesign_core::config::Config::default())?;
    let font = FontRef::try_from_slice_and_index(&font_bytes, 0)
        .map_err(|e| format!("не удалось прочитать шрифт: {e}"))?;
    let px_body = PxScale {
        x: BODY_PT * SCALE,
        y: BODY_PT * SCALE,
    };
    let max_text_w = (PAGE_W as f32 - MARGIN_X * 2.0) * SCALE / SCALE; // в pt
    let mut pages: Vec<PageDoc> = Vec::new();
    let mut canvas = Canvas::new();
    let mut y: f32 = MARGIN_TOP + TITLE_PT;

    // Шапка: заголовок, линия, затем тело
    draw_text(&font, &mut canvas, MARGIN_X, y, TITLE_PT, ACCENT, title);
    let line_y = y + 8.0;
    canvas.fill_rect(
        MARGIN_X * SCALE,
        line_y * SCALE,
        (PAGE_W as f32 - 2.0 * MARGIN_X) * SCALE,
        2.0 * SCALE,
        ACCENT,
    );
    y = line_y + LEADING * 1.1;

    let finish_page = |canvas: Canvas, pages: &mut Vec<PageDoc>| -> Result<(), String> {
        pages.push(PageDoc { rgb: canvas.px });
        Ok(())
    };

    for raw in lines {
        // Цвет строки по результату (ИТОГ: … / ЦЕЛОСТНОСТЬ: …)
        let tone = if raw == RULE {
            Tone::Accent
        } else if raw.starts_with("ИТОГ") {
            if raw.contains("ВЕРНА") || raw.contains("ОК") || raw.contains("OK") {
                Tone::Good
            } else {
                Tone::Bad
            }
        } else if raw.starts_with("  НАРУШЕНА")
            || raw.contains("НАРУШЕНА!")
            || raw.contains("ОТОЗВАН")
        {
            Tone::Bad
        } else {
            Tone::Normal
        };
        let wrapped = wrap(&font, px_body, raw, max_text_w * SCALE);
        for (i, wline) in wrapped.iter().enumerate() {
            if y + LEADING > (PAGE_H as f32 - MARGIN_BOTTOM) {
                finish_page(canvas, &mut pages)?;
                canvas = Canvas::new();
                y = MARGIN_TOP + BODY_PT;
            }
            let color = match tone {
                Tone::Normal => TEXT,
                Tone::Accent => ACCENT,
                Tone::Good => OK,
                Tone::Bad => BAD,
            };
            // Первая строка обёрнутой записи — со своим цветом, продолжения — обычные.
            let color = if i == 0 { color } else { TEXT };
            draw_text(&font, &mut canvas, MARGIN_X, y, BODY_PT, color, wline);
            y += LEADING;
        }
    }
    finish_page(canvas, &mut pages)?;
    write_pdf(out, pages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_pdf_with_cyrillic() {
        let out = std::env::temp_dir().join("openesign_report_test.pdf");
        let lines = vec![
            "ИТОГ: ПОДПИСЬ ВЕРНА".to_string(),
            "Подпись #1: CN=Тестов Тест Тестович".to_string(),
            RULE.to_string(),
        ];
        write_text_pdf(&out, "OpenESign — отчёт о проверке подписи", &lines).expect("report pdf");
        let bytes = std::fs::read(&out).unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        assert!(bytes.len() > 1000);
        let _ = std::fs::remove_file(&out);
    }
}
