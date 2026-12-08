#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sign_pdf.py — подписывает PDF-файл вашей электронной подписью.

Запуск (CLI):
    python sign_pdf.py документ.pdf [результат.pdf] [--invisible] [--allow-active]

Опции:
    --invisible      подпись без видимого штампа
    --allow-active   подписать документ с активным содержимым (JavaScript и т.п.)

Ядро — функция sign_one(): её же вызывают пакетный режим и приложение
(в том числе в собранном .exe, где внешних скриптов нет).
"""
import sys
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from pyhanko.sign.signers import PdfSignatureMetadata
from pyhanko.pdf_utils.layout import SimpleBoxLayoutRule, AxisAlignment, Margins
from pyhanko.pdf_utils.text import TextBoxStyle

import esign_common as common

import logging as _logging
_logging.getLogger("fontTools").setLevel(_logging.ERROR)   # шум сабсеттинга TTF
_logging.getLogger("pyhanko").setLevel(_logging.CRITICAL)  # свои сообщения чище

STAMP_COLOR = "#21305F"
STAMP_FONT_SIZE = 8
STAMP_LEADING = 10
STAMP_HEADER = "Документ подписан электронной подписью"

TRANSLIT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "yo",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya", "«": '"',
    "»": '"',
}


class ActivePdfError(RuntimeError):
    """В документе активное содержимое, а разрешения нет."""


def transliterate(text: str) -> str:
    out = []
    for ch in text:
        low = ch.lower()
        if low in TRANSLIT:
            rep = TRANSLIT[low]
            out.append(rep.upper() if ch.isupper() and rep else rep)
        else:
            out.append(ch)
    return "".join(out)


FONT_CANDIDATES = [
    "C:/Windows/Fonts/arial.ttf",
    "C:/Windows/Fonts/times.ttf",
    "C:/Windows/Fonts/tahoma.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/System/Library/Fonts/Supplemental/Arial.ttf",
]


def find_font(cfg) -> Path | None:
    if cfg.get("font_path") and Path(cfg["font_path"]).exists():
        return Path(cfg["font_path"])
    for cand in FONT_CANDIDATES:
        if Path(cand).exists():
            return Path(cand)
    return None


def normalize_font_upem(font_path: Path, cfg) -> str:
    """pyHanko корректно работает со шрифтами с unitsPerEm == 1000."""
    from fontTools.ttLib import TTFont

    tt = TTFont(str(font_path))
    if tt["head"].unitsPerEm == 1000:
        return str(font_path)
    from fontTools.ttLib.scaleUpem import scale_upem

    cache = common.cert_path(cfg).parent / "_stamp_font_1000.ttf"
    scale_upem(tt, 1000)
    tt.save(str(cache))
    return str(cache)


def build_stamp_style(stamp_text: str, font: Path | None, cfg):
    color = common.hex_rgb(cfg.get("stamp_color", STAMP_COLOR))
    font_size = int(cfg.get("stamp_font_size", STAMP_FONT_SIZE))
    leading = int(cfg.get("stamp_leading", STAMP_LEADING))
    tbs_kwargs = {"font_size": font_size, "leading": leading, "text_color": color}
    if font is not None:
        from pyhanko.pdf_utils.font.opentype import GlyphAccumulatorFactory
        tbs_kwargs["font"] = GlyphAccumulatorFactory(
            normalize_font_upem(font, cfg), font_size=font_size)

    inner_layout = SimpleBoxLayoutRule(
        x_align=AxisAlignment.ALIGN_MIN, y_align=AxisAlignment.ALIGN_MIN,
        margins=Margins(left=9, right=5, top=5, bottom=5),
    )
    base_kwargs = dict(
        stamp_text=stamp_text,
        timestamp_format="%d.%m.%Y %H:%M UTC",
        text_box_style=TextBoxStyle(**tbs_kwargs),
        border_width=1,
        border_color=color,
        inner_content_layout=inner_layout,
    )
    if cfg.get("verify_url"):
        from pyhanko.stamp import QRStampStyle
        return QRStampStyle(**base_kwargs)
    from pyhanko.stamp import TextStampStyle
    return TextStampStyle(**base_kwargs)


def load_signer(cfg):
    """Создать подписанта из cert.pfx (спросит пароль через common)."""
    pw = common.key_password(purpose="подписание")
    signer = signers.SimpleSigner.load_pkcs12(
        pfx_file=str(common.pfx_path(cfg)), passphrase=pw)
    if signer is None:
        print("ОШИБКА: не удалось прочитать ключ из cert.pfx — неверный пароль?\n"
              "(проверьте пароль; ключ надежно защищён)")
        raise SystemExit(4)
    return signer


def guard_active_content(src: Path, interactive: bool) -> None:
    flags = common.scan_pdf(src)
    if not flags:
        return
    msg = ("! Документ содержит активные элементы: %s\n"
           "  Подписывая такой документ, вы подтверждаете и его поведение."
           % ", ".join(flags))
    if interactive and sys.stdin is not None and sys.stdin.isatty():
        print(msg)
        ans = input("Подписать всё равно? [y/N] ").strip().lower()
        if ans in ("y", "д", "yes", "да"):
            return
    else:
        print(msg + "\n  Передайте --allow-active, если уверены.", file=sys.stderr)
    raise ActivePdfError(", ".join(flags))


def sign_one(src: Path, dst: Path, cfg: dict, signer,
             invisible: bool = False, allow_active: bool = False) -> dict:
    """Подписать один PDF. Возвращает сведения о подписи.
    Бросает ActivePdfError (код 5 для CLI) при активном содержимом."""
    if not (allow_active or cfg.get("allow_active_content")):
        guard_active_content(src, interactive=False)

    invisible = invisible or bool(cfg.get("invisible_signature"))

    from pyhanko.pdf_utils.reader import PdfFileReader
    with src.open("rb") as fin:
        has_sigs = bool(list(PdfFileReader(fin).embedded_signatures))

    cert = x509.load_pem_x509_certificate(common.cert_path(cfg).read_bytes())
    fp_full = cert.fingerprint(hashes.SHA256()).hex().upper()
    fp_groups = [fp_full[i:i + 4] for i in range(0, 64, 4)]

    field_name = "Signature_%d" % int(time.time())
    box = tuple(cfg.get("stamp_box", [36, 36, 240, 120]))

    timestamper = None
    tsa_url = (cfg.get("tsa_url") or "").strip()
    if tsa_url:
        from pyhanko.sign.timestamps import HTTPTimeStamper
        timestamper = HTTPTimeStamper(tsa_url)

    # DocMDP NO_CHANGES — только первой (сертифицирующей) подписью.
    docmdp = None
    certify = False
    if cfg.get("docmdp_no_changes") and not has_sigs:
        from pyhanko.sign.fields import MDPPerm
        docmdp = MDPPerm.NO_CHANGES
        certify = True

    meta = PdfSignatureMetadata(
        field_name=field_name,
        embed_validation_info=bool(cfg.get("embed_validation_info", True)) and timestamper is not None,
        use_pades_lta=bool(cfg.get("pades_lta", False)) and timestamper is not None,
        timestamp_field_name="DocTS_%d" % int(time.time()) if timestamper and cfg.get("pades_lta") else None,
        docmdp_permissions=(docmdp if docmdp else
                            PdfSignatureMetadata.__dataclass_fields__["docmdp_permissions"].default),
        certify=certify,
    )

    if invisible:
        stamp_style = None
        field_spec = SigFieldSpec(sig_field_name=field_name, on_page=0, box=None)
    else:
        font = find_font(cfg)
        header = cfg.get("stamp_header", STAMP_HEADER)
        stamp_text = (
            header + "\n"
            "%(signer)s\n"
            "%(ts)s\n"
            "Сертификат (SHA-256):\n" + " ".join(fp_groups[:8]) + "\n"
            + " ".join(fp_groups[8:]) + "\n"
            "Самоподписанный сертификат"
        )
        if font is None:
            stamp_text = transliterate(stamp_text)
        stamp_style = build_stamp_style(stamp_text, font, cfg)
        field_spec = SigFieldSpec(sig_field_name=field_name, on_page=0, box=box)

    pdf_signer = signers.PdfSigner(
        signature_meta=meta,
        signer=signer,
        timestamper=timestamper,
        stamp_style=stamp_style,
        new_field_spec=field_spec,
    )

    appearance_text_params = None
    if cfg.get("verify_url") and not invisible:
        appearance_text_params = {
            "url": cfg["verify_url"].rstrip("/") + "#" + fp_full}

    from pyhanko.pdf_utils.writer import copy_into_new_writer
    if has_sigs:
        # дозаписываем инкрементально, чтобы не инвалидировать прошлые подписи
        import shutil
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

        if src.resolve() != dst.resolve():
            shutil.copy2(src, dst)
        with dst.open("r+b") as f:
            pdf_signer.sign_pdf(IncrementalPdfFileWriter(f), in_place=True,
                                appearance_text_params=appearance_text_params)
    else:
        with src.open("rb") as fin, dst.open("wb") as fout:
            pdf_signer.sign_pdf(copy_into_new_writer(PdfFileReader(fin)),
                                output=fout,
                                appearance_text_params=appearance_text_params)

    import hashlib
    with dst.open("rb") as fcheck:
        emb = list(PdfFileReader(fcheck).embedded_signatures)[-1]
        unique = hashlib.sha256(bytes(emb.pkcs7_content.original_bytes)).hexdigest().upper()

    common.Audit().log(
        "sign_pdf", input_path=str(src), output_path=str(dst),
        sig_sha256=unique, result="ok",
        extra="invisible=%s tsa=%s ltv=%s docmdp=%s" % (
            invisible, bool(tsa_url), meta.embed_validation_info,
            meta.docmdp_permissions),
        cfg=cfg)
    return {"dst": str(dst), "field": field_name, "hash": unique,
            "invisible": invisible, "tsa": tsa_url}


def main() -> None:
    args = list(sys.argv[1:])
    invisible = False
    allow_active = False
    for flag in ("--invisible", "--allow-active"):
        if flag in args:
            args.remove(flag)
            if flag == "--invisible":
                invisible = True
            else:
                allow_active = True
    if not args:
        print(__doc__)
        sys.exit(1)

    cfg = common.load_config()
    src = Path(args[0])
    if not src.exists():
        print("Файл не найден:", src)
        sys.exit(1)
    dst = Path(args[1]) if len(args) > 1 else src.with_name(src.stem + "_signed.pdf")

    if not common.pfx_path(cfg).exists():
        print("Сначала создайте сертификат: python generate_cert.py")
        sys.exit(1)

    if not (allow_active or cfg.get("allow_active_content")):
        try:
            guard_active_content(src, interactive=True)
        except ActivePdfError:
            print("Отменено.")
            sys.exit(5)

    signer = load_signer(cfg)
    try:
        result = sign_one(src, dst, cfg, signer,
                          invisible=invisible, allow_active=True)
    except ActivePdfError:
        sys.exit(5)

    print("Подписано : %s" % result["dst"])
    print("Поле      : %s%s" % (result["field"], " (невидимая)" if result["invisible"] else ""))
    if result["tsa"]:
        print("TSA       : %s" % result["tsa"])
    print("Уникальный номер подписи (SHA-256 подписанных данных):")
    h = result["hash"]
    print("  " + " ".join(h[i:i + 4] for i in range(0, len(h), 4)))
    if getattr(sys, "frozen", False):
        print("Проверка  : кнопка «Проверить PDF…» в приложении")
    else:
        print("Проверка  : python verify_pdf.py \"%s\"" % result["dst"])


if __name__ == "__main__":
    main()
