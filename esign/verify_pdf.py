#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
verify_pdf.py — проверяет подписи в PDF и (опционально) пишет PDF-отчёт.

Запуск:
    python verify_pdf.py документ_signed.pdf [--report отчёт.pdf]

Доверие: ваш cert/cert.pem + все сертификаты папки trust/ (доверенные
сертификаты контрагентов, формат PEM). Отчёт фиксирует: кто подписал,
когда, целостность документа и каким доверенным сертификатом подтверждена
подпись. Факт проверки попадает в журнал (audit.db).
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

import esign_common as common

# pyHanko/certvalidator подробно пишут ход проверки в stderr — приглушаем,
# наши понятные сообщения ниже важнее.
import logging as _logging
_logging.getLogger("pyhanko").setLevel(_logging.CRITICAL)
_logging.getLogger("pyhanko_certvalidator").setLevel(_logging.CRITICAL)


def check(pdf_path: Path, cfg) -> tuple[bool, list[dict]]:
    """Возвращает (всё_ok, сведения_по_подписям)."""
    from pyhanko.pdf_utils.reader import PdfFileReader
    from pyhanko.sign.validation import validate_pdf_signature
    from pyhanko.sign.validation.settings import KeyUsageConstraints
    from pyhanko_certvalidator import ValidationContext

    roots = common.trust_roots(cfg)
    if not roots:
        print("! Нет доверенных сертификатов: отсутствует cert/cert.pem")
        return False, []
    fp_to_label = {fp: label for (label, fp, _ac) in roots}
    vc = ValidationContext(trust_roots=[ac for (_l, _f, ac) in roots])
    ku = KeyUsageConstraints(key_usage={"digital_signature"},
                             explicit_extd_key_usage_required=False)
    revoked = common.load_revoked()

    results = []
    with pdf_path.open("rb") as f:
        reader = PdfFileReader(f)
        sigs = list(reader.embedded_signatures)
        if not sigs:
            print("В файле нет подписей:", pdf_path)
            return False, []
        for i, emb in enumerate(sigs, 1):
            status = validate_pdf_signature(emb, signer_validation_context=vc,
                                            key_usage_settings=ku)
            signed_cert = emb.signer_cert
            fp = signed_cert.sha256_fingerprint.replace(" ", "").upper()
            summary = status.summary()
            info = {
                "n": i,
                "field": emb.field_name,
                "signer": signed_cert.subject.human_friendly,
                "time": str(status.signer_reported_dt or emb.self_reported_timestamp),
                "intact": "INTACT" in summary,
                "trusted": "TRUSTED" in summary,
                "valid": bool(status.bottom_line),
                "fingerprint": fp,
                "matched_by": fp_to_label.get(fp),
                "revoked": fp in revoked,
            }
            results.append(info)

            print("\n--- Подпись #%d (поле %s) ---" % (i, emb.field_name))
            print("  Подписано :", info["signer"])
            print("  Время     :", info["time"])
            print("  Целостность документа:", "НЕ НАРУШЕНА" if info["intact"] else "НАРУШЕНА!")
            print("  Подпись математически верна:", "да" if info["valid"] else "НЕТ!")
            if info["revoked"]:
                print("  ОТЗЫВ     : СЕРТИФИКАТ ОТОЗВАН (revoked_fingerprints.txt)!")
            print("  Доверие:")
            if info["matched_by"]:
                print("    подтверждено доверенным сертификатом:", info["matched_by"])
            else:
                print("    НЕТ доверия: сертификат подписавшего не среди доверенных")
                print("    (ваш cert.pem и trust/*.pem)")
            print("  Отпечаток :", common.fp_grouped(fp))

    return all(r["intact"] and r["valid"] and r["matched_by"] and not r["revoked"]
               for r in results), results


def make_report(pdf_path: Path, ok: bool, results: list[dict], report_path: Path, cfg) -> None:
    """Формирует PDF-отчёт о проверке (PyMuPDF, кириллический шрифт)."""
    import pymupdf
    from sign_pdf import find_font, normalize_font_upem

    GREEN = (0.10, 0.45, 0.20)
    RED = (0.65, 0.12, 0.12)
    NAVY = (0.13, 0.20, 0.38)

    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    font_file = normalize_font_upem(find_font(cfg), cfg) if find_font(cfg) else None
    fname = "F0"
    if font_file:
        page.insert_font(fontname=fname, fontfile=str(font_file))

    y = 60

    import textwrap

    def line(text, size=10, color=(0, 0, 0), dy=None, x=56):
        nonlocal y
        # перенос длинных строк, чтобы не вылезали за край листа
        width = max(20, int((595 - x - 40) / (size * 0.6)))
        parts = textwrap.wrap(text, width=width, subsequent_indent="    ") or [""]
        for part in parts:
            page.insert_text((x, y), part, fontname=fname if font_file else "helv",
                             fontsize=size, color=color)
            y += int(size * 1.6)
        if dy is not None:
            y += dy - int(size * 1.6)

    line("ОТЧЁТ О ПРОВЕРКЕ ЭЛЕКТРОННОЙ ПОДПИСИ", 15, NAVY, 26)
    line("Документ : %s" % pdf_path.name)
    line("SHA-256  : %s" % common.sha256_file(pdf_path), 9)
    line("Проверено: %s (UTC)" % datetime.now(timezone.utc).isoformat(timespec="seconds"))
    line("ИТОГ: " + ("ПОДПИСЬ ВЕРНА — документ подлинный и не изменялся"
                    if ok else "ПРОВЕРКА НЕ ПРОЙДЕНА"),
         12, GREEN if ok else RED, 28)

    for r in results:
        line("Подпись #%d  (поле %s)" % (r["n"], r["field"]), 12, NAVY, 20)
        line("Подписант : %s" % r["signer"], 9)
        line("Время     : %s" % r["time"], 9)
        line("Целостность: %s" % ("не нарушена" if r["intact"] else "НАРУШЕНА!"),
             9, (0, 0, 0) if r["intact"] else RED)
        line("Подпись   : %s" % ("математически верна" if r["valid"] else "НЕВЕРНА!"),
             9, (0, 0, 0) if r["valid"] else RED)
        if r.get("revoked"):
            line("Отзыв     : СЕРТИФИКАТ ОТОЗВАН!", 9, RED)
        line("Доверие   : %s" % (r["matched_by"] or "нет (сертификат не доверенный)"),
             9, (0, 0, 0) if r["matched_by"] else RED)
        line("Отпечаток : %s" % common.fp_grouped(r["fingerprint"]), 8, dy=24)

    line("Отчёт сформирован автоматически (esign). Проверка выполнена по", 8)
    line("криптографическим данным, встроенным в документ; отпечатки доверенных", 8)
    line("сертификатов: cert/cert.pem и папка trust/.", 8)
    doc.save(str(report_path))
    print("Отчёт сохранён:", report_path)


def main() -> None:
    args = sys.argv[1:]
    report = None
    if "--report" in args:
        i = args.index("--report")
        report = Path(args[i + 1])
        del args[i:i + 2]
    if not args:
        print(__doc__)
        sys.exit(1)

    cfg = common.load_config()
    pdf_path = Path(args[0])
    ok, results = check(pdf_path, cfg)

    common.Audit().log("verify_pdf", input_path=str(pdf_path),
                       result="ok" if ok else "fail",
                       extra="signatures=%d report=%s" % (len(results), report or "-"),
                       cfg=cfg)
    if report:
        make_report(pdf_path, ok, results, report, cfg)

    print("\nИТОГ:", "OK — документ подлинный и не изменялся." if ok
          else "ВНИМАНИЕ — проверка не пройдена.")
    sys.exit(0 if ok else 2)


if __name__ == "__main__":
    main()
