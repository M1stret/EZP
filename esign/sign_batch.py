#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sign_batch.py — пакетное подписание всех PDF в папке.

Запуск:
    python sign_batch.py папка [--invisible] [--allow-active]

Результат: подписанные копии складываются в папка/signed/, рядом —
_batch_report.txt. PDF с активным содержимым (JavaScript и т.п.)
пропускаются с пометкой АКТИВНЫЙ (или подписываются с --allow-active).
Пароль спрашивается один раз. Каждое подписание попадает в журнал.
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

from pyhanko.pdf_utils.reader import PdfFileReader

import esign_common as common
import sign_pdf


def already_signed(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return bool(list(PdfFileReader(f).embedded_signatures))
    except Exception:  # noqa: BLE001
        return False


def run_batch(folder: Path, invisible: bool = False, allow_active: bool = False) -> dict:
    """Пакетное подписание; вызывается и из CLI, и из приложения/.exe."""
    cfg = common.load_config()
    signer = sign_pdf.load_signer(cfg)  # пароль спрашивается однажды

    out_dir = folder / "signed"
    out_dir.mkdir(exist_ok=True)
    candidates = sorted(
        p for p in folder.glob("*.pdf")
        if p.is_file() and not p.stem.endswith("_signed")
    )
    report_lines = [
        "ОТЧЁТ О ПАКЕТНОМ ПОДПИСАНИИ",
        "Папка   : %s" % folder,
        "Начато  : %s (UTC)" % datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "",
        "%-40s | %-10s | %s" % ("Файл", "Статус", "SHA-256 исходника"),
        "-" * 100,
    ]
    done = skipped = failed = 0

    for src in candidates:
        dst = out_dir / (src.stem + "_signed.pdf")
        short_hash = common.sha256_file(src)[:32] + "…"
        if already_signed(src):
            print("~ пропуск (уже подписан):", src.name)
            report_lines.append("%-40s | %-10s | %s" % (src.name[:40], "пропуск", short_hash))
            skipped += 1
            continue
        if not (allow_active or cfg.get("allow_active_content")) and common.scan_pdf(src):
            print("⚠ пропуск (активное содержимое):", src.name)
            report_lines.append("%-40s | %-10s | %s" % (src.name[:40], "АКТИВНЫЙ", short_hash))
            skipped += 1
            continue
        try:
            sign_pdf.sign_one(src, dst, cfg, signer,
                              invisible=invisible, allow_active=True)
            print("✓ подписан:", src.name)
            report_lines.append("%-40s | %-10s | %s" % (src.name[:40], "OK", short_hash))
            done += 1
        except Exception as e:  # noqa: BLE001
            print("✗ ошибка:", src.name, "—", e)
            report_lines.append("%-40s | %-10s | %s" % (src.name[:40], "ОШИБКА", "-"))
            failed += 1

    report_lines += [
        "-" * 100,
        "Итого: подписано %d, пропущено %d (в т.ч. с активным содержимым), ошибок %d"
        % (done, skipped, failed),
    ]
    if skipped:
        report_lines.append("Файлы с пометкой АКТИВНЫЙ содержат JavaScript/автозапуск — "
                            "проверьте их вручную.")
    report_path = out_dir / "_batch_report.txt"
    report_path.write_text("\n".join(report_lines), encoding="utf-8")

    common.Audit().log("sign_batch", input_path=str(folder), output_path=str(out_dir),
                       result="ok" if failed == 0 else "fail",
                       extra="done=%d skipped=%d failed=%d" % (done, skipped, failed),
                       cfg=cfg)
    return {"done": done, "skipped": skipped, "failed": failed,
            "out_dir": str(out_dir), "report": str(report_path)}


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

    folder = Path(args[0])
    if not folder.is_dir():
        print("Не папка:", folder)
        sys.exit(1)

    result = run_batch(folder, invisible=invisible, allow_active=allow_active)
    print("\nГотово: %(done)d подписано, %(skipped)d пропущено, %(failed)d ошибок" % result)
    print("Результаты: %s" % result["out_dir"])
    print("Отчёт     : %s" % result["report"])
    sys.exit(0 if result["failed"] == 0 else 2)


if __name__ == "__main__":
    main()
