#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
make_lock.py — генерирует requirements-lock.txt с sha256-хэшами всех
пакетов для установки с --require-hashes (защита от подмены зависимостей).

Запускать НА ЦЕЛЕВОЙ платформе (Windows — на Windows: имена/хэши wheel
зависят от ОС и версии Python). После генерации установка:

    pip install --require-hashes -r requirements-lock.txt
"""
import re
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
WHEELS = HERE / ".lock_wheels"


def main() -> None:
    if WHEELS.exists():
        shutil.rmtree(WHEELS)
    WHEELS.mkdir()
    print("Скачиваю зависимости для хэширования...")
    proc = subprocess.run(
        [sys.executable, "-m", "pip", "download", "-q", "--no-deps",
         "-r", "requirements.txt", "-d", str(WHEELS)],
        capture_output=True, text=True)
    if proc.returncode != 0:
        # с зависимостями транзитивно (надёжнее для офлайн-установки)
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "download", "-q",
             "-r", "requirements.txt", "-d", str(WHEELS)],
            capture_output=True, text=True)
    if proc.returncode != 0:
        print(proc.stderr)
        sys.exit(1)

    lines = [
        "# Автоматически сгенерировано make_lock.py — НЕ редактировать вручную.",
        "# Установка:  pip install --require-hashes -r requirements-lock.txt",
        "",
    ]
    for whl in sorted(WHEELS.iterdir()):
        m = re.match(r"([A-Za-z0-9_.]+?)-([0-9][A-Za-z0-9.!+]*)-", whl.name)
        if not m:  # sdist без тире-разделителя версии
            print("! Пропущен (не wheel):", whl.name)
            continue
        name, ver = m.group(1).replace("_", "-"), m.group(2)
        h = subprocess.run([sys.executable, "-m", "pip", "hash", str(whl)],
                           capture_output=True, text=True).stdout
        digest = re.search(r"--hash=sha256:([0-9a-f]+)", h)
        if not digest:
            print("! Не удалось хэшировать:", whl.name)
            continue
        lines.append("%s==%s \\" % (name, ver))
        lines.append("    --hash=sha256:%s" % digest.group(1))
        lines.append("")

    out = HERE / "requirements-lock.txt"
    out.write_text("\n".join(lines), encoding="utf-8")
    shutil.rmtree(WHEELS)
    print("Готово:", out)
    print("Установка по lock-файлу: pip install --require-hashes -r requirements-lock.txt")
    print("Примечание: lock привязан к этой ОС и версии Python — генерируйте на каждой.")


if __name__ == "__main__":
    main()
