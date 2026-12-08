#!/usr/bin/env bash
# Сборка приложения PyInstaller (Linux/macOS). На Windows используйте build.bat.
set -euo pipefail
cd "$(dirname "$0")"

python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt pyinstaller
python3 -m PyInstaller esign.spec --noconfirm --clean

echo
echo "============================================================"
echo "  Готово: dist/esign/esign"
echo "  Переносите ВСЮ папку dist/esign."
echo "  Самопроверка:  dist/esign/esign --smoke  (код 0 = всё ок)"
echo "============================================================"
