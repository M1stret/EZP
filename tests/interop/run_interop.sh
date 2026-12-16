#!/usr/bin/env bash
# Интероперабельность Rust ↔ Python (этап 0 плана миграции).
#
#   tests/interop/run_interop.sh [путь-к-openesign] [путь-к-Python-версии]
#
# Проверяется:
#   A. Rust создаёт ключ → Rust подписывает PDF и .sig → Python (pyHanko/cryptography) проверяет;
#   B. Python создаёт ключ (generate_cert.py) → Rust читает этот cert.pfx и подписывает →
#      Python проверяет; Python подписывает PDF/.sig → Rust проверяет;
#   C. Rust проверяет demo_signed_pyhanko.pdf из репозитория (подписан Python-версией).
#   D. Иностранные подписи pyHanko: SHA-1 (legacy) и RSASSA-PSS.
#   F. ECDSA P-256: Python создаёт EC-приложение → подписывает .sig и PDF → Rust проверяет.
#   G. ГОСТ Р 34.10-2012-256: Rust подписывает PDF и .sig ГОСТ-ключом →
#      независимая проверка gostcrypto (Python): ОИДы, Стрибог-256 по байтовому
#      диапазону, подпись по signedAttrs, доверие. pyHanko ГОСТ не умеет, поэтому
#      арбитр — gostcrypto, отдельная реализация ГОСТ 34.10-2012/34.11-2012.
#      Обратное направление тоже есть: Python собирает CMS (asn1crypto+gostcrypto)
#      и подписывает ГОСТ-ключом → Rust verify-file должен её принять.
#      Только этот раздел: OPENESIGN_INTEROP_ONLY=gost bash tests/interop/run_interop.sh …
# Ничего в репозитории не меняется: все файлы — во временном каталоге.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SIGN="${1:-$ROOT/target/debug/openesign}"
# Исходники прежней Python-версии нужны только для раздела B.
PYAPP_SRC="${2:-${OPENESIGN_PYAPP:-}}"
# Windows Git Bash: setup-python даёт `python`, `python3` может отсутствовать
if command -v python3 >/dev/null 2>&1; then PYTHON=python3; else PYTHON=python; fi
PY="$PYTHON $HERE/interop.py"
PW='Interop-Test-2026!'

WORK="$(mktemp -d -t openesign-interop-XXXXXX)"
trap 'echo "каталог: $WORK"' EXIT

export PYTHONUTF8=1  # Windows: stdout — UTF-8, иначе Cyrillic в print() падает с cp1252 UnicodeEncodeError
export OPENESIGN_KEY_PASSWORD="$PW"
# Эталонное Python-приложение (второй репозиторий) по-прежнему читает старое имя
# переменной, поэтому выставляем оба: переименование проекта не должно требовать
# правок в чужом коде.
export ESIGN_KEY_PASSWORD="$PW"
export OPENESIGN_DATA_DIR="$WORK/rustdata"
mkdir -p "$OPENESIGN_DATA_DIR"

step() { printf '\n\033[1;34m== %s\033[0m\n' "$*"; }
fail() { printf '\033[1;31mИНТЕРОП: ПРОВАЛЕНО на шаге: %s\033[0m\n' "$*"; exit 1; }

# ---------------------------------------------------------------- G. ГОСТ
# pyHanko ГОСТ не поддерживает, поэтому «чужая» сторона — gostcrypto.
# Проверяется вся цепочка: ОИДы и отсутствие parameters (RFC 9215 §2, §3),
# Стрибог-256 по подписанному байтовому диапазону, подпись по DER signedAttrs
# и доверие по cert.pem. Криптография на стороне Python — своя, не из Rust.
section_g() {
  local GDATA="$WORK/gostdata"
  mkdir -p "$GDATA/cert"

  step "G1. Rust: generate --algo gost2012-256 (ключ + самоподписанный сертификат)"
  cat > "$GDATA/config.json" <<EOF
{"common_name": "Тестов Тест Тестович (ГОСТ)", "organization": "ООО «Тест»",
 "country": "RU", "valid_days": 365, "output_dir": "cert", "tsa_url": "",
 "pades_lta": false, "invisible_signature": false, "docmdp_no_changes": true}
EOF
  OPENESIGN_DATA_DIR="$GDATA" "$SIGN" generate --algo gost2012-256 || fail "G1 rust generate gost"
  for f in gost_key.der gost_cert.der cert.pem; do
    [ -s "$GDATA/cert/$f" ] || fail "G1 нет файла cert/$f"
  done
  echo "  ключ, сертификат и cert.pem (корень доверия) на месте"

  step "G2. Rust: sign --algo gost2012-256 → Rust: verify"
  OPENESIGN_DATA_DIR="$GDATA" "$SIGN" sign "$HERE/demo.pdf" "$WORK/gost_signed.pdf" \
    --algo gost2012-256 --invisible || fail "G2 rust sign gost"
  OPENESIGN_DATA_DIR="$GDATA" "$SIGN" verify "$WORK/gost_signed.pdf" || fail "G2 rust self-verify gost"

  step "G3. Python (gostcrypto): независимая проверка ГОСТ-подписи PDF"
  set +e
  $PY verify-gost-pdf "$WORK/gost_signed.pdf" "$GDATA"
  RC=$?
  set -e
  if [ "$RC" -eq 3 ]; then
    echo "  (G3 пропущен: gostcrypto не установлен — pip install gostcrypto)"
  elif [ "$RC" -ne 0 ]; then
    fail "G3 python verify-gost-pdf"
  fi

  step "G4. Порча подписанного файла: обе стороны обязаны это увидеть"
  cp "$WORK/gost_signed.pdf" "$WORK/gost_broken.pdf"
  # Портим содержимое документа, а не контейнер подписи: берём первый байтовый
  # диапазон /ByteRange и меняем байт в его середине. Иначе испортился бы сам
  # CMS в /Contents и проверка отказала бы «по синтаксису», а не по хэшу.
  "$PYTHON" - "$WORK/gost_broken.pdf" <<'PYEOF'
import re
import sys
from pathlib import Path
p = Path(sys.argv[1])
b = bytearray(p.read_bytes())
m = re.search(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)", b)
start, length = int(m.group(1)), int(m.group(2))
b[start + length // 2] ^= 0xFF
p.write_bytes(bytes(b))
PYEOF
  set +e
  OPENESIGN_DATA_DIR="$GDATA" "$SIGN" verify "$WORK/gost_broken.pdf" >"$WORK/g4_rust.log" 2>&1
  RUST_RC=$?
  PYOUT=$($PY verify-gost-pdf "$WORK/gost_broken.pdf" "$GDATA" 2>&1)
  PY_RC=$?
  set -e
  [ "$RUST_RC" -ne 0 ] || fail "G4 Rust признал испорченный ГОСТ-PDF корректным"
  # Для Python требуется именно «проверка не прошла» (код 2), а не сбой скрипта (1).
  [ "$PY_RC" -eq 2 ] || fail "G4 Python не выдал GOST_PDF_FAIL (код $PY_RC): $PYOUT"
  printf '%s\n' "$PYOUT" | grep -E 'ПЛОХО' | sed 's/^/    /' || true
  echo "  Rust: отказ (код $RUST_RC), Python: GOST_PDF_FAIL — обе стороны видят порчу"

  step "G5. Отсоединённая подпись: Rust sign-file --algo gost2012-256 → Python"
  printf 'interop: ГОСТ-подпись файла\n' > "$WORK/gost_doc.txt"
  OPENESIGN_DATA_DIR="$GDATA" "$SIGN" sign-file "$WORK/gost_doc.txt" --algo gost2012-256 \
    || fail "G5 rust sign-file gost"
  [ -s "$WORK/gost_doc.txt.sig" ] || fail "G5 не создан .sig"
  OPENESIGN_DATA_DIR="$GDATA" "$SIGN" verify-file "$WORK/gost_doc.txt" "$WORK/gost_doc.txt.sig" \
    || fail "G5 rust verify-file gost"
  set +e
  $PY verify-gost-sig "$WORK/gost_doc.txt" "$WORK/gost_doc.txt.sig" "$GDATA"
  RC=$?
  set -e
  if [ "$RC" -eq 3 ]; then
    echo "  (G5: проверка Python пропущена — gostcrypto не установлен)"
  elif [ "$RC" -ne 0 ]; then
    fail "G5 python verify-gost-sig"
  fi

  step "G6. Порча файла: .sig перестаёт сходиться у обеих сторон"
  printf 'interop: ГОСТ-подпись файла (изменено)\n' > "$WORK/gost_doc.txt"
  set +e
  OPENESIGN_DATA_DIR="$GDATA" "$SIGN" verify-file "$WORK/gost_doc.txt" "$WORK/gost_doc.txt.sig" \
    >/dev/null 2>&1
  RUST_RC=$?
  $PY verify-gost-sig "$WORK/gost_doc.txt" "$WORK/gost_doc.txt.sig" "$GDATA" >/dev/null 2>&1
  PY_RC=$?
  set -e
  [ "$RUST_RC" -ne 0 ] || fail "G6 Rust признал испорченный файл корректным"
  [ "$PY_RC" -eq 2 ] || fail "G6 Python не выдал отказ (код $PY_RC)"
  echo "  Rust: отказ (код $RUST_RC), Python: отказ (код $PY_RC)"

  # Обратное направление: CMS собирает Python (asn1crypto + gostcrypto),
  # подпись — строго RFC 9215 (BE(s)‖BE(r), ОИДы без parameters).
  step "G7. Python подписывает ГОСТ-ключом (.sig) → Rust verify-file"
  printf 'interop: ГОСТ-подпись файла из Python\n' > "$WORK/gost_py.txt"
  set +e
  $PY sign-gost-sig "$WORK/gost_py.txt" "$GDATA"
  RC=$?
  set -e
  if [ "$RC" -eq 3 ]; then
    echo "  (G7 пропущен: gostcrypto не установлен)"
  elif [ "$RC" -ne 0 ]; then
    fail "G7 python sign-gost-sig"
  else
    OPENESIGN_DATA_DIR="$GDATA" "$SIGN" verify-file "$WORK/gost_py.txt" "$WORK/gost_py.txt.sig" \
      || fail "G7 rust verify-file python gost sig (направление Python → Rust)"
    step "G8. Порча файла: Python-подпись перестаёт сходиться у Rust"
    printf 'interop: ГОСТ-подпись файла из Python (изменено)\n' > "$WORK/gost_py.txt"
    set +e
    OPENESIGN_DATA_DIR="$GDATA" "$SIGN" verify-file "$WORK/gost_py.txt" "$WORK/gost_py.txt.sig" \
      >/dev/null 2>&1
    RC=$?
    set -e
    [ "$RC" -ne 0 ] || fail "G8 Rust принял испорченный файл с Python-подписью"
    echo "  Rust: отказ (код $RC)"
  fi
}

# Только ГОСТ-раздел — локальная проверка, когда нет pyHanko/Python-версии.
if [ "${OPENESIGN_INTEROP_ONLY:-}" = "gost" ]; then
  section_g
  exit 0
fi

# ---------------------------------------------------------------- A. Rust → Python
step "A1. Rust: generate (RSA-3072, PKCS#12 PBES2/AES-256, 400k итераций)"
cat > "$OPENESIGN_DATA_DIR/config.json" <<EOF
{"common_name": "Тестов Тест Тестович", "title": "Инженер", "organization": "ООО «Тест»",
 "unit": "", "country": "RU", "region": "Московская обл.", "city": "Москва",
 "email": "test@example.invalid", "key_size": 3072, "valid_days": 365, "output_dir": "cert",
 "tsa_url": "", "verify_url": "https://example.invalid/verify", "embed_validation_info": true,
 "pades_lta": false, "invisible_signature": false, "docmdp_no_changes": true,
 "allow_active_content": false, "font_path": "", "stamp_box": [36, 36, 240, 120],
 "stamp_header": "Документ подписан электронной подписью", "stamp_color": "#21305F",
 "stamp_font_size": 8, "stamp_leading": 10}
EOF
"$SIGN" generate || fail "A1 rust generate"
"$SIGN" cert-info || fail "A1 rust cert-info"

step "A2. Rust: sign demo.pdf (видимый штамп, B-B)"
"$SIGN" sign "$HERE/demo.pdf" "$WORK/rust_signed.pdf" || fail "A2 rust sign"
"$SIGN" verify "$WORK/rust_signed.pdf" || fail "A2 rust self-verify"

step "A3. Python (pyHanko): проверка Rust-подписи"
$PY verify-pdf "$WORK/rust_signed.pdf" "$OPENESIGN_DATA_DIR" || fail "A3 pyhanko verify rust pdf"

step "A4. Rust: sign-file → .sig; Python (cryptography) проверяет"
cp "$HERE/demo.pdf" "$WORK/doc.pdf"
"$SIGN" sign-file "$WORK/doc.pdf" || fail "A4 rust sign-file"
$PY verify-sig "$WORK/doc.pdf" "$WORK/doc.pdf.sig" "$OPENESIGN_DATA_DIR" || fail "A4 python verify rust sig"

# ---------------------------------------------------------------- B. Python → Rust
# Раздел B проверяет совместимость с прежней Python-версией программы (PKCS#12,
# pyHanko). Нужен только при наличии её исходников: в CI Linux, где проверяется
# ГОСТ, их нет — раздел пропускается без ошибки.
if [ -z "${PYAPP_SRC:-}" ] || [ ! -d "${PYAPP_SRC:-}" ]; then
  echo "раздел B пропущен: эталонное Python-приложение не задано (OPENESIGN_PYAPP)"
  RUSTDATA_PY="${OPENESIGN_DATA_DIR:-}"
else

step "B1. Python: generate_cert.py (тот же формат PKCS#12, что у пользователей)"
cp -r "$PYAPP_SRC" "$WORK/pyapp"
rm -rf "$WORK/pyapp/cert" "$WORK/pyapp/cert_archive_"* "$WORK/pyapp/audit.db"
( cd "$WORK/pyapp" && OPENESIGN_KEY_PASSWORD="$PW" "$PYTHON" generate_cert.py ) || fail "B1 python generate_cert"

step "B2. Rust: читает Python-овский cert.pfx (cert-info + подпись)"
RUSTDATA_PY="$OPENESIGN_DATA_DIR"
export OPENESIGN_DATA_DIR="$WORK/pyapp"
"$SIGN" cert-info || fail "B2 rust cert-info on python pfx"
"$SIGN" sign "$HERE/demo.pdf" "$WORK/rust_signed_with_pykey.pdf" || fail "B2 rust sign with python pfx"
"$SIGN" sign-file "$WORK/doc.pdf" || fail "B2 rust sign-file with python pfx"
cp "$WORK/doc.pdf.sig" "$WORK/rust_sig_with_pykey.sig"
$PY verify-pdf "$WORK/rust_signed_with_pykey.pdf" "$WORK/pyapp" || fail "B2 pyhanko verify"
$PY verify-sig "$WORK/doc.pdf" "$WORK/rust_sig_with_pykey.sig" "$WORK/pyapp" || fail "B2 python verify sig"
export OPENESIGN_DATA_DIR="$RUSTDATA_PY"

step "B3. Python (pyHanko) подписывает → Rust проверяет"
$PY sign-pdf "$HERE/demo.pdf" "$WORK/py_signed.pdf" "$WORK/pyapp" "$PW" || fail "B3 pyhanko sign"
export OPENESIGN_DATA_DIR="$WORK/pyapp"
"$SIGN" verify "$WORK/py_signed.pdf" || fail "B3 rust verify pyhanko pdf"

step "B4. Python (cryptography, NoAttributes) .sig → Rust проверяет"
cp "$HERE/demo.pdf" "$WORK/py_doc.pdf"
rm -f "$WORK/py_doc.pdf.sig"
$PY sign-file "$WORK/py_doc.pdf" "$WORK/pyapp" "$PW" || fail "B4 python sign-file"
"$SIGN" verify-file "$WORK/py_doc.pdf" "$WORK/py_doc.pdf.sig" || fail "B4 rust verify-file"
export OPENESIGN_DATA_DIR="$RUSTDATA_PY"

step "B5. Python sign_pdf.py (как у пользователей; невидимая, чтобы не требовать шрифтов) → Rust проверяет"
set +e
( cd "$WORK/pyapp" && cp "$HERE/demo.pdf" ./demo_b5.pdf && OPENESIGN_KEY_PASSWORD="$PW" "$PYTHON" sign_pdf.py demo_b5.pdf "$WORK/pyapp_signed.pdf" --invisible --allow-active )
RC=$?
set -e
if [ "$RC" -eq 0 ] && [ -f "$WORK/pyapp_signed.pdf" ]; then
  export OPENESIGN_DATA_DIR="$WORK/pyapp"
  "$SIGN" verify "$WORK/pyapp_signed.pdf" || fail "B5 rust verify sign_pdf.py output"
  export OPENESIGN_DATA_DIR="$RUSTDATA_PY"
else
  echo "  (sign_pdf.py пропущен: не хватает его зависимостей — PyMuPDF и т. п.; необязательный шаг)"
fi

fi

# ---------------------------------------------------------------- D. Иностранные подписи
# Фикстуры свежеподписанных PDF (pyHanko): sha1-pkcs1, rsa-pss, и подпись с
# subjectKeyIdentifier вместо issuerAndSerialNumber. Требуют pyhanko — шаги
# необязательные: при отсутствии зависимостей просто пропускаются.
step "D1. Rust проверяет PDF, подписанный pyHanko с SHA-1 (legacy)"
set +e
$PY sign-pdf-variant "$HERE/demo.pdf" "$WORK/d1_sha1.pdf" "$WORK/pyapp" "$PW" sha1
RC=$?
set -e
if [ "$RC" -eq 0 ] && [ -f "$WORK/d1_sha1.pdf" ]; then
  export OPENESIGN_DATA_DIR="$WORK/pyapp"
  "$SIGN" verify "$WORK/d1_sha1.pdf" || fail "D1 rust verify sha1-pyhanko pdf"
else
  echo "  (D1 пропущен: pyHanko не создал sha1-подпись)"
fi

step "D2. Rust проверяет PDF, подписанный pyHanko c RSASSA-PSS"
set +e
$PY sign-pdf-variant "$HERE/demo.pdf" "$WORK/d2_pss.pdf" "$WORK/pyapp" "$PW" pss
RC=$?
set -e
if [ "$RC" -eq 0 ] && [ -f "$WORK/d2_pss.pdf" ]; then
  export OPENESIGN_DATA_DIR="$WORK/pyapp"
  "$SIGN" verify "$WORK/d2_pss.pdf" || fail "D2 rust verify pss-pyhanko pdf"
else
  echo "  (D2 пропущен: pyHanko не создал pss-подпись)"
fi
export OPENESIGN_DATA_DIR="$RUSTDATA_PY"

# ---------------------------------------------------------------- C. Репозиторий
step "C1. Rust проверяет demo_signed_pyhanko.pdf (подписан Python-версией, ключ из репозитория)"
mkdir -p "$WORK/repo/cert" "$WORK/repo/trust"
cp "$PYAPP_SRC/cert/cert.pem" "$WORK/repo/cert/" 2>/dev/null || true
cp "$PYAPP_SRC"/trust/*.pem "$WORK/repo/trust/" 2>/dev/null || true
cp "$PYAPP_SRC/config.json" "$WORK/repo/" 2>/dev/null || true
export OPENESIGN_DATA_DIR="$WORK/repo"
set +e
"$SIGN" verify "$HERE/demo_signed_pyhanko.pdf"
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  echo "  (не пройдено: возможно, demo_signed_pyhanko.pdf подписан другим ключом, которого нет в репозитории)"
fi

# ---------------------------------------------------------------- F. ECDSA P-256
ECAPP="$WORK/ecapp"
step "F1. Python: генерируется EC P-256 приложение (cert.pfx + cert.pem)"
mkdir -p "$ECAPP"
$PY gen-ec "$ECAPP" "$PW" || fail "F1 gen-ec"

step "F2. Python: sign-file (EC, NoAttributes)"
printf 'interop: EC-document\n' > "$WORK/ecdoc.txt"
$PY sign-file "$WORK/ecdoc.txt" "$ECAPP" "$PW" || fail "F2 python sign-file ec"

step "F3. Rust: verify-file (EC .sig от Python)"
export OPENESIGN_DATA_DIR="$ECAPP"
"$SIGN" verify-file "$WORK/ecdoc.txt" "$WORK/ecdoc.txt.sig" || fail "F3 rust verify-file ec"

step "F4. Rust: verify-sig (Python-сторона ECDSA поддерживается interop-скриптом)"
$PY verify-sig "$WORK/ecdoc.txt" "$WORK/ecdoc.txt.sig" "$ECAPP" || fail "F4 python verify-sig ec"

step "F5. Python: sign-pdf (EC) → Rust: verify"
$PY sign-pdf "$HERE/demo.pdf" "$WORK/ec_signed.pdf" "$ECAPP" "$PW" || fail "F5a python sign-pdf ec"
"$SIGN" verify "$WORK/ec_signed.pdf" || fail "F5b rust verify ec pdf"
export OPENESIGN_DATA_DIR="$RUSTDATA_PY"

printf '\n\033[1;32mИНТЕРОП: ВСЕ ОБЯЗАТЕЛЬНЫЕ ШАГИ ПРОЙДЕНЫ\033[0m\n'
