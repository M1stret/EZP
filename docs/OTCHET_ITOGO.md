# Итоговый отчёт: Задача 1 (ГОСТ Р 34.10-2012) и Задача 2 (интероп Rust ↔ Python)

Дата: 2026-12-14. Версия: **v0.1.5**. Ветка `main` = тег `v0.1.5`.

Подробные отчёты: [`ZADACHA1_GOST.md`](ZADACHA1_GOST.md) (примитивы, PKIX/CMS, ветки
`pdf_signer`, CLI) и [`ZADACHA2_INTEROP.md`](ZADACHA2_INTEROP.md) (стенд интеропа,
третий арбитр и его вердикт). Здесь — сводка: что сделано, какие конвенции байтов
итогово верны, чем каждая проверена и что осталось за рамками.

---

## 0. Коротко

* ГОСТ Р 34.10-2012-256 и Стрибог-256 реализованы на чистом Rust (`crates/openesign-gost`),
  ГОСТ-подпись есть в сертификате, CMS/PKCS#7 и PDF (PAdES B-B), CLI умеет
  `--algo gost2012-256` для `generate`, `sign`, `sign-file`.
* Подпись проверяется **тремя независимыми реализациями**: наш `verify`,
  `gostcrypto` (Python) и OpenSSL + `gost-engine` (эталон, без адаптеров).
* Третий арбитр вскрыл реальную ошибку (`α` читался как big-endian вместо
  little-endian) и после исправления зелёный в CI: сертификат, `.sig` и PDF.
* Ошибка была не косметической: до неё **ни один CryptoPro-совместимый стек
  не принимал наши ГОСТ-подписи**.

---

## 1. Статус по пунктам

| № | Требование | Статус | Чем подтверждено |
|---|---|---|---|
| З1.1 | Примитивы: Стрибог-256, ГОСТ Р 34.10-2012-256, сериализация ключей | **готово** | `cargo test -p openesign-gost` → 7/7 (+doctest); KAT RFC 6986 §10.2.2 (M2), RFC 7091 §7 (подпись и проверка), RFC 9215 D.2 (ключ) |
| З1.2 | ГОСТ PKIX: SPKI, самоподписанный сертификат по RFC 9215 | **готово** | `openesign-core/src/gost.rs`, тесты `spki_roundtrip_and_profile`, `self_signed_cert_verifies`; разбор сертификата `openssl x509 -engine gost` |
| З1.3 | ГОСТ CMS/PKCS#7: `.sig` и CMS внутри PDF | **готово** | `detached_cms_roundtrip`, `cms_has_signed_attributes_and_streebog_oids`; `openssl cms -verify` |
| З1.4 | Ветки ГОСТ в `pdf_signer`, включая `trust.rs::verify_signature` | **готово** | `cargo test -p openesign-pdf --test gost_pdf`; `verify_gost` в `third_party/pdf_signer/src/trust.rs` |
| З1.5 | CLI `--algo gost2012-256` для `generate` и `sign` | **готово** | живой прогон `generate → sign → verify → sign-file → verify-file` |
| З1.6 | Отчёт по Задаче 1 | **готово** | `docs/ZADACHA1_GOST.md` |
| З2.1 | Независимая проверка ГОСТ-подписи PDF и `.sig` | **готово** | раздел G стенда (`gostcrypto`) + третий арбитр (`gost-engine`) |
| З2.2 | Негативные проверки (порча документа/файла) | **готово** | шаги G4, G6, G8: обе стороны обязаны отказать |
| З2.3 | Обратное направление: Python подписывает → Rust проверяет | **готово** | шаг G7 → `esign verify-file` → `OK` |
| З2.4 | Отчёт по Задаче 2 | **готово** | `docs/ZADACHA2_INTEROP.md`, §10–11 — вердикт третьего арбитра и правка |
| — | Третий арбитр в CI (Linux + OpenSSL + `gost-engine`) | **готово** | `.github/workflows/gost-interop.yml`, прогон `49221957839` зелёный |
| — | Релиз с проверяемыми артефактами | **готово** | `v0.1.3`: portable zip + `checksums.txt` (SHA-256 сверен) |

---

## 2. Итоговые конвенции байтов

Это то, на чём легче всего ошибиться, поэтому — в одном месте. Все строки
проверены эталонной реализацией, а не только собственным кодом.

| Величина | Итоговый формат | Источник / чем проверено |
|---|---|---|
| **α** (хэш как число) | **little-endian**: первый октет дайджеста — младший | RFC 7091 §5.3, §6.1; `gost-engine` (`BN_lebin2bn`); `openssl verify` и `cms -verify` после правки — OK |
| Подпись в CMS и в сертификате | `BE(s) ‖ BE(r)`, 64 байта, **s первым** | RFC 9215 §2; `unpack_cp_signature` в `gost-engine` (те же половины) |
| Закрытый ключ (PKCS#8) | 32 байта **LE** | RFC 9548 §5.3; `openssl pkey -engine gost` печатает тот же ключ |
| Открытый ключ (SPKI) | `LE(x) ‖ LE(y)`, 64 байта | RFC 9215 §4.3; KAT RFC 9215 D.2; X/Y из `openssl pkey` совпали с сертификатом |
| `messageDigest` / хэш на проводе | октеты Стрибога в обычном порядке (как печатает `gost12sum`) | три независимые реализации дают один и тот же дайджест |
| Подпись signedAttrs | по DER **SET OF** (тег `0x31`), хотя в CMS на проводе тег `[0]` = `0xA0` | RFC 5652 §5.4; сверено с `gostcrypto` |
| `signatureAlgorithm` / `digestAlgorithm` | параметры **опущены** | RFC 9215 §2, §3; проверяется тестом и `openssl cms -cmsout -print` |
| Порядок полей DN | `C, ST, L, O, OU, CN` (каждое — отдельный RDN) | как в RSA-пути проекта; см. §5 отчёта Задачи 1 |

Практическое правило: **ГОСТ печатает векторы от старшего к младшему, а
библиотеки отдают октеты наоборот** — отсюда все «перевороты». α — единственное
место, где это меняет арифметику, а не только представление.

---

## 3. Кто что доказывает (арбитры)

| Арбитр | Что проверяет | Чем ценен / чего не видит |
|---|---|---|
| Наш `openesign_gost::verify` | арифметику подписи в своих конвенциях | не видит ошибок конвенций: «сам себя» проверяет |
| `gostcrypto` (Python) | ОИДы, структуру CMS, Стрибог, подпись, доверие | **использует ту же неверную конвенцию α**, поэтому был зелёным при сломанной подписи |
| OpenSSL + `gost-engine` | то же, но на эталонной реализации, которую используют российские PKI-стеки | требует сборки из исходников; зато именно он определяет, примут ли подпись «в чужой системе» |
| `pyHanko` | иностранные алгоритмы (RSA, ECDSA, SHA-1/PSS) | ГОСТ не умеет — для ГОСТ-части не арбитр |

Главный вывод Задачи 2: **согласие двух реализаций ничего не стоит, если у них
общая ошибка**; расхождение нашлось только тогда, когда появился арбитр, имеющий
право не согласиться.

---

## 4. Что было сломано и как найдено

| Дефект | Как проявился | Как исправлен |
|---|---|---|
| α читался как big-endian | `openssl verify -check_ss_sig` и `openssl cms -verify` → `signature mismatch` (`gost_ec_sign.c:597`); подпись не принимал ни один CryptoPro-совместимый стек | `digest_to_e` → `from_bytes_le`; KAT §7 и E2E-KAT переведены на LE; адаптер для `gostcrypto` (`ZADACHA2_INTEROP.md` §10–11) |
| ГОСТ-сертификат с пустым CN | `common_name` из `config.json` мог быть пустым → `CN=` с пустым значением | пустой/пробельный CN отвергается в `self_signed_cert`, CLI отвечает кодом 2 с подсказкой |
| ГОСТ-сертификат содержал только CN | организация, страна, регион, город из `config.json` молча игнорировались (в RSA-пути они попадают в DN) | DN собирается из тех же полей, что и в RSA-пути (`C, ST, L, O, OU, CN`); C — PrintableString с проверкой (RFC 5280 §4.1.2.4) |
| Мьютекс каталога данных в тестах | `OPENESIGN_DATA_DIR` — переменная процесса, параллельные тесты мешали друг другу | `DATA_DIR_LOCK` в `gost_pdf.rs` |
| Сборка `gost-engine` в CI | `no such engine`: `$GITHUB_ENV` действует только для последующих шагов | `OPENSSL_ENGINES=…` задаётся явно в том же шаге |
| Арбитраж обрывался на первой ошибке | неудача по α скрывала проверки `.sig` и PDF | каждая проверка независима, `[ok]`/`[FAIL]` + сводка |

---

## 5. CI

| Workflow | Где | Что гоняет |
|---|---|---|
| `build-windows.yml` | `windows-latest` | сборка CLI и GUI (Tauri 2), Rust-тесты, интероп Rust ↔ Python (раздел G), артефакты, для тегов — portable zip, `checksums.txt` и GitHub Release |
| `lint.yml` | `ubuntu-latest` | `cargo fmt --check` и `cargo clippy -D warnings` по workspace + clippy по lib vendored `pdf_signer` |
| `gost-interop.yml` | `ubuntu-latest` | сборка `gost-engine` из зафиксированного коммита, наши ГОСТ-тесты, раздел G, третий арбитр: сертификат, Стрибог, подпись сертификата, `.sig` и PDF по `/ByteRange` |

Оба запускаются на `push` в `main`, на PR и (Windows) на теги `v*`.

Релизы **v0.1.3–v0.1.5**: `ESign-portable-windows-x64.zip` (13.1 МБ: `ESign.exe`, `openesign-cli.exe`,
`portable.txt`, `README_PORTABLE.txt`) + `checksums.txt`; SHA-256 архива сверен вручную.

---

## 6. Как проверить руками

### 6.1. Тесты

```bash
cargo test -p openesign-gost                       # 7/7: Стрибог, RFC 7091 §7, RFC 9215 D.2, E2E
cargo test -p openesign-core --lib gost::        # PKIX/CMS; в т.ч. отказ при пустом CN
cargo test -p openesign-pdf --test gost_pdf      # подпись → проверка → порча
OPENESIGN_INTEROP_ONLY=gost bash tests/interop/run_interop.sh <путь-к-openesign>   # раздел G
```

### 6.2. Живой прогон ГОСТ-подписи

```bash
esign generate --algo gost2012-256
esign sign document.pdf --algo gost2012-256
esign verify document_signed.pdf            # ИТОГ: OK
esign sign-file any.bin --algo gost2012-256 # any.bin.sig
esign verify-file any.bin                   # OK
```

### 6.3. Независимая проверка эталоном (Linux, `gost-engine` собран из исходников)

```bash
export OPENSSL_ENGINES=/path/to/gost-engine/build/bin
openssl x509   -in data/cert/gost_cert.der -inform DER -noout -text -engine gost   # ОИДы, ключ, DN
openssl verify -engine gost -check_ss_sig -CAfile data/cert/cert.pem data/cert/cert.pem
openssl cms -verify -engine gost -binary -inform DER -in any.bin.sig -content any.bin -noverify -out /dev/null
```

Ожидаемо: `cert.pem: OK`, `CMS Verification successful`.

---

## 7. Ограничения: что сознательно не делалось

* **УНЭП, не УКЭП.** Программный ключ на диске, реализация не constant-time, не
  сертифицирована ФСБ; для УКЭП нужен сертифицированный носитель. В коде и в
  сообщениях CLI это сказано прямо. Паролем ключ теперь защищён
  (`EncryptedPrivateKeyInfo`, PBES2/PBKDF2-SHA256/AES-256-CBC — как `cert.pfx`),
  но это защита файла, а не аппаратная: копия ключа с известным паролем
  по-прежнему подписывает от вашего имени.
* **PKCS#11 для ГОСТ не поддерживается**: ГОСТ-токены в песочнице недоступны.
  Сочетание `--algo gost2012-256` и `--token` **падает явно** (код 2), а не
  игнорируется.
* **512 бит — только примитивы.** ГОСТ Р 34.10-2012-512 и Стрибог-512 реализованы
  в `crates/openesign-gost` (подпись/проверка, ключи, `512-paramSetA`), сверены с
  `gostcrypto` двусторонним интеропом, но в сертификатах, CMS и CLI пока
  используется только 256-битный набор; другие наборы параметров
  (`paramSetB/C/D`) не реализованы.
* **PAdES-уровень B-B** для ГОСТ: без метки времени (TSA) и LTA, без
  долговременной валидации.
* **Email в DN ГОСТ-сертификата не пишется** (`emailAddress` требует IA5String;
  в RSA-пути его тоже нет). Поля `C, ST, L, O, OU, CN` — есть.
* Аттестация, лицензирование и проверка на реальных УЦ не проводились: стенд —
  самоподписанный корень доверия.

---

## 8. Что дальше (кандидаты)

1. PKIX/CMS и CLI для **512 бит** (примитивы уже есть) + наборы `paramSetB/C/D`.
2. `emailAddress` в DN и поддержка `subjectAltName` (RFC 5280 требует SAN, если
   subject пуст).
3. PAdES с меткой времени для ГОСТ (TSA-запрос по RFC 3161 для Стрибога).
4. Проверка ГОСТ-подписи с **реальным** сертификатом тестового УЦ (не только
   самоподписанным) — доверие через цепочку, а не по отпечатку.
5. `cargo deny` для зависимостей (clippy и `cargo fmt --check` уже в CI — `lint.yml`).
