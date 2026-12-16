# pdf_signer (vendored) — изменения относительно upstream 0.3.3

Этот каталог — изменённая копия [pdf_signer](https://crates.io/crates/pdf_signer) 0.3.3
(файл `LICENSE` upstream сохранён без изменений). Код подключён как path-dependency из
`crates/esign-pdf`. Отличия от оригинала — в двух файлах (`src/crypto.rs`,
`src/trust.rs`), плюс отдельный раздел про ГОСТ:

## src/crypto.rs — проверка чужих подписей

Нужна для PAdES-проверки подписей, сделанных не вашим ключом (унаследованные и
сторонние документы). Добавлено:

* Проверка **RSASSA-PSS** по параметрам из подписи (хеш, MGF1, длина соли); хеш
  параметров обязан совпадать с `digestAlgorithm`, MGF обязана быть MGF1 на том же
  хеше, что и digest. Дефолты RFC 8017 §3.1 (SHA-1, соль 20) поддерживаются.
* Проверка унаследованных алгоритмов: `sha1WithRSAEncryption` (1.2.840.113549.1.1.5),
  `ecdsa-with-SHA1` (1.2.840.10045.4.1), RSA PKCS#1 v1.5 с SHA-1.
  Эти алгоритмы используются **только для проверки**, при создании подписей — никогда.
* `digest_data` с SHA-1.
* Поиск сертификата подписанта по **SubjectKeyIdentifier** (расширение 2.5.29.14)
  в дополнение к IssuerAndSerialNumber — так подписывают BouncyCastle/pyHanko и др.
* Ed25519 и ECDSA P-256/P-384 проверяются как раньше (SHA-1 добавлен по той же схеме).

## src/sign.rs — DocMDP (сертифицирующая подпись)

* Новое поле `SignOptions.docmdp: Option<u8>` (1 = no changes, 2 = forms, 3 = forms+comments;
  иначе — `Error::Malformed`). Осмысленно только для первой подписи документа.
* При `docmdp: Some(p)` словарь подписи получает `/Reference` со структурой
  DocMDP (ISO 32000 §12.8.2.3), а каталог документа — `/Perms /DocMDP` → словарь подписи.
  Каталог перезаписывается одним инкрементальным обновлением вместе с AcroForm
  (`apply_catalog_updates` заменяет `apply_field_to_acroform`).

## src/crypto.rs + src/sign.rs — внешние подписанты (PKCS#11 / HSM), v0.4.0

Аддитивный патч: ничего из существующего кода не удалено и не изменено по
поведению; старые ветки (`sign_pdf_bytes`, `sign_pdf_file`) работают как раньше.

* `src/crypto.rs`
  * Новый **публичный** трейт `ExternalSigner` (`certificate_ders()` +
    `sign_attrs(attrs_der)`): ключ живёт вне процесса, CMS SignedAttributes
    подписывает устройство. Возвращает сырой выход механизма: PKCS#1 v1.5
    целиком (RSA, `CKM_SHA256_RSA_PKCS`) либо сырой `R || S` (ECDSA,
    `CKM_ECDSA` по предвычисленному SHA-256/SHA-384).
  * `pub(crate) fn cms_sign_external(...)` рядом с `cms_sign`: тот же
    `build_signed_data` (signing-certificate-v2, B-B/B-T), но подпись
    SignedAttributes делегируется устройству. Вид ключа определяется по SPKI
    листа (RSA / P-256 / P-384; Ed25519 не поддерживается). OID кривой читается
    из SPKI parameters вручную (owned `AlgorithmIdentifier<Any>` не даёт
    `parameters_oid()`).
* `src/sign.rs`
  * Внутренний `KeySource` / `sign_pdf_impl`: общая логика пайплайна,
    ветка `P12` = прежнее поведение, ветка `External` — новая.
  * Новые публичные функции: `sign_pdf_bytes_external`, `sign_pdf_file_external`.
* `src/lib.rs` — экспорт `ExternalSigner`, `sign_pdf_bytes_external`,
  `sign_pdf_file_external` (аддитивно).

Всё остальное — байт-в-байт upstream 0.3.3 (сверено `diff -rq`).
Файлы `.cargo-ok`, `.cargo_vcs_info.json`, `Cargo.toml.orig`, `.zenodo.json`,
`CITATION.cff` — метаданные оригинального пакета, оставлены для происхождения.
## Cargo.toml — зависимость ГОСТ-примитивов

Крейт примитивов переименован (`gost2012` → пакет `openesign-gost`). Чтобы не
трогать сотни строк vendored-кода, зависимость объявлена под прежним ключом:
`[dependencies.gost2012] package = "openesign-gost"`. В коде остаётся
`gost2012::…`, путь указывает на `crates/openesign-gost`.

## Как обновить патч при новой версии upstream

Вендоренная копия лежит в `third_party/pdf_signer` и подключена как
path-dependency из `crates/esign-pdf`; номер версии в `Cargo.toml` совпадает
с версией upstream, на которой базируется патч. При выходе новой версии
`pdf_signer`:

1. Скачать свежую версию с crates.io (`cargo download pdf_signer` или взять
   `.crate` и распаковать) в **чистую** папку вне репозитория.
2. Сверить разночтения: `diff -ru <upstream>/src third_party/pdf_signer/src`.
   Ожидаются только `crypto.rs`, `sign.rs`, `lib.rs`. Любые другие файлы —
   сначала выяснить, зачем они изменились, потом продолжать.
3. Перенести патчи по одному (после каждого — `cargo check -p esign-pdf`):
   a. `crypto.rs` — ветки проверки чужих подписей (RSASSA-PSS, наследие
      SHA-1: `sha1WithRSAEncryption`, `ecdsa-with-SHA1`; поиск подписанта по
      SubjectKeyIdentifier; `digest_data` с SHA-1);
   b. `sign.rs` — DocMDP: `SignOptions.docmdp`, `/Reference` (ISO 32000
      §12.8.2.3), `/Perms /DocMDP` в каталоге, `apply_catalog_updates`;
   c. `ExternalSigner` (v0.4.0): трейт + `cms_sign_external` в `crypto.rs`,
      `KeySource`/`sign_pdf_*_external` в `sign.rs`, экспорты в `lib.rs`.
      Это чисто аддитивный патч: если апстрим сам добавит внешних
      подписантов — взять их версию и удалить нашу ветку, оставив только то,
      чего нет у них.
4. Обновить `version` в `third_party/pdf_signer/Cargo.toml` на версию
   upstream и переписать первые строки этого файла (PATCHES.md): номер
   upstream и краткое перечисление патчей.
5. Проверки перед коммитом:
   * `cargo check -p esign-core -p esign-pdf` (локально) и полный
     `cargo test` — в CI (Windows), локально возможны ограничения по линковке;
   * `tests/interop/run_interop.sh` — разделы A/B (обязательные) и F (EC);
   * `ESIGN_TEST_PKCS11_* cargo test -p esign-core -- --ignored` — SoftHSM2,
     если доступен (токен RSA и ECDSA P-256, B-B/B-T);
   * `diff -rq <upstream> third_party/pdf_signer` — вне перечисленных выше
     файлов должны отличаться только метаданные оригинального пакета
     (`.cargo-ok`, `.cargo_vcs_info.json`, `Cargo.toml.orig`, `.zenodo.json`,
     `CITATION.cff`).
6. Закоммитить отдельным коммитом «pdf_signer: rebase на <версия>» и
   обновить ссылку на версию апстрима в `CHANGELOG.md`.

## ГОСТ Р 34.10-2012-256 + Стрибог-256 (УНЭП) — `src/crypto.rs` + `src/trust.rs`

Задача: проверять PDF-подписи, сделанные ГОСТ-ключом, и **не** считать их
недоверенными на уровне цепочки. Всё кодирование — по RFC 9215.

* Новая зависимость `gost2012` (path: `../../crates/gost2012`) — сами примитивы
  (подпись/проверка по RFC 7091, Стрибог-256 по RFC 6986).
* `src/crypto.rs`
  * константы OID: `OID_GOST_PUBKEY_256` (1.2.643.7.1.1.1.1),
    `OID_GOST_SIGN_256` (1.2.643.7.1.1.3.2), `OID_STREEBOG_256` (1.2.643.7.1.1.2.2);
  * `digest_data`: ветка Стрибог-256 (байты — в обычном порядке октетов,
    не в печатном порядке RFC 6986, см. `sign.rs` в `openesign-gost`);
  * `verify_signed_attrs`: ветка ГОСТ — OID подписи и хэша обязаны
    согласовываться (`1.2.643.7.1.1.3.2` + Стрибог-256), параметры опущены;
  * `digest_data` стал `pub(crate)` — нужен тестам ГОСТ-ветки.
* `src/trust.rs`
  * `verify_gost(spki_der, msg, sig)` — разбор SPKI по RFC 9215 §4.2–4.3
    (params = `SEQUENCE{paramSetA}`, `subjectPublicKey` = BIT STRING → OCTET
    STRING(64) = `LE(x)‖LE(y)`), подпись `BE(s)‖BE(r)`, дайджест Стрибог-256;
  * `verify_signature` — **ГОСТ-ветка**. Без неё ГОСТ-сертификаты, ГОСТ-CRL и
    ГОСТ-OCSP всегда давали `false`, то есть корректная ГОСТ-подпись PDF
    считалась бы недоверенной даже при верной криптографии;
  * `gost_public_key_from_spki` — общий разбор, `PublicKey::from_octets_le`
    дополнительно проверяет «на кривой» и `q·Q == ∞`.
* Тесты (`mod gost_tests` в `src/trust.rs`, 3 шт.): ветка Стрибога в
  `digest_data`; `verify_gost` принимает корректную подпись и отвергает
  искажённую подпись/данные/чужой ключ/обрезанную подпись; ГОСТ-ветка
  достижима именно из `verify_signature`.

* **Подписание**, а не только проверка: `ExternalKeyKind::Gost` в
  `detect_external_key_kind`, тип `GostSignature([u8; 64])` (BIT STRING =
  `BE(s)‖BE(r)`, RFC 9215 §2) и ветка в `cms_sign_external`: digest-алгоритм
  Стрибог-256, алгоритм подписи `1.2.643.7.1.1.3.2`, параметры опущены,
  хэш содержимого — Стрибог-256 (а не SHA-256, как у RSA/ECDSA-веток).
  Со стороны вызывающего кода это `esign_pdf::sign_one_gost` (см.
  `crates/esign-pdf/src/sign.rs`, `GostExternal`), а ключ даёт
  `esign_core::gost::GostSigner`.

## Зависимости: `lopdf` 0.36 → 0.48 (безопасность)

Причина: RUSTSEC-2026-0187 — в `lopdf` ≤ 0.41 разбор вложенных массивов/словарей
рекурсивен без ограничения, и подсунутый PDF (~21 КБ) валит процесс
(`SIGABRT`, не ловится `catch_unwind`). Для программы, которая открывает чужие
PDF, это реальный вектор отказа в обслуживании, поэтому версия поднята до 0.48
(исправлено с 0.42).

Изменения из-за нового API `lopdf` (в `lopdf` 0.4x `Object::Real` стал `f64`):

* `src/appearance.rs` — `Object::Real(v as f64)`;
* `src/sign.rs` — координаты штампа `Object::Real(… as f64)`;
* `src/incremental.rs` — `fn fmt_real(r: f64)`.

Проверено после правки: `openesign sign` + `openesign verify` для RSA и ГОСТ
2012-256 на `tests/interop/demo.pdf` (уровень PAdES B-B, итог «OK»).
