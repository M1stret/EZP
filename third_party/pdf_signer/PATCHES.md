# pdf_signer (vendored) — изменения относительно upstream 0.3.3

Этот каталог — изменённая копия [pdf_signer](https://crates.io/crates/pdf_signer) 0.3.3
(MIT/Apache-2.0; файл `LICENSE` сохранён). Код подключён как path-dependency из
`crates/esign-pdf`. Отличия от оригинала — **только** в двух файлах:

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
