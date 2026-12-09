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

Всё остальное — байт-в-байт upstream 0.3.3 (сверено `diff -rq`).
Файлы `.cargo-ok`, `.cargo_vcs_info.json`, `Cargo.toml.orig`, `.zenodo.json`,
`CITATION.cff` — метаданные оригинального пакета, оставлены для происхождения.
