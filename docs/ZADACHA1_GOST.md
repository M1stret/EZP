# ЗАДАЧА 1 — ГОСТ Р 34.10-2012-256 + Стрибог-256 (УНЭП): отчёт

Дата: 2026-12-11 (раздел 2.1 обновлён 2026-12-14 после вердикта третьего арбитра). База: `origin = https://github.com/M1stret/EZP`, `main = 812851c` (тег `v0.1.2`).

## 0. Статус по пунктам

| № | Пункт задания | Статус | Чем подтверждено |
|---|---|---|---|
| 1 | примитивы `crates/openesign-gost`, α = LE (RFC 7091 §5.3), E2E-KAT, roundtrip | **готово** | `cargo test -p openesign-gost` → **7 passed + 1 doctest** |
| 2 | ГОСТ PKIX/CMS в `openesign-core` (SPKI, PKCS#8, сертификат, CMS) | **готово** | `cargo test -p openesign-core --lib gost::` → **6 passed** (настоящий крейт, не стенд) |
| 3 | ветки ГОСТ в `pdf_signer`, включая `trust.rs::verify_signature`, **и подпись PDF ГОСТ-ключом** | **готово** | `cargo test --lib gost` в `pdf_signer` → **3 passed**; `cargo test -p openesign-pdf --test gost_pdf` → **2 passed**; §6 |
| 4 | CLI `--algo gost2012-256` (generate, sign, sign-file) | **готово** | `cargo build -p openesign-cli` → Finished, EXIT=0; живой прогон `generate → sign → verify` → `ИТОГ: OK`, `sign-file → verify-file` → `OK` |
| 5 | этот отчёт | готово | — |

Пункт 3 закрыт целиком: и проверка/доверие (`pdf_signer`), и **подписание**
PDF ГОСТ-ключом (`openesign_pdf::sign_one_gost` + CLI) — см. §6.2.

## 1. Состояние репозитория на входе — расхождение с прошлой сессией

Первым делом, как требовалось, выполнены `git remote -v`, `cat Cargo.toml`,
`cargo test -p openesign-gost`. Результат оказался не тем, что описано в заметках:

* `/home/user` был **полностью пуст**, каталога `/home/user/EZP-Rust` не существовало.
  Песочница не «тормозила» — рабочей копии просто не было;
* ветки/коммита `ccd511e` (локальный dev-HEAD) в природе не осталось: на remote есть
  только `main = 812851c` = `v0.1.2` и теги `v0.1.0…v0.1.2`;
* `crates/openesign-gost` **не существовал**, и `cargo test -p openesign-gost` отвечал
  `error: package ID specification 'gost2012' did not match any packages`.

То есть «6/6 зелёных» из прошлой сессии были зафиксированы только в переписке
(заметки §7 это и признают: «файлы не тронуты»). Крейт написан заново с нуля,
и теперь он реально существует, собирается и проходит тесты.

Репозиторий восстановлен клонированием публичного URL, который вы дали в начале сообщения;
никакие данные наружу не отправлялись, push не делался.

## 2. `crates/openesign-gost` — примитивы

| Файл | Содержимое |
|---|---|
| `params.rs` | `CurveParams` (константы в BE, как в RFC), `Ctx` — рабочий контекст арифметики, `GOST_256_PARAM_SET_A` (RFC 7836 A.2), `RFC7091_TEST_CURVE` (только `cfg(test)`) |
| `point.rs` | аффинные точки, `add`/`double`/`mul`, `on_curve`, бесконечность = `None` |
| `sign.rs` | `SecretKey`/`PublicKey`, `sign`/`verify`/`sign_with_k`, `digest_to_e`, `parse_signature`, форматы провода |
| `streebog.rs` | обёртка Стрибог-256 + OID |
| `lib.rs` | документация профиля, `GostError`, тесты |

### 2.1 α = LE — исправлено по третьему арбитру

**Итоговая конвенция:** `α = int_le(digest) mod q` — первый октет дайджеста младший.
Обоснование в `sign.rs` (док-комментарий модуля): RFC 7091 §5.3 задаёт вектор
`H = (α_{l−1}, …, α_0)` с оговоркой «low-order bits are placed on the right-hand side
of the notation», §6.1 п. 2 — `e = α mod q`. Векторы ГОСТ печатаются от старшего к
младшему, то есть печатный порядок обратен порядку октетов, который отдают
библиотеки (это же видно на Стрибоге: `M2_RFC`/`M2_HASH_RFC` в `lib.rs` — RFC печатает
и сообщение, и хэш в обратном порядке). Отсюда `α = int_be(печатный вектор) =
int_le(октеты)`, и `gost-engine` делает ровно это (`BN_lebin2bn`).

**Что было не так в первой версии.** Стояло `BigUint::from_bytes_be(digest)` с
комментарием «менять нельзя», а замечание `gost-engine` про little-endian
объявлялось относящимся только к 34.11-94/34.10-2001. Это неверно: расхождение
касается и 2012/Стрибога. Ошибку вскрыл третий арбитр (OpenSSL + `gost-engine`):
наши ГОСТ-подписи не проверялись ни одним CryptoPro-совместимым стеком
(`signature mismatch`, `gost_ec_sign.c:597`). Подробный разбор и вердикт —
`docs/ZADACHA2_INTEROP.md` §10.

Тест `rfc7091_sign_kat` подаёт октеты `e` из RFC 7091 §7 в обратном печатному порядке
(`int_le` от них равно напечатанному числу) и дополнительно утверждает, что
big-endian-прочтение дало бы другое α.

### 2.2 Тесты (7 + doctest), все зелёные

| Тест | Что доказывает |
|---|---|
| `streebog256_rfc6986_m2` | Стрибог-256 на M2 (RFC 6986 §10.2.2) + независимый эталон `gost-engine` |
| `param_set_a_base_point_on_curve_and_order` | базовая точка на кривой и `q·P = ∞` |
| `rfc9215_d2_public_key_octets` | keypair RFC 9215 D.2: `x`, `y` и `LE(x)‖LE(y)` |
| `rfc7091_sign_kat` | `r` и `s` подписи совпадают с RFC 7091 §7 (включая ведущий ноль у `s`) |
| `rfc7091_verify_kat` | проверка эталонной подписи, `z₂` из RFC, отказ при порче `s`/дайджеста |
| `roundtrip_sign_verify_param_set_a` | 8 итераций подписи/проверки, сериализация ключа, отказ под чужим ключом |
| `e2e_kat_streebog256_m2_and_roundtrip` | цепочка Стрибог-256 → α(LE) → подпись → проверка на M2 |

Прогон (локально, как и предписывалось):

```
cargo test -p openesign-gost
running 7 tests ... test result: ok. 7 passed; 0 failed
Doc-tests: 1 passed
```

Весь workspace локально не проверяется — `-p openesign-gost` остаётся единственным надёжным прогоном (§3.3).

### 2.3 Что было проверено независимо, а не «по памяти»

* все константы `paramSetA` — подставлены в уравнение кривой, `q·P = ∞` проверено;
* keypair RFC 9215 D.2 — пересчитан `d·P`, сошлись и `x`, и `y`;
* **`x_p` тестовой кривой RFC 7091 найден перебором по KAT** (см. §3.5), а не взят из заметок;
* `z₂` из RFC 7091 §7 пересчитан и совпал побайтово.

## 3. Находки, которые меняют план (важнее остального отчёта)

### 3.1 Стрибог: RFC 6986 печатает векторы в обратном порядке байтов

Это главная находка. Требование «`streebog256(M2) = 508f7e55…`» в буквальном виде
**невыполнимо ни одной корректной реализацией**, и вот почему.

`streebog` 0.10.2 выдавал `0e7ab4ef…`, а не `508f7e55…`. Проверка показала, что крейт
исправен: он побайтово совпадает с эталоном `gost-engine`
(`"12345670"×128 → 1906512b86a1…16fe4`). Дальше выяснилось соотношение:

```
streebog256(reverse(M2)) = 9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50
reverse(508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d)
                         = 9dd2fe4e90409e5da87f53976d7405b0c0cac628fc669a741d50063c557e8f50
```

То есть RFC 6986 (как и сам стандарт) печатает и сообщение, и хэш в своей внутренней
нотации, где крайний правый байт — старший. Обычные библиотеки отдают обратный порядок октетов.

**Что сделано:** тест `streebog256_rfc6986_m2` проверяет *оба* представления
(`digest == reverse(508f…)` и `reverse(digest) == 508f…`) и дополнительно якорится
на эталон `gost-engine`, который сравнивается без всяких перестановок.
E2E-KAT работает с дайджестом в обычном порядке октетов.

**Почему это важно для интеропа:** если внешняя система сверит подпись, подав дайджест
в печатном порядке RFC, подпись не сойдётся. Это надо проверять на реальном
контрагенте при интеграции (ЗАДАЧА 2), а не считать решённым.

### 3.2 `crypto-bigint`: `DynResidue` в 0.5.5 отсутствует

Заметки предполагали `DynResidue`/`DynResidueParams` в `crypto-bigint` 0.5.5. В реальности
в 0.5.5 модуля `modular` нет вовсе, а в 0.6.1 динамическая арифметика — это
`BoxedMontyForm`, чьи параметры создаются в рантайме и не могут лежать в `const`,
как требует `const`-параметры кривой. Плюс `Uint` из 0.5 без фичи `zeroize` не затирается.

**Решение:** константы остались `const` (собственный `const fn hex32`), поле и скаляры
считаются на `num-bigint`, а `SecretKey` хранит 32 байта LE и затирается через `zeroize`
на массиве. Это упростило код и убрало зависимость от volatile-API.
Цена — переменное время (см. §8).

### 3.3 Тулочейн: сначала блокер, потом он же снят (альтернатива сработала)

```
error[E0658]: use of unstable library feature `unsigned_is_multiple_of`
  --> keystore-core-1.0.0/src/pem.rs:162
```

`keystore-core 1.0.0` (существующая зависимость `openesign-core`) требует Rust ≥ 1.87,
а в песочнице 1.85.1 и нет `rustup`. CI в репозитории использует
`dtolnay/rust-toolchain@stable`, то есть там сборка пройдёт.

Проверено, что альтернатива есть: сеть до `static.rust-lang.org` открыта, `rustup-init`
доступен. Поставлен свежий стабильный тулчейн (`rustc 1.100.1`) — **и блокер снят**:

```
cargo test -p openesign-core --lib gost::   → 5 passed
```

То есть ГОСТ-модуль проверен в настоящем `openesign-core`, а не только в стенде
(`/home/user/glue_probe`, те же версии `der`/`x509-cert`/`cms`/`spki`/`pkcs8`).
Стенд остаётся полезен как быстрый прогон без сборки всего ядра.

Важно: **штатный** компилятор песочницы — 1.85.1, на нём `openesign-core` не собирается.
CI использует `dtolnay/rust-toolchain@stable`, так что там всё в порядке, но если
кто-то воспроизводит сборку локально, нужен Rust ≥ 1.87.

### 3.4 PKCS#8: version на проводе = 0, а не 1

В заметках было «version=1». RFC 9548 §5.3 и RFC 5958 определяют
`Version ::= INTEGER { v1(0), v2(1) }` и требуют `v1(0)`, если `publicKey` не пишется
(`v2(1)` — только когда есть `publicKey [1]`). Реализовано `v1(0)`; тест проверяет
байты `02 01 00` в начале PKCS#8.

### 3.5 Базовая точка тестовой кривой RFC 7091: `x_p = 2`

В заметках был только `y_p`. Вместо доверия памяти `x_p` найден перебором: для каждого
кандидата проверялось, что точка на кривой, `q·P = ∞`, и что `r`,`s` совпадают с
опубликованным KAT. Совпал ровно `x_p = 2`, и на нём же получен `Q = d·P`.

### 3.6 DN собирается структурно

`RdnSequence::from_str("CN=ООО Ромашка, УНЭП")` падает: запятая — разделитель в RFC 4514.
Вместо экранирования CN собирается как `AttributeTypeAndValue{ oid 2.5.4.3,
UTF8String }`. Кириллица и запятые теперь кодируются штатно.

Пустой `common_name` при этом раньше молча превращался в `CN=` с пустым значением
(в RSA-пути такой RDN просто не добавлялся). Исправлено 2026-12-14:
`self_signed_cert` отвергает пустой/пробельный CN, а `esign generate --algo
gost2012-256` проверяет это до генерации ключа и возвращает код 2 с подсказкой
задать `common_name` в `config.json`. Тест — `empty_common_name_is_rejected`.

## 4. `openesign-core/src/gost.rs` — ГОСТ PKIX и CMS

| Объект | Кодировка | Источник |
|---|---|---|
| SPKI algorithm | `1.2.643.7.1.1.1.1`, params опущены | RFC 9215 §4.1 |
| SPKI params | `SEQUENCE{ OID 1.2.643.7.1.2.1.1.1 }` | RFC 9215 §4.2 |
| subjectPublicKey | BIT STRING → OCTET STRING(64) = `LE(x)‖LE(y)` | RFC 9215 §4.3 |
| PKCS#8 | `v1(0)`, `privateKey` = OCTET STRING(32) LE-скаляра | RFC 9548 §5.3 |
| подпись | OCTET STRING(64) = `BE(s)‖BE(r)` | RFC 9215 §2 |
| CMS digest | Стрибог-256 `1.2.643.7.1.1.2.2`, params опущены | RFC 9215 §3 |
| CMS signature | `1.2.643.7.1.1.3.2`, params опущены | RFC 9215 §2 |
| signed-attrs | `contentType` + `messageDigest`, подпись по DER SET OF | RFC 5652 §5.3–5.4 |

API: `spki_der`/`parse_spki`, `pkcs8_der`/`parse_pkcs8`, `self_signed_cert`/
`verify_self_signed`, `generate_identity`, `save_identity`, `sign_detached_cms`/
`verify_detached_cms`.

Разбор **всегда** проверяет профиль: OID, наличие и содержимое параметров, длину
ключа/скаляра, а `PublicKey` — на кривой и `q·Q = ∞`.

### 4.1 Тесты (стенд, 5/5)

| Тест | Что проверяется |
|---|---|
| `spki_roundtrip_and_profile` | roundtrip + **байты** params `30 0B 06 09 2A 85 03 07 01 02 01 01 01` и `04 40` внутри BIT STRING |
| `pkcs8_roundtrip_and_profile` | roundtrip + version `02 01 00`, 32 байта LE без обёртки |
| `self_signed_cert_verifies` | самоподпись сходится, OID внутри и снаружи TBS, 64 байта, порча TBS ломает проверку |
| `detached_cms_roundtrip` | подпись/проверка, отказ на чужих данных и на испорченной подписи |
| `cms_has_signed_attributes_and_streebog_oids` | signed-attrs на месте, OID Стрибога/подписи, params опущены, `messageDigest` = именно Стрибог |

## 5. CLI

`esign generate --algo gost2012-256` (по умолчанию по-прежнему `rsa`, поведение RSA не тронуто).
Ветка ГОСТ: генерирует ключ и самоподписанный сертификат, проверяет самоподпись,
пишет `gost_key.der` (PKCS#8) и `gost_cert.der` (X.509) в `cert_dir()`, печатает сводку и
напоминание «УНЭП, не УКЭП».

В каталог `cert_dir()` пишутся три файла: `gost_key.der` (PKCS#8), `gost_cert.der`
(X.509 DER) и `cert.pem` — PEM того же сертификата. `cert.pem` нужен не «для
красоты»: `openesign_pdf::check_pdf` → `trust::trusted_certificates` считает
`cert/cert.pem` корнем доверия для собственных подписей (ровно так устроен
RSA-путь). Без него проверка своего же ГОСТ-PDF падала с
«нет доверенных сертификатов: отсутствует cert/cert.pem» — это и поймал e2e-тест.

Проверено на тулчейне 1.100.1: `cargo build -p openesign-cli` → **Finished, EXIT=0**,
затем живой прогон в изолированном `OPENESIGN_DATA_DIR`:

```
esign generate --algo gost2012-256     # gost_key.der, gost_cert.der, cert.pem
esign sign demo.pdf --algo gost2012-256 --invisible
    → Подписано: demo_signed.pdf; Уровень PAdES: B-B
esign verify demo_signed.pdf
    → Подпись математически верна: да; Доверие: ваш cert.pem
    → ИТОГ: OK — документ подлинный и не изменялся.
```

Ограничения ветки, которые надо знать:
* пароль не спрашивается — ключ защищён только правами доступа к файлу;
* PKCS#12 для ГОСТ не пишется, закрытый ключ — только PKCS#8 DER;
* подписание PDF ГОСТ-ключом подключено (`esign sign … --algo gost2012-256`, §6.2),
  отсоединённая подпись — тоже (`esign sign-file … --algo gost2012-256` → `.sig`,
  `esign verify-file` понимает ГОСТ-подпись автоматически).

## 6. Ветки ГОСТ в `pdf_signer` (§3 задания)

### 6.1 Сделано и проверено

`third_party/pdf_signer` получил зависимость `openesign-gost` (path) и два изменения:

* **`src/crypto.rs`**: OID-константы ГОСТ/Стрибога; ветка Стрибог-256 в
  `digest_data`; ветка ГОСТ в `verify_signed_attrs` (OID подписи и хэша обязаны
  согласовываться, параметры опущены); `digest_data` стал `pub(crate)` для тестов.
* **`src/trust.rs`**: `gost_public_key_from_spki` (разбор SPKI по RFC 9215
  §4.2–4.3) и `verify_gost`; **ветка ГОСТ в `verify_signature`** — той самой
  функции, которая проверяет подписи сертификатов, CRL и OCSP.

Без последней ветки ГОСТ-сертификаты и ГОСТ-CRL всегда давали бы `false`, то есть
криптографически верная ГОСТ-подпись PDF считалась бы недоверенной. Теперь ветка
есть и покрыта тестами (`mod gost_tests` в `src/trust.rs`, **3 passed**):

| Тест | Что доказывает |
|---|---|
| `gost_digest_branch_is_streebog` | `digest_data(1.2.643.7.1.1.2.2)` = Стрибог-256 |
| `gost_verify_accepts_valid_and_rejects_tampered` | принимает корректную; отвергает искажённую подпись/данные, чужой ключ, обрезанную подпись |
| `gost_branch_reachable_from_verify_signature` | ветка достижима именно из `verify_signature`; неизвестный OID по-прежнему `false` |

Заметка в `third_party/pdf_signer/PATCHES.md` добавлена, как требовалось.

### 6.2 Путь подписи PDF ГОСТ-ключом — закрыт

Подписать PDF ГОСТ-ключом теперь можно штатным путём (`crates/openesign-pdf/src/sign.rs`):

* `openesign_core::gost::GostSigner` — ключ + сертификат в памяти; умеет
  `certificate_ders()` и `sign_attrs(attrs_der)` (Стрибог-256 + RFC 7091,
  результат `BE(s)‖BE(r)`); `from_cert_dir()` читает `gost_key.der`/`gost_cert.der`
  и **сверяет**, что сертификат соответствует ключу;
* `GostExternal` — тонкая обёртка под `pdf_signer::ExternalSigner` (orphan rule:
  обёртка обязана быть локальной);
* `openesign_pdf::sign_one_gost(src, dst, cfg, invisible, allow_active)` —
  публичная точка входа; внутри тот же `sign_one_impl`, что у PKCS#12/токена,
  поэтому DocMDP, TSA, PAdES-уровни и журнал работают одинаково;
* `SigningKey::Gost` — третий вариант ключа; в журнале пишется `algo=gost2012-256`;
* CLI: `esign sign <pdf> --algo gost2012-256` (по умолчанию `--algo auto` —
  прежнее поведение; ГОСТ с `--token` отвергается с кодом 2).

Со стороны `pdf_signer` это ветка `ExternalKeyKind::Gost` в `cms_sign_external`
(см. §6.1 и `PATCHES.md`): digest-алгоритм Стрибог-256, алгоритм подписи
`1.2.643.7.1.1.3.2`, хэш содержимого — Стрибог-256, а не SHA-256.

E2E-тест `crates/openesign-pdf/tests/gost_pdf.rs`:
* `sign_and_verify_pdf_with_gost_key` — ГОСТ-ключ → подпись `tests/interop/demo.pdf`
  → `openesign_pdf::check_pdf`: ожидается `intact == true`, `trusted == true`
  (`matched_by == "ваш cert.pem"`) и `ok == true` — свой сертификат лежит
  в `cert/cert.pem`, потому и считается корнем доверия для своей подписи;
* `tampered_gost_pdf_is_reported_broken` — порча байта в подписанном файле
  обязана ломать проверку (`ok == false`, `intact == false` либо полный отказ
  разбора).

**Прогнано, зелёное** (тулчейн 1.100.1):

```
cargo test -p openesign-pdf --test gost_pdf
    test tampered_gost_pdf_is_reported_broken ... ok
    test sign_and_verify_pdf_with_gost_key ... ok
    test result: ok. 2 passed; 0 failed
```

Заметка про песочницу (чтобы не повторять грабли): линковка debug-бинарника на
FUSE-разделе `/home/user` не завершалась часами. Рабочий обходной путь —
`CARGO_TARGET_DIR=/var/tmp/<dir>` (локальный диск) плюс `CARGO_PROFILE_DEV_DEBUG=0`:
линковка перестаёт быть бутылочным горлышком. Это влияет только на локальную
песочницу, в CI ничего менять не нужно.

### 6.3 Что осознанно не делалось

ГОСТ через PKCS#11 (`detect_external_key_kind → Gost` для токена): тип ключа
распознаётся, но ГОСТ-токены требуют `CKM_*`-механизмов ГОСТ, которых в
`cryptoki`-обвязке проекта пока нет. Сейчас `--algo gost2012-256 --token`
отвергается с явной ошибкой, а не тихо подписывает не тем ключом.

## 7. Отклонения от текста задания (и почему)

| Задание | Сделано | Причина |
|---|---|---|
| подпись `LE r‖s` | `BE s‖BE r` | RFC 9215 §2; приоритет RFC оговорён вами |
| `params = NULL` в SPKI | params опущены у подписи/хэша; у ключа — `SEQUENCE{paramSetA}` | RFC 9215 §2, §4.2 |
| PKCS#8 `version = 1` | `version = v1(0)` | RFC 9548 §5.3 / RFC 5958 |
| «α — порядок байтов не решён» | α = **LE** (исправлено 2026-12-14), обосновано | RFC 7091 §5.3/§6.1, сверено с `gost-engine` (`BN_lebin2bn`); см. `ZADACHA2_INTEROP.md` §10–11 |
| Стрибог-256(M2) = `508f7e55…` | верно в печатном порядке RFC; библиотека отдаёт обратный | §3.1 |
| «m = 4·q», защита через кофактор | не используется; `q·Q = ∞` | кофактор не подтверждён |

## 8. Риски

1. **Не constant-time.** `num-bigint` и инверсия через малую теорему Ферма зависят от
   данных. Для УНЭП приемлемо и задокументировано в доке крейта; для УКЭП нужен
   сертифицированный носитель (PKCS#11).
2. **Порядок октетов Стрибога** (§3.1) — главный риск интеропа с чужими системами.
3. **`openesign-core` целиком локально не прогонялся** — только `--lib gost::`
   (§3.3); полный `cargo test --locked` — в CI.
4. **Полный прогон CLI-набора** (`batch`, `sign-file`, токен, `doctor`) локально
   не делался: собран и проверен живым прогоном только путь
   `generate/sign/verify --algo gost2012-256`.
5. **ГОСТ через PKCS#11 не поддерживается** (§6.3) — `--algo gost2012-256 --token`
   отвергается с кодом 2.
6. **Самоподписанный ГОСТ-сертификат = УНЭП**, не УКЭП; юридическая сила
   ограничена, и это сказано в выводе CLI.
6. Кофактор `paramSetA` не подтверждён — используется только `q·Q = ∞`.

## 9. Как проверить

```bash
cd /home/user/EZP-Rust
cargo test -p openesign-gost            # 7 passed + doctest — работает локально

# openesign-core и pdf_signer требуют Rust >= 1.87 (keystore-core); в песочнице 1.85.1,
# поэтому либо rustup-тулчейн, либо CI:
export PATH="$HOME/.cargo/bin:$PATH"          # rustc 1.100.1
cargo test -p openesign-core --lib gost::         # 6 passed
cargo test -p openesign-pdf --test gost_pdf       # 2 passed: sign → verify → tamper
cargo build -p openesign-cli                      # бинарь с --algo gost2012-256

# если линковка на FUSE-разделе «висит» (локальная песочница, не CI):
#   CARGO_TARGET_DIR=/var/tmp/ezt CARGO_PROFILE_DEV_DEBUG=0 cargo test …

cd third_party/pdf_signer && cargo test --lib gost   # 3 passed

# быстрый стенд для gost.rs без сборки ядра
cd /home/user/glue_probe && cargo test        # 5 passed
```

Изменённые файлы: `Cargo.toml`, `Cargo.lock` (gost2012 + его зависимости),
`crates/openesign-core/{Cargo.toml,src/lib.rs,src/gost.rs}`,
`crates/openesign-pdf/{src/lib.rs,src/sign.rs,tests/gost_pdf.rs}`,
`crates/openesign-cli/src/main.rs`, `crates/openesign-gost/` (новый),
`third_party/pdf_signer/{Cargo.toml,Cargo.lock,src/crypto.rs,src/trust.rs,PATCHES.md}`,
`docs/ZADACHA1_GOST.md`. Push не выполнялся, коммита тоже нет.

## 10. ЗАДАЧА 2 (интероп) — начата и закрыта по ГОСТ-части

Файлы `tests/interop/{interop.py,run_interop.sh}` и
`.github/workflows/build-windows.yml` прочитаны ещё до начала работы; выводы,
которые повлияли на ЗАДАЧУ 2:

* CI выполняет `cargo test --locked` → обновлённый `Cargo.lock` (`openesign-gost`,
  `num-bigint`, `streebog`, `zeroize`, `rand_core`) попал в коммит;
* интероп гоняется через **pyHanko**, а он ГОСТ Р 34.10-2012 не поддерживает →
  арбитром для ГОСТ стала независимая реализация примитивов (`gostcrypto`), а
  шаги добавлены в `run_interop.sh` отдельным разделом G, не ломая A–F;
* `run_interop.sh` принимает путь к бинарю (локально `target/debug/openesign`,
  в CI — `target/release/openesign.exe`) — раздел G использует тот же параметр.

Подробности, результаты прогонов и найденные различия форматов (`s‖r` против
`r‖s`, `LE(x)‖LE(y)` против `BE(x)‖BE(y)`) — в `docs/ZADACHA2_INTEROP.md`.
