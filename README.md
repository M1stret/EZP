```
 ██████╗  ██████╗  ███████╗ ███╗   ██╗ ███████╗ ███████╗ ██╗  ██████╗  ███╗   ██╗
██╔═══██╗ ██╔══██╗ ██╔════╝ ████╗  ██║ ██╔════╝ ██╔════╝ ██║ ██╔════╝  ████╗  ██║
██║   ██║ ██████╔╝ █████╗   ██╔██╗ ██║ █████╗   ███████╗ ██║ ██║  ███╗ ██╔██╗ ██║
██║   ██║ ██╔═══╝  ██╔══╝   ██║╚██╗██║ ██╔══╝   ╚════██║ ██║ ██║   ██║ ██║╚██╗██║
╚██████╔╝ ██║      ███████╗ ██║ ╚████║ ███████╗ ███████║ ██║ ╚██████╔╝ ██║ ╚████║
 ╚═════╝  ╚═╝      ╚══════╝ ╚═╝  ╚═══╝ ╚══════╝ ╚══════╝ ╚═╝  ╚═════╝  ╚═╝  ╚═══╝
```

# OpenESign

Личная электронная подпись: PDF и любые файлы, ГОСТ Р 34.10-2012 и RSA/ECDSA.

OpenESign — программа для личной электронной подписи: подпись PDF-документов (в том
числе с штампом и QR-кодом) и любых других файлов, проверка подписей, журнал
подписей.

Проект написан на Rust. Интерфейс — обычное окно на Windows (Tauri 2),
плюс консольная утилита `openesign`.

**Что нового:** начиная с v0.1.3 ГОСТ-подписи проверяются эталонной реализацией
(OpenSSL + `gost-engine`) — то есть их принимают и CryptoPro-совместимые стеки.
Подробности: [docs/OTCHET_ITOGO.md](docs/OTCHET_ITOGO.md).

## Из чего состоит проект

```
crates/
  openesign-gost/  ГОСТ Р 34.10-2012 (256 и 512 бит) и Стрибог-256/512, чистый Rust
  openesign-core/  ключ, сертификат, ГОСТ-профиль PKIX и CMS, конфиг, журнал (SQLite)
  openesign-pdf/   подпись и проверка PDF, штамп с кириллицей и QR-кодом
  openesign-cli/   консольная утилита `openesign`
  openesign-gui/   окно приложения (Tauri 2) — собирается отдельно
third_party/
  pdf_signer/   подпись/проверка PDF (vendored, с локальными патчами — PATCHES.md)
tests/interop/  стенд интеропа Rust ↔ Python (pyHanko, gostcrypto)
docs/           отчёты и инструкции
```

## Скачать готовую программу

Готовые сборки — в разделе Releases:
<https://github.com/M1stret/OpenESign/releases/latest>

| Файл | Что это |
|---|---|
| `OpenESign-portable-windows-x64.zip` | портативная версия: распакуйте куда угодно (хоть на флешку) и запустите `OPENESIGN.exe`; настройки, ключи и журнал программа хранит в подпапке `data\` рядом с собой (маркер — `portable.txt`) |
| `checksums.txt` | SHA-256 архива — чтобы проверить, что файл скачался целым |

Установка не нужна, установщика нет. Для окна приложения нужен Microsoft Edge
WebView2 Runtime (в Windows 11 он уже есть; в Windows 10 поставьте
WebView2 Evergreen с сайта Microsoft). Внутри архива: `OPENESIGN.exe` (окно),
`OPENESIGN-cli.exe` (консоль), `portable.txt`, `README_PORTABLE.txt`.

Проверить архив после скачивания:

```powershell
# Windows, в папке со скачанным файлом:
(Get-FileHash OpenESign-portable-windows-x64.zip -Algorithm SHA256).Hash.ToLower()
# сравните с checksums.txt
```

```bash
# Linux / macOS / Git Bash:
sha256sum -c checksums.txt
```

Файлы не подписаны коммерческой кодовой подписью, поэтому Windows может показать
синее окно SmartScreen — «Подробнее → Выполнить в любом случае». Почему так и что
делать — [docs/SMARTSCREEN.md](docs/SMARTSCREEN.md).

Свежие сборки из ветки `main` лежат в разделе **Actions** (последний успешный
запуск *Build Windows .exe* → **Artifacts**). Новый Release создаётся
автоматически, когда публикуется тег вида `v*`.

## Собрать самому

Нужен [Rust](https://rustup.rs) (стабильный, 1.88+).

На Windows проще всего запустить `build.bat` в корне репозитория — он соберёт
и консольную утилиту, и окно:

```powershell
git clone https://github.com/M1stret/OpenESign.git
cd OpenESign
.\build.bat
```

Результат будет в `dist\` (`OPENESIGN-cli.exe` и `OPENESIGN.exe`).

Если хочется по шагам:

```bat
cargo build --release                 :: консольная утилита → target\release\openesign.exe
cd crates\openesign-gui
cargo tauri build                     :: окно → target\release\openesign-gui.exe (установщика нет)
cargo tauri dev                       :: режим разработчика
```

`cargo tauri` — это `cargo install tauri-cli --version "^2"`.
GUI-крейт собирается отдельно: на Linux ему нужен webkit2gtk, на Windows — ничего
сверх обычного.

## ГОСТ Р 34.10-2012: что поддерживается

| Что | Состояние |
|---|---|
| ГОСТ Р 34.10-2012-**256**, `paramSetA` | **есть**: ключи, сертификат (RFC 9215), CMS/PKCS#7, подпись PDF (PAdES B-B), проверка |
| Стрибог-256 | есть (хэш и `messageDigest` в CMS) |
| ГОСТ Р 34.10-2012-**512**, Стрибог-512 | **примитивы**: подпись/проверка и ключи в `crates/openesign-gost`; PKIX/CMS/CLI для 512 пока нет |
| Подпись ГОСТ-ключом **на токене** (PKCS#11) | **есть**: ГОСТ 2012-256 через механизм ТК 26 (токен хэширует сам); подпись перед вставкой в документ проверяется по сертификату |
| Совместимость с CryptoPro-стеками | есть: подпись проверяется OpenSSL + `gost-engine` в CI |

```text
openesign generate --algo gost2012-256              # gost_key.der (PKCS#8) + gost_cert.der + cert.pem
openesign sign док.pdf --algo gost2012-256          # ГОСТ-подпись PDF
openesign sign-file документ.docx --algo gost2012-256   # → документ.docx.sig (ГОСТ CMS)
openesign verify док_signed.pdf                     # проверка (алгоритм определяется по подписи)
```

ГОСТ-ключ — **УНЭП-класс**: программный ключ в файле `gost_key.der`, без пароля
(защищён правами доступа каталога), реализация не constant-time и не
сертифицирована ФСБ. Для УКЭП нужен сертифицированный носитель — это осознанное
ограничение, а не недоделка.

## Как выглядит

Схематичные макеты интерфейса — **не скриншоты**: окно Tauri в этой среде не
запустить, поэтому показана раскладка экранов, а данные вымышлены. Настоящие
скриншоты заменят их, когда будут сняты на Windows.

| Главное окно: подпись PDF | Конструктор штампа |
|---|---|
| ![Главное окно](docs/screenshots/main-window.svg) | ![Конструктор штампа](docs/screenshots/stamp-designer.svg) |

## Что умеет консольная утилита

```text
openesign generate [--algo rsa|gost2012-256]     создать ключ и сертификат
openesign sign док.pdf [подпись.pdf] [--invisible] [--allow-active] [--algo auto|gost2012-256]
openesign batch папка                            подписать все PDF в папке
openesign batch-files папка                      подписать любые файлы (получатся .sig рядом)
openesign sign-file документ.docx [--algo ...]    → документ.docx.sig
openesign verify док.pdf [--report отчёт.pdf]     PDF- или текстовый отчёт о проверке
openesign verify-file документ.docx документ.docx.sig
openesign journal [--csv журнал.csv]             показать журнал / выгрузить CSV
openesign cert-info                              сведения о сертификате
openesign doctor [--json]                        диагностика установки
openesign update-check [--json]                  проверить, есть ли новая версия
openesign token-info --token <модуль> [--slot N] [--login] [--json]
```

Подпись с токена (PKCS#11): ключ не покидает токен, PIN вводится отдельно:

```text
openesign sign док.pdf --token /путь/к/eTPKCS11.dll --key-label МойКлюч [--slot 0]
```

PIN берётся из переменной `OPENESIGN_TOKEN_PIN` или запрашивается интерактивно
(в аргументы командной строки не передаётся). Поддерживаются RSA, ECDSA
(P-256/P-384) и ГОСТ Р 34.10-2012-256 (механизмы ТК 26). Подробности:
[docs/pkcs11.md](docs/pkcs11.md).

ГОСТ-ключ на токене: `openesign sign-file документ.docx --algo gost2012-256 \
--token /путь/к/rtpkcs11ecp.so --key-label МойГОСТ`. Модуль обязан рекламировать
`CKM_GOSTR3410_WITH_GOSTR3411_2012_256`; если он умеет только «сырой»
`CKM_GOSTR3410` (подпись готового хэш-кода), подпись не выполняется — с явной
ошибкой, а не тихой подменой режима.

Пароль на ключ: переменная `OPENESIGN_KEY_PASSWORD`, stdin или интерактивный ввод без эха.
Каталог данных: `%APPDATA%\OpenESign` (Windows), `~/.openesign` (Linux/macOS);
существующий каталог прежнего имени (`%APPDATA%\ESign`, `~/.esign`) подхватывается
автоматически. Переменная `OPENESIGN_DATA_DIR` (или старая `ESIGN_DATA_DIR`)
переопределяет всё, в том числе портативный режим.

Коды возврата: `0` — успех, `1` — ошибка, `2` — проверка не пройдена,
`3` — нет пароля, `4` — неверный пароль, `5` — активное содержимое в PDF.

## Что умеет окно приложения

* Подпись PDF одной кнопкой; есть пакетная подпись папки.
* «Любой файл → .sig»: подпись любого файла, не только PDF.
* Штамп на подпись: настраиваются цвет, логотип, какие данные писать,
  положение — мышью прямо на отрендеренной странице документа; высота подбирается сама.
* Сертификат: создание самоподписанного сертификата, установка в доверенные, экспорт.
* Проверка PDF и отдельных файлов; отчёт о проверке сохраняется в PDF.
* Журнал подписей (локальный SQLite) с хеш-цепочкой — показывает, что и когда подписывалось.
* Токен (PKCS#11): подпись PDF/файлов ключом на токене, PIN запрашивается при подписи.

## Форматы данных

Файлы старых установок продолжают работать:

| Что | Формат |
|---|---|
| `config.json` | обычные настройки в JSON (`common_name`, `organization`, `unit`, `country`, `region`, `city`, `valid_days`, `stamp_*`, …) |
| `cert/cert.pfx` | ключ + сертификат в PKCS#12 (AES-256, 400 000 итераций) |
| `cert/gost_key.der`, `cert/gost_cert.der` | ГОСТ: ключ в PKCS#8 (скаляр LE), сертификат в DER. С паролем ключ хранится как `EncryptedPrivateKeyInfo` (PBES2/PBKDF2-SHA256/AES-256, 400 000 итераций), без пароля — открытым |
| `cert/cert.pem`, `trust/*.pem` | сертификаты в PEM (корни доверия) |
| `audit.db` | локальный SQLite-журнал с SHA-256 цепочкой |
| `.sig` | отсоединённая подпись CMS/PKCS#7 (RSA/ECDSA или ГОСТ) |

В ГОСТ-сертификат из `config.json` попадают `C, ST, L, O, OU, CN` — те же поля,
что и в RSA-режиме (`C` — две латинские буквы, PrintableString по RFC 5280).

## Если просмотрщик говорит «подпись недействительна»

Это нормально для самоподписанного сертификата: подпись хорошая, просто
просмотрщик (Acrobat, FineReader, браузер, LibreOffice) не знает ваш сертификат.
Решение на Windows: **Настройки → Доверие и просмотрщики → «Установить в доверенные (Windows)»**
(кнопка вызывает `certutil -addstore -f Root cert.pem` через UAC), либо вручную —
двойной щелчок по `cert.pem` → «Установить» → «Доверенные корневые центры сертификации».
Для других программ и платформ: [docs/TRUST.md](docs/TRUST.md).

**ГОСТ и чужие программы.** ГОСТ-подпись понимают только ГОСТ-стеки (КриптоПро,
`openssl` с `gost-engine`, браузеры с поддержкой ГОСТ). Acrobat и LibreOffice
ГОСТ не проверяют вообще — это не признак испорченной подписи.

## Как это проверяется

| Проверка | Где | Что доказывает |
|---|---|---|
| `cargo test` по крейтам | локально и CI | KAT RFC 6986 (Стрибог-256/512), RFC 7091 §7 (подпись), RFC 9215 D.2 (ключ), roundtrip-тесты |
| Интероп Rust ↔ Python | CI (Windows и Linux) | нашу подпись проверяет `pyHanko`/`cryptography` (RSA, ECDSA) и `gostcrypto` (ГОСТ); обратное направление — Python подписывает, Rust проверяет |
| Третий арбитр: OpenSSL + `gost-engine` | CI (Linux) | эталонная ГОСТ-реализация разбирает наш сертификат, сверяет Стрибог-256 и проверяет подпись сертификата, `.sig` и PDF |
| `cargo fmt --check`, `cargo clippy -D warnings` | CI (Linux) | стиль и статический анализ |

Три независимых workflow: `Build Windows .exe` (сборка, тесты, интероп, артефакты
и релиз по тегу), `ГОСТ-интероп (Linux, третий арбитр)`, `Линт (fmt + clippy)`.

Воспроизвести ГОСТ-часть локально:

```bash
cargo test -p openesign-gost                                      # примитивы
cargo test -p openesign-core --lib gost::                       # PKIX/CMS
cargo test -p openesign-pdf --test gost_pdf                     # подпись PDF ГОСТ-ключом
OPENESIGN_INTEROP_ONLY=gost bash tests/interop/run_interop.sh target/release/openesign
# 512-битные примитивы против gostcrypto:
cargo run -p openesign-gost --example interop512 -- streebog $(printf 'gost-512 interop check' | xxd -p)
```

## Ограничения

* Зашифрованные PDF не поддерживаются.
* Проверка иностранных подписей включает SHA-256/384/512, унаследованный SHA-1
  (только проверка!), RSA PKCS#1 v1.5 и RSASSA-PSS, ECDSA P-256/P-384, Ed25519.
  ECDSA P-521, DSA и RSA-MD5 не поддерживаются.
* ГОСТ: только 256-битный набор `paramSetA` в сертификатах, CMS и PDF; 512 бит —
  примитивы (подпись/проверка) без PKIX/CMS. На токене ГОСТ-подпись работает
  для 256 бит (отсоединённая CMS `.sig`); подпись PDF ГОСТ-ключом с токена пока
  не включена, 512-битные ГОСТ-ключи на токене только распознаются. ГОСТ-путь
  PKCS#11 проверен на мок-модуле и **не проверялся на реальном носителе** —
  Рутокена и JaCarta в среде разработки нет. Окно приложения (GUI) пока умеет
  только RSA/ECDSA — ГОСТ-подпись есть лишь в консольной утилите. Уровень PAdES
  для ГОСТ — B-B (без метки времени и LTA).
* Доверие строится на вашем же сертификате (`cert/cert.pem` + `trust/*.pem`),
  проверка цепочки до внешнего УЦ, CRL/OCSP для ГОСТ не реализованы.

## Безопасность

* Пароль живёт только в памяти процесса (`mlock`/`VirtualLock`), зануляется при выходе;
  в GUI есть 15-минутный тайм-аут и блокировка после ошибок ввода.
* Ключ на диске — `cert.pfx` (RSA/ECDSA) или `gost_key.der` (ГОСТ); оба могут
  быть зашифрованы паролем. ГОСТ-ключ пишется как `EncryptedPrivateKeyInfo`
  (PBES2, как у `cert.pfx`) и в любом случае с правами 0600 на Unix.
  При подписи с токена ключ не касается диска.
* PIN токена не пишется в аргументы, конфиг и журнал; хранится только в памяти.
* Журнал — локальный SQLite с хеш-цепочкой; `openesign journal` проверяет её целостность.
* Перед подписанием PDF сканируется на активное содержимое (JavaScript, Launch, AA,
  RichMedia, EmbeddedFiles, OpenAction, URI) — предупреждение не даст подписать
  документ «вслепую».
* Никакой сети, кроме обращения к `tsa_url`, если вы включили метку времени.

## Лицензия

MIT **или** Apache-2.0 — на выбор, как принято в Rust-экосистеме:
[LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).

Сторонний код в `third_party/pdf_signer` сохраняет свои лицензии — см.
`third_party/pdf_signer/PATCHES.md` и заголовки файлов.

## Документация

* [docs/OTCHET_ITOGO.md](docs/OTCHET_ITOGO.md) — итоговый отчёт: ГОСТ Р 34.10-2012 и интероп Rust ↔ Python (конвенции байтов, чем проверено, ограничения)
* [docs/ZADACHA1_GOST.md](docs/ZADACHA1_GOST.md) — как сделан ГОСТ: примитивы, PKIX/CMS, ветки в `pdf_signer`, CLI
* [docs/ZADACHA2_INTEROP.md](docs/ZADACHA2_INTEROP.md) — интероп-стенд и третий арбитр (OpenSSL + `gost-engine`): что он вскрыл и как исправлено
* [docs/KEY_LIFECYCLE.md](docs/KEY_LIFECYCLE.md) — как создать, сменить и отозвать ключ
* [docs/TRUST.md](docs/TRUST.md) — как добавить сертификат в доверенные
* [docs/pkcs11.md](docs/pkcs11.md) — подпись с токена (PKCS#11)
* [docs/SMARTSCREEN.md](docs/SMARTSCREEN.md) — почему предупреждение SmartScreen и что делать
* [CHANGELOG.md](CHANGELOG.md) — что менялось от версии к версии
