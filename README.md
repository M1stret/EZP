# EZP на Rust

Полная переписка EZP на чистый Rust — без Python, PyInstaller и гибридных модулей.
Те же данные, те же форматы, тот же штамп, новый интерфейс (Tauri 2).
Предыдущая Python-версия — в истории этого репозитория (коммит `69f7196`, ветка `main` до переписки).

```
crates/
  esign-core/   ключ, сертификат, PKCS#12, CMS (.sig), конфиг, журнал (SQLite + хеш-цепочка), секрет в памяти
  esign-pdf/    подпись и проверка PDF (PAdES B-B … B-LTA, TSA, LTV), сканер активного содержимого, штамп с кириллицей и QR
  esign-cli/    консольная утилита `esign` — те же команды и коды возврата, что у Python-скриптов
  esign-gui/    графическое приложение (Tauri 2, HTML/CSS/JS без сборщиков) — Windows .exe
docs/          процедура ключа (KEY_LIFECYCLE.md), доверия (TRUST.md), PKCS#11 и SmartScreen
tests/interop/  проверка совместимости с Python-версией (pyHanko ↔ Rust)
```

## Интерфейс

Стиль GNOME / libadwaita: плоские карточки, нейтральная палитра, один акцент, переключатели вместо флажков, тёмная тема по системной настройке.

![Подписание](docs/screenshots/sign-light.png)
![Расположение штампа мышью](docs/screenshots/place-stamp-light.png)

## Скачанные готовые файлы

Готовые сборки для Windows (без установки Rust) — в разделе **Releases**:
<https://github.com/M1stret/EZP/releases/latest>

| Файл | Что это |
|---|---|
| `ESign-setup-windows-x64.exe` | установщик графического приложения — для большинства пользователей |
| `ESign-windows-x64.exe` | то же приложение одним файлом, без установки (нужен WebView2: в Windows 11 уже есть) |
| `ESign-portable-windows-x64.zip` | портативная версия: распаковал куда угодно (хоть на флешку) и работай — всё, включая ключ и журнал, лежит в подпапке `data\` рядом с программой; внутри GUI и CLI |
| `esign-cli-windows-x64.exe` | консольная утилита `esign` для командной строки и скриптов |
| `checksums.txt` | SHA-256 всех файлов (проверка целостности скачанного) |

**Проверка целостности релиза** (рекомендуется):

```powershell
# Windows (PowerShell), в папке со скачанными файлами:
(Get-FileHash ESign-setup-windows-x64.exe -Algorithm SHA256).Hash.ToLower()
# сравните с строкой в checksums.txt
```

```bash
# Linux/macOS/Git Bash:
sha256sum -c checksums.txt
```

Файлы не подписаны кодовой подписью, поэтому SmartScreen покажет предупреждение — «Подробнее → Выполнить в любом случае».
Что с этим можно сделать и почему так происходит — [docs/SMARTSCREEN.md](docs/SMARTSCREEN.md).

Самые свежие сборки из ветки `main` — вкладка **Actions** → последний успешный запуск *Build Windows .exe* → **Artifacts**
(`esign-cli-windows-x64`, `ESign-windows-x64`, `ESign-portable-windows-x64`). Новый Release создаётся автоматически при публикации тега вида `v*`:
`git tag v0.1.1 && git push origin v0.1.1`.

## Быстрый старт (Windows)

Нужны [Rust stable](https://rustup.rs) (1.88+) и WebView2 (в Windows 11 уже есть; иначе Tauri скачает bootstrapper при установке).

Всё сразу (CLI + GUI + установщик):

```powershell
git clone https://github.com/M1stret/EZP.git
cd EZP
.\build.bat          # в PowerShell нужен префикс .\ ; в cmd — просто build.bat
```

Результат: `dist\esign.exe` (консоль), `dist\ESign.exe` (окно),
`crates\esign-gui\target\release\bundle\nsis\*.exe` (установщик).

По шагам:

```bat
cargo build --release                 :: esign-core + esign-pdf + esign-cli → target\release\esign.exe
cd crates\esign-gui
cargo tauri build                     :: установщик (NSIS/MSI) + target\release\esign-gui.exe
cargo tauri dev                       :: режим разработчика с горячей перезагрузкой интерфейса
```

`cargo tauri` — это `cargo install tauri-cli --version "^2"`.

CLI:

```text
esign generate                        создать ключ и сертификат (старый архивируется)
esign sign док.pdf [подпись.pdf] [--invisible] [--allow-active]
esign batch папка [--invisible] [--allow-active]
esign batch-files папка                произвольные файлы → папка/signed/<имя>.sig
esign sign-file документ.docx         → документ.docx.sig
esign verify док.pdf [--report отчёт.pdf]   # .pdf → PDF-отчёт с кириллицей, иначе текст
esign verify-file документ.docx документ.docx.sig
esign journal [--csv журнал.csv]
esign cert-info
esign doctor [--json]                 диагностика: каталог, сертификат, доверие, шрифт, журнал, TSA, PKCS#11
esign update-check [--json]           проверить обновления на GitHub Releases
esign token-info --token <модуль> [--slot N] [--login] [--json]   токен PKCS#11: слоты, ключи, сертификаты
```

Подписание ключом на токене (PKCS#11) — PDF и `.sig`; закрытый ключ не покидает токен:

```text
esign sign док.pdf --token /путь/к/libsofthsm2.so --key-label ezp-e2e-rsa
esign sign-file док.docx --token /путь/к/eTPKCS11.dll --key-label МойКлюч [--slot 0]
```

PIN берётся из `ESIGN_TOKEN_PIN` или интерактивно (в аргументы не передаётся).
Поддерживаются RSA (PKCS#1 v1.5, SHA-256/384) и ECDSA (P-256/P-384); ГОСТ нет.
Полная инструкция: [docs/pkcs11.md](docs/pkcs11.md) — включая раздел
«Доверие к токенному сертификату (развёртывание)» для раздачи на рабочие машины.

Пароль: `ESIGN_KEY_PASSWORD`, stdin (одной строкой) или интерактивный ввод без эха.
Каталог данных: `%APPDATA%\ESign` (Windows), `~/.esign` (Linux/macOS) или переменная `ESIGN_DATA_DIR`.

**Подпись в один ход**: Ctrl+Enter на страницах «Подписание» и «Проверка» запускает
основное действие (подписать / проверить).

**«Тестовый ключ» без пароля**: если ключ ещё не создан, на странице «Подписание»
показывается подсказка с кнопкой «Создать тестовый ключ» — ключ без пароля, готовый
сразу, чтобы попробовать подпись. Для реальных документов зайдите в «Сертификат»,
укажите свои данные и создайте настоящий самоподписанный сертификат (старый
архивируется, старые подписи продолжают проверяться).

Коды возврата CLI: `0` — успех, `1` — ошибка, `2` — проверка не пройдена,
`3` — нет пароля, `4` — неверный пароль, `5` — активное содержимое (как в Python).

## Любой файл, не только PDF

`esign sign-file документ.docx` / кнопка «Любой файл → .sig» в приложении —
отсоединённая подпись **любого файла**: документ Word/Excel, картинка, архив, программа.
Приложение не проверяет расширение — подписывается содержимое, рядом создаётся
`имяфайла.sig` (CMS/PKCS#7 detached). Проверка: `esign verify-file документ.docx документ.docx.sig`.

## Просмотрщики и «подпись недействительна»

Если FineReader, Acrobat, браузер или LibreOffice говорят
«подпись недействительна» / «неизвестный издатель» — подпись в порядке,
просто просмотрщик не знает ваш самоподписанный сертификат. Решение (на Windows):
**Настройки → Доверие и просмотрщики → «Установить в доверенные (Windows)»**
(кнопка вызывает `certutil -addstore -f Root cert.pem` через UAC), либо вручную —
двойной щелчок по `cert.pem` → «Установить» → «Доверенные корневые центры сертификации».
Для Acrobat, LibreOffice, Linux и macOS — отдельные инструкции: [docs/TRUST.md](docs/TRUST.md).

## Совместимость с Python-версией

| Что | Формат | Статус |
|---|---|---|
| `config.json` | тот же JSON, те же ключи и значения по умолчанию | читается и пишется обеими версиями |
| `cert/cert.pfx` | PKCS#12, PBES2 + AES-256-CBC, HMAC-SHA256, 400 000 итераций | Rust читает файлы Python и наоборот |
| `cert/cert.pem`, `trust/*.pem` | PEM X.509 | общий |
| `audit.db` | SQLite, та же схема, та же формула `row_hash` (SHA-256 цепочка от GENESIS) | общая; старые БД без цепочки дозаполняются |
| `revoked_fingerprints.txt` | по отпечатку на строку | общий |
| `.sig` | CMS/PKCS#7 detached, NoAttributes (RSA-PKCS1v15 SHA-256 по данным) | взаимная проверка |
| токены PKCS#11 | RSA-2048+, ECDSA P-256/P-384, `CKM_SHA256_RSA_PKCS` / `CKM_ECDSA` | подписание PDF/`.sig` ключом, не покидающим токен |
| PDF (PAdES) | pyHanko ↔ pdf_signer | взаимная проверка (`tests/interop/run_interop.sh`) |

Проверка интероперабельности (нужны Python с `pyhanko` и `cryptography`):

```bash
cargo build -p esign-cli
tests/interop/run_interop.sh                 # Linux/macOS
```

Включая «иностранные» фикстуры: свежеподписанный pyHanko PDF с SHA-1 и с RSASSA-PSS (шаги D1/D2).
В CI тот же скрипт выполняется на Windows runner (шаг «Interop Rust ↔ Python» в `.github/workflows/build-windows.yml`).

## Штамп

По умолчанию — точная копия штампа Python-версии: заголовок, ФИО, дата/время UTC,
«Сертификат (SHA-256):» и отпечаток двумя строками по 8 групп, «Самоподписанный сертификат»;
QR-код слева, если задан `verify_url`; цвет текста и рамки — `stamp_color`; поля 9/5/5/5 pt, рамка 1 pt.
Штамп рисуется в PNG средствами `esign-pdf::stamp` (ab_glyph + qrcode) и вставляется
в appearance подписи одной картинкой — потому что pdf_signer кодирует текст в WinAnsi
(кириллица превратилась бы в «?») и не умеет цвет.

Часть данных в штампе настраивается (**Настройки → Штамп → Какие данные писать**):
должность, организация, подразделение, e-mail, город и регион, «Срок действия»,
номер сертификата, дополнительный текст (до 3 строк). Высоту штамп подбирает сам под
текст (`stamp_auto_height`); страницу можно назначить первой, последней или любой (`stamp_page`:
0 — первая, -1 — последняя, N — страница N).

**Логотип организации**: любой PNG — цветной или чёрно-белый — рисуется силуэтом
в цвет текста штампа (`stamp_color`), единым фирменным знаком. Высота логотипа —
`stamp_logo_height` (pt), путь — `stamp_logo_path`.

**Расположение мышью**: **Настройки → Штамп → «Расположить на странице мышью…»** —
страница (по реальным пропорциям, если выбран PDF) и штамп в натуральную величину;
перетаскивание мышью, изменение размера за уголок. X/Y/Ширина/Высота в config.json
обновляются сами. PDF не обязателен — без него показывается A4.
Предпросмотр в настройках — настоящий отрендеренный штамп, а не схема.

Новые ключи (`stamp_extra`, `stamp_logo_path`, `stamp_logo_height`, `stamp_page`,
`stamp_auto_height`, `stamp_show_*`) Python-версия просто игнорирует — config.json общий.

## Отличия от Python-версии

* Нет Python, PyInstaller, `esign_secrets_rs` (его логика — `mlock`/`VirtualLock` + zeroize — перенесена в `esign-core::secret`).
* TSA: проверка подписей с меткой времени выполняется, LTV/DSS вкладываются при `embed_validation_info`; PAdES-LTA — при `pades_lta` (нужен `tsa_url`).
* DocMDP «без изменений» (P1) для первой подписи — применяется: подпись становится сертифицирующей, любые изменения документа после неё недопустимы. Настройка: `docmdp_no_changes` (включена по умолчанию).
* PKCS#11 (v0.4.0): можно подписывать ключом на токене/HSM (`--token`, `--key-label`, `--slot`); сам токен выполняет `C_Sign`, публичная часть читается с него. ГОСТ-механизмы не поддерживаются; проверено на SoftHSM2.
* Отчёт о проверке — `esign verify док.pdf --report отчёт.pdf`: полноценный PDF-отчёт с кириллицей (рендер в канву + растровая страница, открывается в любом просмотрщике). `--report отчёт.txt` даст текстовую версию.

## Ограничения текущей версии

* Проверка иностранных подписей: SHA-256/384/512, унаследованный SHA-1 (только проверка!), RSA PKCS#1 v1.5 и RSASSA-PSS, ECDSA P-256/P-384, Ed25519, signer id issuer+serial и subjectKeyIdentifier. Чужие PDF с DSS/OCSP/CRL проверяются с учётом встроенных данных; ECDSA P-521, DSA и RSA-MD5 не поддерживаются.
* Зашифрованные PDF не поддерживаются (как и в pdf_signer).
* GUI-крейт собирается отдельно (`crates/esign-gui`), потому что на Linux ему нужен webkit2gtk; на Windows — просто `cargo tauri build`.

## Безопасность

* Пароль живёт только в памяти процесса: `mlock`/`VirtualLock`, зануление при удалении, 15-минутный TTL в GUI, блокировка после 3 ошибок (30 с → 10 мин).
* Приватный ключ на диске — только внутри `cert.pfx` (PBES2/AES-256, 400k итераций); при подписании с токена (PKCS#11) ключ диска не касается вообще.
* PIN токена — только через `ESIGN_TOKEN_PIN` или интерактивный ввод без эха; не в аргументах, `config.json` и журнале; живёт в памяти (`mlock`) и зануляется.
* Журнал — append-only SQLite с SHA-256 хеш-цепочкой; `esign journal` проверяет целостность.
* Перед подписанием PDF сканируется на активное содержимое (JavaScript, Launch, AA, RichMedia, EmbeddedFiles, OpenAction, URI).
* Сканирование PDF и CMS-разбор — только чтение; никакой сети, кроме обращений к `tsa_url` при подписании с меткой времени.
