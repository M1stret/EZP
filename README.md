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
docs/          план миграции (MIGRATION_PLAN.md) и процедура ключа (KEY_LIFECYCLE.md)
tests/interop/  проверка совместимости с Python-версией (pyHanko ↔ Rust)
```

## Интерфейс

Стиль GNOME / libadwaita: плоские карточки, нейтральная палитра, один акцент, переключатели вместо флажков, тёмная тема по системной настройке.

![Подписание](docs/screenshots/sign-light.png)

## Скачанные готовые файлы

Готовые сборки для Windows (без установки Rust) — в разделе **Releases**:
<https://github.com/M1stret/EZP/releases/latest>

| Файл | Что это |
|---|---|
| `ESign-setup-windows-x64.exe` | установщик графического приложения — для большинства пользователей |
| `ESign-windows-x64.exe` | то же приложение одним файлом, без установки (нужен WebView2: в Windows 11 уже есть) |
| `esign-cli-windows-x64.exe` | консольная утилита `esign` для командной строки и скриптов |

Файлы не подписаны кодовой подписью, поэтому SmartScreen покажет предупреждение — «Подробнее → Выполнить в любом случае».

Самые свежие сборки из ветки `main` — вкладка **Actions** → последний успешный запуск *Build Windows .exe* → **Artifacts**
(`esign-cli-windows-x64`, `ESign-windows-x64`). Новый Release создаётся автоматически при публикации тега вида `v*`:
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
esign sign-file документ.docx         → документ.docx.sig
esign verify док.pdf [--report отчёт.txt]
esign verify-file документ.docx документ.docx.sig
esign journal [--csv журнал.csv]
esign cert-info
esign doctor                          диагностика: каталог, сертификат, доверие, шрифт, журнал, TSA
```

Пароль: `ESIGN_KEY_PASSWORD`, stdin (одной строкой) или интерактивный ввод без эха.
Каталог данных: `%APPDATA%\ESign` (Windows), `~/.esign` (Linux/macOS) или переменная `ESIGN_DATA_DIR`.

Коды возврата CLI: `0` — успех, `1` — ошибка, `2` — проверка не пройдена,
`3` — нет пароля, `4` — неверный пароль, `5` — активное содержимое (как в Python).

## Совместимость с Python-версией

| Что | Формат | Статус |
|---|---|---|
| `config.json` | тот же JSON, те же ключи и значения по умолчанию | читается и пишется обеими версиями |
| `cert/cert.pfx` | PKCS#12, PBES2 + AES-256-CBC, HMAC-SHA256, 400 000 итераций | Rust читает файлы Python и наоборот |
| `cert/cert.pem`, `trust/*.pem` | PEM X.509 | общий |
| `audit.db` | SQLite, та же схема, та же формула `row_hash` (SHA-256 цепочка от GENESIS) | общая; старые БД без цепочки дозаполняются |
| `revoked_fingerprints.txt` | по отпечатку на строку | общий |
| `.sig` | CMS/PKCS#7 detached, NoAttributes (RSA-PKCS1v15 SHA-256 по данным) | взаимная проверка |
| PDF (PAdES) | pyHanko ↔ pdf_signer | взаимная проверка (`tests/interop/run_interop.sh`) |

Проверка интероперабельности (нужны Python с `pyhanko` и `cryptography`):

```bash
cargo build -p esign-cli
tests/interop/run_interop.sh                 # Linux/macOS
```

## Штамп

Точная копия штампа Python-версии: заголовок, ФИО, дата/время UTC, «Сертификат (SHA-256):»
и отпечаток двумя строками по 8 групп, «Самоподписанный сертификат»; QR-код слева, если задан
`verify_url`; цвет текста и рамки — `stamp_color`; поля 9/5/5/5 pt, рамка 1 pt.
Штамп рисуется в PNG средствами `esign-pdf::stamp` (ab_glyph + qrcode) и вставляется
в appearance подписи одной картинкой — потому что pdf_signer кодирует текст в WinAnsi
(кириллица превратилась бы в «?») и не умеет цвет.

## Отличия от Python-версии

* Нет Python, PyInstaller, `esign_secrets_rs` (его логика — `mlock`/`VirtualLock` + zeroize — перенесена в `esign-core::secret`).
* TSA: проверка подписей с меткой времени выполняется, LTV/DSS вкладываются при `embed_validation_info`; PAdES-LTA — при `pades_lta` (нужен `tsa_url`).
* DocMDP NO_CHANGES для первой подписи: pdf_signer 0.3 не умеет сертифицирующие подписи — поле `docmdp_no_changes` сохраняется в конфиге, но пока не применяется (см. «Ограничения»).
* Отчёт о проверке — текстовый файл (`--report`); PDF-отчёт с кириллицей появится позже.

## Ограничения текущей версии

* pdf_signer 0.3 — молодой крейт: проверка чужих PDF с DSS/OCSP/CRL зависит от его развития; для собственных подписей и подписей Python-версии всё работает.
* Зашифрованные PDF не поддерживаются (как и в pdf_signer).
* GUI-крейт собирается отдельно (`crates/esign-gui`), потому что на Linux ему нужен webkit2gtk; на Windows — просто `cargo tauri build`.

## Безопасность

* Пароль живёт только в памяти процесса: `mlock`/`VirtualLock`, зануление при удалении, 15-минутный TTL в GUI, блокировка после 3 ошибок (30 с → 10 мин).
* Приватный ключ на диске — только внутри `cert.pfx` (PBES2/AES-256, 400k итераций).
* Журнал — append-only SQLite с SHA-256 хеш-цепочкой; `esign journal` проверяет целостность.
* Перед подписанием PDF сканируется на активное содержимое (JavaScript, Launch, AA, RichMedia, EmbeddedFiles, OpenAction, URI).
* Сканирование PDF и CMS-разбор — только чтение; никакой сети, кроме обращений к `tsa_url` при подписании с меткой времени.
