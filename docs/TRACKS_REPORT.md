# Отчёт по трекам 1–5 (0.3.x)

Короткая сводка «что сделано / чем подтверждено / что осталось». Все ссылки —
на файлы репозитория, все проверки — из CI и локальных прогонов.

## Трек 1. Безопасность и криптографическая корректность

| Пункт | Сделано | Подтверждение |
|---|---|---|
| Модель угроз и политика | `SECURITY.md`: активы, кого/от кого защищаем, таблица «вектор → мера → проверка», что **не** проверено, порядок сообщения об уязвимости | документ; политика упомянута в README |
| Constant-time | модуль `openesign_core::ct` на `subtle`; сравнение цепочки журнала без раннего выхода; места помечены `[CT]` | тест `ct::tests`, `cargo deny`/clippy, §4.2 в `SECURITY.md` |
| Constant-time: чего нет | `dudect`-замеров нет; модульная арифметика `num-bigint` не constant-time — сказано прямо | issue #8, `SECURITY.md` §4.5 |
| Фаззинг | `fuzz/` (cargo-fuzz): `der_cert`, `der_key`, `der_cms`, `pdf_doc`; короткий прогон в CI | job «Фаззинг парсеров» зелёный (4 таргета по 1500 прогонов) + локальный прогон 300 прогонов |
| Property-тесты | `crates/*/tests/properties.rs`: подпись/проверка 256 и 512, порча байта, round-trip PKCS#8/SPKI, CMS, «мусор не паникует» | 7 тестов зелёные в CI (job «Сборка под три платформы») |

## Трек 2. CI/CD

| Пункт | Сделано |
|---|---|
| fmt / clippy / тесты | `lint.yml` (без изменений по смыслу, Actions закреплены по SHA) |
| Аудит зависимостей | `deny.toml` + job `cargo-deny`: advisories / bans / licenses / sources — **все ok**. По дороге закрыты 4 реальные уязвимости (см. CHANGELOG) |
| Три платформы | `cross-platform.yml`: Ubuntu / Windows / macOS — check, тесты, property-тесты, сборка CLI |
| Пиннинг Actions по SHA | все сторонние Actions закреплены; исключение — `dtolnay/rust-toolchain` (имя ref выбирает toolchain) |
| Miri | job есть; ограничен быстрыми путями, причина и границы записаны в `SECURITY.md` §4.5 |

## Трек 3. Документация и сообщество

* `CONTRIBUTING.md` — кому и чем помогать, окружение (Linux/Windows/GUI/фаззинг/мок
  носителя), стандарты кода (русские комментарии, «непроверенное — помечать»,
  `[CT]`, фаззинг для новых парсеров, property-тест для новых операций), процесс PR.
* Шаблоны: `bug_report.yml` (версия, ОС, версия Rust, шаги, коды возврата, «не
  прикладывайте ключи/пароли/PIN»), `feature_request.yml`, `config.yml`
  (ссылка на приватный канал для уязвимостей), `PULL_REQUEST_TEMPLATE.md`
  (чек-лист тестов, документации, отсутствия секретов и CT-пометок).

## Трек 4. Распространение и доверие к сборкам

* Релиз автоматический: тег `v*` → сборка, тесты, интероп, zip, `checksums.txt`, GitHub Release.
* `checksums.txt` теперь содержит SHA-256 не только zip, но и `.exe` (исходного и CLI).
* Проверено на релизе `v0.3.0`: скачанный zip совпал с `checksums.txt` (`83a2530c…`).
* Подпись Windows-кода: шаг в workflow готов, **сертификата нет**; варианты и
  порядок действий (SignPath Foundation / Azure Trusted Signing / OV/EV) —
  `docs/RELEASE.md` §2, плюс `docs/SMARTSCREEN.md`.
* Воспроизводимость: фиксированный toolchain, `--locked`, `--remap-path-prefix`,
  честное объяснение, почему бит-в-бит её нет (`docs/RELEASE.md` §3).

## Трек 5. Продуктовая зрелость

* ГОСТ-512: в README таблица «что есть» (ключи/сертификат/CMS/CLI) и список
  ограничений (PDF и токен для 512 — нет); план — issue #1, #2.
* Кроссплатформенный GUI: пункт в `docs/ROADMAP.md` + issue #5 с планом
  (трейты `PlatformStorage/PlatformInfo/PlatformPaths`, `cargo check` GUI на Linux).
* Наблюдаемость CLI: глобальные `--json` и `--verbose`, стабильные коды возврата,
  `docs/CLI.md` с примерами для скриптов.

## Открытые задачи в трекере

[#1](https://github.com/M1stret/OpenESign/issues/1) 512 в PDF ·
[#2](https://github.com/M1stret/OpenESign/issues/2) живой носитель ·
[#3](https://github.com/M1stret/OpenESign/issues/3) подпись Windows ·
[#4](https://github.com/M1stret/OpenESign/issues/4) GPL-крейт ·
[#5](https://github.com/M1stret/OpenESign/issues/5) GUI на Linux/macOS ·
[#6](https://github.com/M1stret/OpenESign/issues/6) TSA/LTV ·
[#7](https://github.com/M1stret/OpenESign/issues/7) CRL/OCSP ·
[#8](https://github.com/M1stret/OpenESign/issues/8) dudect/CT.
