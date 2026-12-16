# Релиз: сборка, подпись, проверка целостности

Документ для мейнтейнера. Пользователю достаточно раздела «Как проверить
скачанное».

## 1. Как выпускается релиз

Всё делает GitHub Actions, руками ничего не собирается:

```bash
git tag -a v0.3.0 -m "OpenESign v0.3.0"   # версия в Cargo.toml уже 0.3.0
git push origin v0.3.0
```

Тег `v*` запускает `.github/workflows/build-windows.yml`, который:

1. собирает CLI и GUI (Tauri 2) на Windows, гоняет тесты и ГОСТ-интероп;
2. собирает `OpenESign-portable-windows-x64.zip` (GUI как `OPENESIGN.exe` + CLI);
3. считает SHA-256 и кладёт `checksums.txt`;
4. создаёт GitHub Release и прикрепляет оба файла.

Проверка после релиза (обязательный шаг, а не формальность):

```bash
gh release view v0.3.0 --json assets -q '.assets[].name'
gh release download v0.3.0 -p checksums.txt
# скачать zip, затем:
sha256sum -c checksums.txt        # на Windows: Get-FileHash
```

## 2. Подпись кода Windows

**Сейчас релизы не подписаны** — Windows покажет «Неизвестный издатель» и
SmartScreen. Это осознанное ограничение (нет сертификата), а не недосмотр.

Что подготовлено: `.github/workflows/build-windows.yml` содержит шаг
«Code-sign release exes (если заданы WINDOWS_CSC_PFX_*)» — он подписывает
`OPENESIGN.exe` и `OPENESIGN-cli.exe`, если в настройках репозитория заданы
секреты `WINDOWS_CSC_PFX_BASE64` и `WINDOWS_CSC_PASSWORD`.

Практические шаги для пользователя (что будет видеть Windows, как набирается
репутация) — в [`SMARTSCREEN.md`](SMARTSCREEN.md).

Варианты получить подпись:

| Вариант | Стоимость | Что нужно |
|---|---|---|
| **SignPath Foundation** (бесплатно для open-source) | 0 | заявка на signpath.org, публичный репозиторий, шаг в CI с их action |
| OV-сертификат (Sectigo/DigiCert/GlobalSign) | ~$200–400/год | юрлицо/ИП, верификация, аппаратный токен; с 2023 ключи обязаны быть на HSM/FIPS-токене или в облаке |
| Azure Trusted Signing | ~$10/мес | аккаунт Azure, верификация организации, подпись через `azure/trusted-signing-action` |
| EV-сертификат | дороже OV | даёт «мгновенную» репутацию в SmartScreen |

Порядок для SignPath (самый доступный путь):

1. заявка на <https://signpath.org/> с ссылкой на репозиторий;
2. после одобрения — проект и signing policy в их консоли;
3. в workflow добавить шаг `signpath/github-action-submit-signing-request`
   (закрепить по SHA), передав `SIGNPATH_API_TOKEN` из секретов;
4. подписывать **после** сборки, но **до** упаковки в zip, иначе хэши в
   `checksums.txt` разойдутся;
5. проверять: `Get-AuthenticodeSignature .\OPENESIGN.exe` → `Status: Valid`.

## 3. Воспроизводимая сборка (насколько это возможно)

Полной бит-в-бит воспроизводимости нет и обещать её нельзя: `aws-lc-sys`
собирает C-код, а Rust-код зависит от версии компилятора. Что **есть**:

* фиксированный toolchain (`dtolnay/rust-toolchain@…` с явной версией) и
  `--locked` — одинаковые версии зависимостей;
* сборка только из тега в CI, не с рабочей машины;
* `checksums.txt` для каждого релиза;
* для локальной сверки — те же команды, что в CI:

```bash
RUSTFLAGS="--remap-path-prefix=$PWD=/build/openesign" \
  cargo build --locked --release -p openesign-cli
sha256sum target/release/openesign
```

Хэш совпадёт только при том же коммите, toolchain, платформе и `RUSTFLAGS`.
Расхождение — не обязательно подмена; **сверять надо `checksums.txt` из
Release**, а воспроизводимость использовать как дополнительный сигнал.

## 4. Как пользователю проверить скачанное

1. Скачать `OpenESign-portable-windows-x64.zip` **и** `checksums.txt` из одного
   релиза.
2. PowerShell:
   ```powershell
   Get-FileHash .\OpenESign-portable-windows-x64.zip -Algorithm SHA256
   ```
   Сравнить с строкой для zip в `checksums.txt`.
3. Если настроена подпись кода:
   ```powershell
   Get-AuthenticodeSignature .\OPENESIGN.exe | Format-List Status, SignerCertificate
   ```
4. Хэш не совпал — **не запускать**, сообщить по `SECURITY.md`.

## 5. Чек-лист релиза

- [ ] версия поднята в `Cargo.toml`, `crates/openesign-gui/Cargo.toml`,
      `tauri.conf.json`, оба `Cargo.lock`;
- [ ] `CHANGELOG.md`: раздел с версией и датой, честный список непроверенного;
- [ ] `cargo fmt`, `cargo clippy -D warnings`, `cargo test --workspace`, `cargo deny check`;
- [ ] ручной сценарий ГОСТ-256 и ГОСТ-512 (generate → sign-file → verify-file);
- [ ] CI зелёный на коммите тега (линт, интероп, фаззинг, Miri, три платформы);
- [ ] после релиза: `checksums.txt` сверен, `SECURITY.md` §8 обновлён, если
      политика менялась.
