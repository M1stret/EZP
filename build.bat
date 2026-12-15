@echo off
chcp 65001 >nul
setlocal
title OpenESign — сборка

REM ============================================================================
REM  Сборка OpenESign (Rust) для Windows.  Запуск в PowerShell:  .\build.bat   (в cmd: build.bat)
REM
REM    1) CLI  openesign.exe        -> dist\OPENESIGN-cli.exe
REM    2) GUI  OpenESign (Tauri 2)  -> dist\OPENESIGN.exe (только бинарь; установщика нет —
REM                                   распространение в виде портативного zip, как в Release)
REM
REM  Требования: Rust (https://rustup.rs) и, для него, компилятор C++ из
REM  Visual Studio Build Tools. Если Rust нет — скрипт ставит его через winget
REM  (в профиль пользователя, без прав администратора).
REM ============================================================================
cd /d "%~dp0"

where cargo >nul 2>nul
if not errorlevel 1 goto have_cargo

echo.
echo Rust не найден. Устанавливаю через winget (в профиль пользователя)...
where winget >nul 2>nul
if errorlevel 1 goto rust_manual
winget install --id Rustlang.Rustup -e --accept-source-agreements --accept-package-agreements
if errorlevel 1 goto rust_manual
set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
where cargo >nul 2>nul
if errorlevel 1 goto rust_restart
echo Rust установлен.
echo.

:have_cargo
echo === [1/3] Версия Rust ===
rustc --version
cargo --version
echo.

echo === [2/3] CLI + библиотеки (release) ===
echo Первая сборка занимает 5-15 минут (компилируются зависимости)...
cargo build --release
if errorlevel 1 goto build_failed
echo.

echo === [3/3] GUI (Tauri 2) ===
cargo tauri --version >nul 2>nul
if not errorlevel 1 goto tauri_ok
echo Устанавливаю tauri-cli (один раз, 5-10 минут)...
cargo install tauri-cli --version "^2" --locked
if errorlevel 1 goto tauri_cli_failed
:tauri_ok
pushd crates\openesign-gui
cargo tauri build
if errorlevel 1 (popd & goto gui_failed)
popd

if not exist dist mkdir dist
copy /y target\release\openesign.exe dist\OPENESIGN-cli.exe >nul
copy /y crates\openesign-gui\target\release\openesign-gui.exe dist\OPENESIGN.exe >nul
echo.
echo ============================================================
echo  Готово:
echo    dist\OPENESIGN-cli.exe   - консольная утилита
echo    dist\OPENESIGN.exe       - графическое приложение
echo    бандл/установщик не собирается (портативная версия)
echo ============================================================
pause
exit /b 0

:build_failed
echo.
echo ------------------------------------------------------------
echo  Сборка CLI не удалась (см. сообщения выше).
echo  Если там есть "link.exe", "linker" или "mspdb" — не хватает
echo  компилятора C++ (Visual Studio Build Tools). Для него нужны
echo  права администратора.
echo ------------------------------------------------------------
choice /c yn /n /m "Установить Visual Studio Build Tools сейчас? [y/n]: "
if errorlevel 2 goto fail_quiet
winget install --id Microsoft.VisualStudio.2022.BuildTools -e --accept-source-agreements --accept-package-agreements --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
echo.
echo Установка запущена. После её завершения закройте и снова откройте
echo терминал и запустите .\build.bat ещё раз.
pause
exit /b 1

:tauri_cli_failed
echo Не удалось установить tauri-cli. Проверьте сеть и выполните вручную:
echo   cargo install tauri-cli --version "^2" --locked
pause
exit /b 1

:gui_failed
echo.
echo Сборка GUI не удалась (см. сообщения выше). CLI уже собран: target\release\openesign.exe
pause
exit /b 1

:rust_manual
echo.
echo Не получилось установить Rust автоматически.
echo Установите его вручную: https://rustup.rs  -^>  скачайте rustup-init.exe,
echo запустите, нажмите Enter (по умолчанию). Установщик также поставит
echo Visual Studio Build Tools (нужны права администратора).
echo Затем откройте НОВЫЙ терминал и снова запустите .\build.bat
pause
exit /b 1

:rust_restart
echo Rust установлен, но текущий терминал его ещё не видит.
echo Закройте терминал, откройте новый и снова запустите .\build.bat
pause
exit /b 1

:fail_quiet
pause
exit /b 1
