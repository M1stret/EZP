@echo off
REM ============================================================================
REM  Сборка EZP (Rust) для Windows.
REM    1) CLI  esign.exe           -> dist\esign.exe
REM    2) GUI  ESign (Tauri 2)      -> crates\esign-gui\target\release\esign-gui.exe
REM                                   + установщик в crates\esign-gui\target\release\bundle\
REM  Требуется Rust (https://rustup.rs). tauri-cli ставится автоматически при отсутствии.
REM ============================================================================
setlocal
cd /d "%~dp0"

where cargo >nul 2>nul || (
  echo [ОШИБКА] Не найден cargo. Установите Rust: https://rustup.rs
  exit /b 1
)

echo === [1/3] CLI + библиотеки (release) ===
cargo build --release || exit /b 1

echo === [2/3] GUI (Tauri 2) ===
cargo tauri --version >nul 2>nul || (
  echo Устанавливаю tauri-cli...
  cargo install tauri-cli --version "^2" --locked || exit /b 1
)
pushd crates\esign-gui
cargo tauri build || (popd & exit /b 1)
popd

echo === [3/3] dist ===
if not exist dist mkdir dist
copy /y target\release\esign.exe dist\esign.exe >nul
copy /y crates\esign-gui\target\release\esign-gui.exe dist\ESign.exe >nul
echo.
echo Готово:
echo   dist\esign.exe          - консольная утилита
echo   dist\ESign.exe          - графическое приложение
echo   crates\esign-gui\target\release\bundle\nsis\*.exe - установщик
endlocal
