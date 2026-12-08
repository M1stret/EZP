@echo off
setlocal
cd /d "%~dp0"
echo ============================================================
echo   (ОПЦИОНАЛЬНО) Сборка Rust-модуля esign_secrets
echo   Сейф для пароля в ОЗУ: заблокированные страницы + автозануление.
echo.
echo   Требуется Rust (https://rustup.rs) и Visual Studio Build Tools
echo   с рабочей нагрузкой "C++" (для компоновщика link.exe).
echo   Без этого модуля программа работает ПОЛНОСТЬЮ, просто без
echo   аппаратной защиты пароля в ОЗУ.
echo ============================================================
where cargo >nul 2>nul || (echo ОШИБКА: cargo не найден. Установите: https://rustup.rs & exit /b 1)

python -m pip install --upgrade maturin || exit /b 1
pushd esign_secrets_rs
python -m maturin build --release || (popd & exit /b 1)
popd
for %%f in (esign_secrets_rs\target\wheels\*.whl) do (
    python -m pip install --force-reinstall "%%f" || exit /b 1
)
echo.
echo Готово. Теперь запустите build.bat — esign.spec сам подхватит модуль
echo (в логе сборки будет строка "[spec] esign_secrets найден").
endlocal
