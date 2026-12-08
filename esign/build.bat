@echo off
setlocal
cd /d "%~dp0"
echo ============================================================
echo   Сборка ESign (Личная электронная подпись) в .exe
echo   Нужен Python 3.10+ (галочка "Add Python to PATH" при установке)
echo ============================================================
where python >nul 2>nul || (echo ОШИБКА: python не найден в PATH & exit /b 1)

python -m pip install --upgrade pip || exit /b 1
python -m pip install -r requirements.txt pyinstaller || exit /b 1

if "%ESIGN_CONSOLE%"=="1" (echo [i] Сборка с консолью) else (echo [i] Сборка GUI)
python -m PyInstaller esign.spec --noconfirm --clean || exit /b 1

echo.
echo ============================================================
echo   Готово: dist\esign\esign.exe
echo   Переносите ВСЮ папку dist\esign на рабочий компьютер.
echo   Первый запуск создаст профиль %%APPDATA%%\ESign.
echo   Самопроверка из cmd: esign.exe --smoke  (код 0 = всё ок)
echo ============================================================
endlocal
