@echo off
rem Запуск приложения двойным кликом (без чёрного окна консоли)
cd /d "%~dp0"
start "" pythonw esign_app.py
