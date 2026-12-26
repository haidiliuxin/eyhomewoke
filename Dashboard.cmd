@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" main.py --dashboard
) else (
  if exist ".deps\PySide6" set "PYTHONPATH=%~dp0.deps;%~dp0.sigma-deps"
  python main.py --dashboard
)
if errorlevel 1 pause
