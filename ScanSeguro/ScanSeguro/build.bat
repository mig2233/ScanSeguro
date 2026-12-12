@echo off
cd /d "%~dp0"
python -m pip install -r requirements.txt pyinstaller -q
python -m PyInstaller --onefile --windowed --name ScanSeguro main.py
echo.
echo Executavel criado em: dist\ScanSeguro.exe
pause
