@echo off
chcp 65001 >nul
python -m pip install -r requirements.txt || exit /b 1
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name ZipLock ziplock.py || exit /b 1
echo Built: dist\ZipLock.exe
