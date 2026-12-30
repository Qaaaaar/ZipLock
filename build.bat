@echo off
chcp 65001 >nul
python -m pip install -r requirements.txt
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name ZipLock ziplock.py
echo Built: dist\ZipLock.exe
