@echo off
cd /d "%~dp0"
if not exist data mkdir data
.venv\Scripts\python.exe archive.py >> data\archive.log 2>&1
