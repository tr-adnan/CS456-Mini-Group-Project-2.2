@echo off
REM One-command setup for Windows:  setup.bat
cd /d "%~dp0"

if not exist .venv (
    py -3 -m venv .venv 2>nul || python -m venv .venv
)
call .venv\Scripts\activate.bat
python -m pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt
python seed.py
echo Starting server at http://localhost:8000  (Ctrl+C to stop)
python app.py
