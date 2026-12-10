#!/usr/bin/env bash
# One-command setup for macOS / Linux:  ./setup.sh
set -e
cd "$(dirname "$0")"

PY=python3
command -v $PY >/dev/null 2>&1 || PY=python

if [ ! -d .venv ]; then
  $PY -m venv .venv
fi
. .venv/bin/activate
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt
python seed.py
echo "Starting server at http://localhost:8000  (Ctrl+C to stop)"
python app.py
