"""Run every breaker test and save its output to evidence/<test>.txt.

Usage (from audit/breakers/):
    pip install -r requirements.txt
    python -m playwright install chromium
    python run_all.py

Reset the target first for clean results: stop TAroT's app.py, delete their notes.db, restart it.
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = [
    "test1_stored_xss.py",
    "test2_bruteforce_and_enum.py",
    "test3_sql_injection.py",
    "test4_malformed_input.py",
    "test5_session_lifecycle.py",
]

os.makedirs(os.path.join(HERE, "evidence"), exist_ok=True)
for t in TESTS:
    out = subprocess.run([sys.executable, t], cwd=HERE, capture_output=True, text=True)
    text = out.stdout + (("\n[stderr]\n" + out.stderr) if out.returncode else "")
    path = os.path.join(HERE, "evidence", t.replace(".py", ".txt"))
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    last = [l for l in text.splitlines() if l.startswith("VERDICT")]
    print(f"{t:<34} {last[0] if last else 'ERROR - see ' + path}")
