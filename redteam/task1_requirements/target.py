"""Helpers for talking to the target app (Team Megaspeed's SecureNotes).

Every request is sent with an explicit Cookie header (no cookie jar), so each
test states exactly which session ID it presents. Every request/response pair
is appended to evidence/http_log.txt for the report.
"""
import os
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlparse

import requests

HERE = Path(__file__).resolve().parent
APP_DIR = Path(os.getenv("TARGET_DIR", HERE.parents[1]))   # repo root holding app.py
DB_PATH = APP_DIR / "app.db"
BASE = os.getenv("TARGET_URL", "http://127.0.0.1:8000")
EVIDENCE = Path(os.getenv("EVIDENCE_DIR", HERE / "evidence"))
HTTP_LOG = EVIDENCE / "http_log.txt"

# Pre-seeded accounts and note IDs from the target's seed.py
USERS = {"user1": "User1Pass!", "user2": "User2Pass!", "admin": "AdminPass!"}
USER_IDS = {"user1": 1, "user2": 2, "admin": 3}
NOTES = {  # id: (owner, title, body)
    1: ("user1", "user1 grocery list", "eggs, milk, coffee"),
    2: ("user1", "user1 secret", "user1's private note - user2 must never see this"),
    3: ("user2", "user2 todo", "finish CS456 project"),
    4: ("user2", "user2 secret", "user2's private note - user1 must never see this"),
    5: ("admin", "admin memo", "quarterly audit notes"),
}

IDLE_TIMEOUT = 15 * 60
ABSOLUTE_TIMEOUT = 8 * 60 * 60


# ---------------------------------------------------------------- logging
def log(text):
    with HTTP_LOG.open("a", encoding="utf-8") as f:
        f.write(text + "\n")


def _log_exchange(r):
    req = r.request
    lines = [f"> {req.method} {urlparse(req.url).path}"]
    if req.headers.get("Cookie"):
        lines.append(f"> Cookie: {req.headers['Cookie']}")
    if req.body:
        body = req.body if isinstance(req.body, str) else req.body.decode()
        body = re.sub(r"(password=)[^&]*", r"\1***", body)
        lines.append(f"> Body: {body}")
    lines.append(f"< {r.status_code} {r.reason}")
    for name in ("Location", "Cache-Control"):
        if name in r.headers:
            lines.append(f"< {name}: {r.headers[name]}")
    for sc in set_cookies(r):
        lines.append(f"< Set-Cookie: {sc}")
    log("\n".join(lines) + "\n")


# ---------------------------------------------------------------- HTTP
def send(method, path, sid=None, data=None):
    """One request, no redirects followed, presenting exactly `sid` (or no cookie)."""
    headers = {"Cookie": f"sid={sid}"} if sid is not None else {}
    r = requests.request(method, BASE + path, headers=headers, data=data,
                         allow_redirects=False, timeout=10)
    _log_exchange(r)
    return r


def set_cookies(r):
    """All raw Set-Cookie header values of a response."""
    return r.raw.headers.getlist("Set-Cookie")


def sid_from(r):
    for sc in set_cookies(r):
        m = re.match(r"sid=([^;]*)", sc)
        if m:
            return m.group(1)
    return None


def login(user, sid=None):
    """Log in as a seeded user (optionally while presenting `sid`). Returns (new_sid, response)."""
    r = send("POST", "/login", sid=sid, data={"username": user, "password": USERS[user]})
    assert r.status_code == 302, f"login as {user} failed: HTTP {r.status_code}"
    new_sid = sid_from(r)
    assert new_sid, "login did not set a sid cookie"
    return new_sid, r


def is_login_redirect(r):
    return r.status_code == 302 and urlparse(r.headers.get("Location", "")).path == "/login"


# ---------------------------------------------------------------- database (gray-box)
@contextmanager
def db():
    """Short-lived connection to the target's SQLite file; commits and closes on exit."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def session_row(sid):
    with db() as conn:
        return conn.execute("SELECT * FROM sessions WHERE session_id = ?", (sid,)).fetchone()


def delete_session_row(sid):
    with db() as conn:
        conn.execute("DELETE FROM sessions WHERE session_id = ?", (sid,))


def set_session_times(sid, created_at=None, last_seen=None):
    with db() as conn:
        if created_at is not None:
            conn.execute("UPDATE sessions SET created_at = ? WHERE session_id = ?", (created_at, sid))
        if last_seen is not None:
            conn.execute("UPDATE sessions SET last_seen = ? WHERE session_id = ?", (last_seen, sid))


def note_row(note_id):
    with db() as conn:
        return conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()


def note_count():
    with db() as conn:
        return conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
