"""AUTHENTICATION & SESSION MANAGEMENT -- owner: Peter Kenoian (@pken891)

Contract the rest of the app relies on (keep these names/signatures):
    bp                   Flask blueprint with /login (GET, POST) and /logout (POST)
    get_current_user()   -> sqlite3.Row of the logged-in user (id, username, role) or None
    SESSION_COOKIE       name of the cookie holding the session ID
"""
import secrets
import time

from flask import Blueprint, g, make_response, redirect, render_template, request, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_db

bp = Blueprint("auth", __name__)

SESSION_COOKIE = "sid"
IDLE_TIMEOUT_SECONDS = 15 * 60       # 15 minutes
ABSOLUTE_TIMEOUT_SECONDS = 8 * 60 * 60  # 8 hours

GENERIC_LOGIN_ERROR = "Invalid username or password."

# Dummy hash used when a username does not exist so response timing stays
# consistent and attackers cannot enumerate valid usernames via timing.
_DUMMY_PASSWORD_HASH = generate_password_hash("dummy-timing-equalizer-password")


def get_current_user():
    """Return sqlite3.Row (id, username, role) for the authenticated user, or None.

    Enforces server-side session lookup plus idle (15 min) and absolute (8 hr)
    timeouts. Expired sessions are immediately deleted from SQLite.
    """
    if hasattr(g, "_current_user"):
        return g._current_user

    sid = request.cookies.get(SESSION_COOKIE)
    if not sid:
        g._current_user = None
        return None

    db = get_db()
    row = db.execute(
        """
        SELECT u.id, u.username, u.role, s.created_at, s.last_seen
        FROM sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.session_id = ?
        """,
        (sid,),
    ).fetchone()

    if row is None:
        g._current_user = None
        return None

    now = time.time()
    idle_expired = (now - row["last_seen"]) > IDLE_TIMEOUT_SECONDS
    absolute_expired = (now - row["created_at"]) > ABSOLUTE_TIMEOUT_SECONDS

    if idle_expired or absolute_expired:
        db.execute("DELETE FROM sessions WHERE session_id = ?", (sid,))
        db.commit()
        g._current_user = None
        return None

    # Refresh sliding idle timestamp on valid activity
    db.execute(
        "UPDATE sessions SET last_seen = ? WHERE session_id = ?",
        (now, sid),
    )
    db.commit()

    g._current_user = row
    return row


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", error=None)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not username or not password:
        return render_template("login.html", error=GENERIC_LOGIN_ERROR), 401

    db = get_db()
    user = db.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    # Always run password hash check to prevent timing-based user enumeration
    password_hash = user["password_hash"] if user is not None else _DUMMY_PASSWORD_HASH
    password_ok = check_password_hash(password_hash, password)

    if user is None or not password_ok:
        return render_template("login.html", error=GENERIC_LOGIN_ERROR), 401

    # Prevent session fixation: delete any pre-existing session ID presented by the client
    old_sid = request.cookies.get(SESSION_COOKIE)
    if old_sid:
        db.execute("DELETE FROM sessions WHERE session_id = ?", (old_sid,))

    # Generate a brand-new high-entropy (256-bit) server-side session ID
    new_sid = secrets.token_urlsafe(32)
    now = time.time()
    db.execute(
        """
        INSERT INTO sessions (session_id, user_id, created_at, last_seen)
        VALUES (?, ?, ?, ?)
        """,
        (new_sid, user["id"], now, now),
    )
    db.commit()

    # Clear per-request cache so subsequent lookups see the new session
    g.pop("_current_user", None)

    resp = make_response(redirect(url_for("index")))
    resp.set_cookie(
        SESSION_COOKIE,
        new_sid,
        max_age=ABSOLUTE_TIMEOUT_SECONDS,
        httponly=True,
        samesite="Strict",
        secure=request.is_secure,
        path="/",
    )
    return resp


@bp.route("/logout", methods=["POST"])
def logout():
    sid = request.cookies.get(SESSION_COOKIE)
    if sid:
        db = get_db()
        db.execute("DELETE FROM sessions WHERE session_id = ?", (sid,))
        db.commit()

    g.pop("_current_user", None)

    resp = make_response(redirect(url_for("index")))
    resp.delete_cookie(
        SESSION_COOKIE,
        path="/",
        httponly=True,
        samesite="Strict",
        secure=request.is_secure,
    )
    return resp