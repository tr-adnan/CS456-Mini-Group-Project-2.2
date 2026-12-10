"""AUTHORIZATION & PROTECTED RESOURCES -- owner: Cameron Hugg (@CameronHugg)

Uses auth.get_current_user() to decide who is making the request.
Never trust a user id/role sent by the client - always use the session's user.

Requirements enforced here (see docs/specifications.pdf):
  R7  A standard user can only view or delete notes they own; any other note
      request returns HTTP 404.
        notes()        lists only rows WHERE owner_id = session user's id
        view_note()    compares note.owner_id to get_current_user()["id"]
        delete_note()  same check, and the DELETE itself is scoped by owner_id
  R8  Unauthenticated requests to protected routes are redirected to /login
      (login_required); non-admin requests to admin routes get HTTP 403
      (admin_required).

Routes
  GET  /notes                     list ONLY the current user's notes   (protected op #1)
  POST /notes                     create a note owned by the current user
  GET  /notes/<id>                owner-only view
  POST /notes/<id>/delete         owner-only delete                    (protected op #2)
  GET  /admin                     admin-only: list all users and all notes
  POST /admin/notes/<id>/delete   admin can delete any note
"""
from functools import wraps

from flask import Blueprint, abort, redirect, render_template, request, url_for

from auth import get_current_user
from db import get_db

bp = Blueprint("routes", __name__)

TITLE_MAX_LEN = 200
BODY_MAX_LEN = 5000


# --------------------------------------------------------------------------
# Decorators (R8)
# --------------------------------------------------------------------------
def login_required(view):
    """No valid server-side session -> redirect to /login (R8, and R4 after logout)."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if get_current_user() is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    """Session user's role (from the database, never the client) must be 'admin', else 403.

    Use under @login_required. It also fails closed by itself: no session -> /login.
    """

    @wraps(view)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if user is None:
            return redirect(url_for("auth.login"))
        if user["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


@bp.after_request
def no_store(resp):
    """Private pages must not be cached, so Back after logout on a shared computer
    shows nothing (QAS 1)."""
    resp.headers["Cache-Control"] = "no-store"
    return resp


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _get_own_note_or_404(note_id):
    """Return the note only if the session user owns it (R7).

    "Doesn't exist" and "belongs to someone else" both give 404, so a user
    cannot probe which note IDs exist.
    """
    user = get_current_user()
    note = get_db().execute(
        "SELECT id, owner_id, title, body FROM notes WHERE id = ?",
        (note_id,),
    ).fetchone()
    if note is None or note["owner_id"] != user["id"]:
        abort(404)
    return note


def _own_notes():
    return get_db().execute(
        "SELECT id, title FROM notes WHERE owner_id = ? ORDER BY id",
        (get_current_user()["id"],),
    ).fetchall()


def _validate_note(title, body):
    if not title or not body:
        return "Title and body are both required."
    if len(title) > TITLE_MAX_LEN:
        return f"Title must be at most {TITLE_MAX_LEN} characters."
    if len(body) > BODY_MAX_LEN:
        return f"Body must be at most {BODY_MAX_LEN} characters."
    return None


# --------------------------------------------------------------------------
# Standard-user routes (R7)
# --------------------------------------------------------------------------
@bp.route("/notes", methods=["GET"])
@login_required
def notes():
    """Protected operation #1: list only the current user's notes."""
    return render_template("notes.html", notes=_own_notes(), error=None, form={})


@bp.route("/notes", methods=["POST"])
@login_required
def create_note():
    """Create a note. The owner is always the session user; any owner_id in the form is ignored."""
    title = request.form.get("title", "").strip()
    body = request.form.get("body", "").strip()

    error = _validate_note(title, body)
    if error:
        form = {"title": title, "body": body}
        return render_template("notes.html", notes=_own_notes(), error=error, form=form), 400

    db = get_db()
    db.execute(
        "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
        (get_current_user()["id"], title, body),
    )
    db.commit()
    return redirect(url_for("routes.notes"))


@bp.route("/notes/<int:note_id>", methods=["GET"])
@login_required
def view_note(note_id):
    return render_template("note.html", note=_get_own_note_or_404(note_id))


@bp.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    """Protected operation #2: owner-only delete."""
    note = _get_own_note_or_404(note_id)
    db = get_db()
    # Scoped by owner_id as well, so the DELETE itself can never touch another user's row
    db.execute(
        "DELETE FROM notes WHERE id = ? AND owner_id = ?",
        (note["id"], get_current_user()["id"]),
    )
    db.commit()
    return redirect(url_for("routes.notes"))


# --------------------------------------------------------------------------
# Admin routes (R8)
# --------------------------------------------------------------------------
@bp.route("/admin", methods=["GET"])
@login_required
@admin_required
def admin():
    db = get_db()
    users = db.execute("SELECT id, username, role FROM users ORDER BY id").fetchall()
    all_notes = db.execute(
        """
        SELECT n.id, n.title, n.body, u.username AS owner
        FROM notes n
        JOIN users u ON n.owner_id = u.id
        ORDER BY n.id
        """
    ).fetchall()
    return render_template("admin.html", users=users, notes=all_notes)


@bp.route("/admin/notes/<int:note_id>/delete", methods=["POST"])
@login_required
@admin_required
def admin_delete_note(note_id):
    db = get_db()
    cur = db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    if cur.rowcount == 0:
        abort(404)
    return redirect(url_for("routes.admin"))
