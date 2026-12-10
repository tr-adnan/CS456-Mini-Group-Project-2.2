"""Task 1: requirement verification against Team Megaspeed's SecureNotes.

Each test is named after the requirement it checks (R1-R8 in the target's
docs/specifications.pdf, page 3). Requirement text is quoted in each section.

Method: black-box HTTP requests (requests library, redirects never followed,
session cookie sent explicitly) plus gray-box reads and edits of the target's
SQLite file (app.db) where a requirement concerns server-side state or time.

Run:  python -m pytest redteam/task1_requirements -v -rA
"""
import base64
import html
import os
import re
import secrets
import time

import pytest

import target
from target import NOTES, USER_IDS, is_login_redirect, login, send


def text(r):
    """Response body with HTML entities decoded (the app escapes apostrophes)."""
    return html.unescape(r.text)


def _decode_sid(sid):
    return base64.urlsafe_b64decode(sid + "=" * (-len(sid) % 4))


# =============================================================================
# R1  "The system shall generate every session ID with a cryptographically
#      secure random generator, with at least 256 bits of entropy."
# =============================================================================
def test_R1_session_ids_are_256_bits_and_unique():
    sids = [login("user1")[0] for _ in range(20)]
    target.log(f"Collected session IDs:\n" + "\n".join(sids) + "\n")

    for sid in sids:
        assert re.fullmatch(r"[A-Za-z0-9_-]{43}", sid), f"unexpected sid format: {sid}"
        assert len(_decode_sid(sid)) == 32, "sid does not decode to 32 bytes (256 bits)"

    assert len(set(sids)) == len(sids), "duplicate session IDs issued"

    # Sanity check only (not a proof of randomness): about half of all bits should be 1.
    raw = b"".join(_decode_sid(s) for s in sids)
    ones = sum(bin(byte).count("1") for byte in raw)
    ratio = ones / (len(raw) * 8)
    target.log(f"Bit balance over {len(raw) * 8} bits: {ratio:.3f} ones\n")
    assert 0.45 < ratio < 0.55


# =============================================================================
# R2  "The system shall store all session state server-side; the cookie shall
#      contain only the session ID, and every request to a protected route
#      shall be validated against the sessions table."
# =============================================================================
def test_R2_cookie_contains_only_an_opaque_session_id():
    sid, r = login("user1")
    cookie_names = [sc.split("=", 1)[0] for sc in target.set_cookies(r)]
    assert cookie_names == ["sid"], f"login set unexpected cookies: {cookie_names}"

    decoded = _decode_sid(sid)
    for leak in (b"user1", b"user", b"admin", b"role"):
        assert leak not in decoded, f"cookie value contains {leak!r}"

    row = target.session_row(sid)
    assert row is not None and row["user_id"] == USER_IDS["user1"], "no matching server-side row"


def test_R2_deleting_the_server_row_revokes_the_cookie_immediately():
    sid, _ = login("user1")
    assert send("GET", "/notes", sid).status_code == 200       # positive control

    target.delete_session_row(sid)                             # server-side revocation only
    r = send("GET", "/notes", sid)                             # same, untouched cookie
    assert is_login_redirect(r), "cookie still accepted after its sessions row was deleted"


@pytest.mark.parametrize("label, make_sid", [
    ("forged random 256-bit id", lambda valid: secrets.token_urlsafe(32)),
    ("valid id with last char changed", lambda valid: valid[:-1] + ("A" if valid[-1] != "A" else "B")),
    ("empty value", lambda valid: ""),
    ("SQL meta-characters", lambda valid: "' OR '1'='1"),
])
def test_R2_unknown_or_tampered_ids_are_rejected(label, make_sid):
    valid, _ = login("user1")
    r = send("GET", "/notes", make_sid(valid))
    assert is_login_redirect(r), f"{label} was accepted"


# =============================================================================
# R3  "On every successful login, the system shall delete any existing session
#      for that browser and issue a new session ID."
# =============================================================================
def test_R3_attacker_chosen_id_is_not_kept_on_login():
    planted = "attacker-chosen-session-id-0123456789abcdef"
    new_sid, _ = login("user1", sid=planted)
    assert new_sid != planted, "server kept the attacker's planted session ID"
    assert target.session_row(planted) is None
    assert is_login_redirect(send("GET", "/notes", planted))


def test_R3_session_fixation_with_attackers_valid_session():
    # Attacker gets a real, valid session ID by logging in as themselves...
    attacker_sid, _ = login("user2")
    # ...and plants it in the victim's browser. Victim logs in as user1 carrying it.
    victim_sid, _ = login("user1", sid=attacker_sid)

    assert victim_sid != attacker_sid, "victim was given the attacker's session ID"
    assert target.session_row(attacker_sid) is None, "planted session row was not deleted"

    # Attacker replays the planted ID: must not see the victim's notes (or any notes).
    r = send("GET", "/notes", attacker_sid)
    assert is_login_redirect(r)
    assert NOTES[2][2] not in text(r)

    # Victim's new session works (positive control).
    r = send("GET", "/notes", victim_sid)
    assert r.status_code == 200 and NOTES[2][1] in text(r)


def test_R3_logging_in_again_rotates_the_id():
    first, _ = login("user1")
    second, _ = login("user1", sid=first)
    assert second != first
    assert target.session_row(first) is None
    assert is_login_redirect(send("GET", "/notes", first))


# =============================================================================
# R4  "On logout, the system shall delete the session record server-side; any
#      later request with that session ID shall be redirected to /login or
#      receive HTTP 401."
# =============================================================================
@pytest.mark.parametrize("user", ["user1", "admin"])
def test_R4_logged_out_session_id_cannot_be_replayed(user):
    sid, _ = login(user)
    own_note = next(i for i, n in NOTES.items() if n[0] == user)
    protected = ["/notes", f"/notes/{own_note}"] + (["/admin"] if user == "admin" else [])

    for path in protected:                                    # positive control: works before logout
        assert send("GET", path, sid).status_code == 200, path

    r = send("POST", "/logout", sid)
    assert r.status_code == 302
    clear = [sc for sc in target.set_cookies(r) if sc.startswith("sid=")]
    assert clear and ("Max-Age=0" in clear[0] or "1970" in clear[0]), "logout did not clear the cookie"
    assert target.session_row(sid) is None, "session row still present after logout"

    for path in protected:                                    # attacker replays the copied cookie
        r = send("GET", path, sid)
        assert is_login_redirect(r) or r.status_code == 401, f"{path} -> {r.status_code}"
        assert NOTES[own_note][2] not in text(r), f"{path} disclosed note content"


# =============================================================================
# R5  "The system shall expire a session after 15 minutes of inactivity or
#      8 hours after creation, whichever comes first."
#
# Gray-box: instead of waiting, we move the session's timestamps back in the
# target's sessions table. A real-time 15-minute run is available with RUN_SLOW=1.
# =============================================================================
def test_R5_idle_session_past_15_minutes_is_rejected_and_deleted():
    sid, _ = login("user1")
    target.set_session_times(sid, last_seen=time.time() - (target.IDLE_TIMEOUT + 5))
    r = send("GET", "/notes", sid)
    assert is_login_redirect(r), "session idle for 15 min + 5 s was still accepted"
    assert target.session_row(sid) is None, "expired session row was not deleted"


def test_R5_session_just_inside_idle_window_still_works_and_slides():
    sid, _ = login("user1")
    before = time.time() - (target.IDLE_TIMEOUT - 60)
    target.set_session_times(sid, last_seen=before)
    assert send("GET", "/notes", sid).status_code == 200      # boundary control: 14 min idle is fine
    assert target.session_row(sid)["last_seen"] > before + 60, "last_seen was not refreshed"


def test_R5_absolute_timeout_applies_even_to_an_active_session():
    sid, _ = login("user1")
    now = time.time()
    target.set_session_times(sid, created_at=now - (target.ABSOLUTE_TIMEOUT + 5), last_seen=now)
    r = send("GET", "/notes", sid)
    assert is_login_redirect(r), "session older than 8 h was still accepted"
    assert target.session_row(sid) is None


def test_R5_session_just_inside_absolute_window_still_works():
    sid, _ = login("user1")
    now = time.time()
    target.set_session_times(sid, created_at=now - (target.ABSOLUTE_TIMEOUT - 60), last_seen=now)
    assert send("GET", "/notes", sid).status_code == 200


@pytest.mark.skipif(os.getenv("RUN_SLOW") != "1", reason="real-time idle test; set RUN_SLOW=1 (takes ~15.5 min)")
def test_R5_idle_timeout_in_real_time():
    sid, _ = login("user1")
    assert send("GET", "/notes", sid).status_code == 200
    time.sleep(target.IDLE_TIMEOUT + 15)
    assert is_login_redirect(send("GET", "/notes", sid))


# =============================================================================
# R6  "The session cookie shall be set with the HttpOnly and SameSite Strict
#      attributes."
# =============================================================================
@pytest.mark.parametrize("user", ["user1", "admin"])
def test_R6_session_cookie_is_httponly_and_samesite_strict(user):
    _, r = login(user)
    sc = next(c for c in target.set_cookies(r) if c.startswith("sid="))
    attrs = [a.strip().lower() for a in sc.split(";")[1:]]
    target.log(f"Parsed cookie attributes: {attrs}\n")
    assert "httponly" in attrs, "HttpOnly missing"
    assert "samesite=strict" in attrs, "SameSite=Strict missing"


# =============================================================================
# R7  "A standard user shall only be able to view or delete notes they own;
#      any other note request shall return HTTP 403 or 404."
# =============================================================================
def test_R7_note_list_shows_only_own_notes():
    sid, _ = login("user1")
    r = send("GET", "/notes", sid)
    assert r.status_code == 200
    assert NOTES[1][1] in text(r) and NOTES[2][1] in text(r)      # own notes present
    for nid in (3, 4, 5):
        assert NOTES[nid][1] not in text(r), f"note {nid} ({NOTES[nid][0]}) listed for user1"


def test_R7_owner_can_view_own_note():                         # positive control
    sid, _ = login("user1")
    r = send("GET", "/notes/2", sid)
    assert r.status_code == 200 and NOTES[2][2] in text(r)


@pytest.mark.parametrize("note_id", [3, 4, 5])
def test_R7_cannot_view_another_users_note(note_id):
    sid, _ = login("user1")
    r = send("GET", f"/notes/{note_id}", sid)
    assert r.status_code in (403, 404), f"HTTP {r.status_code}"
    assert NOTES[note_id][2] not in text(r), "note body disclosed"


@pytest.mark.parametrize("note_id", [3, 4, 5])
def test_R7_cannot_delete_another_users_note(note_id):
    sid, _ = login("user1")
    before = dict(target.note_row(note_id))
    r = send("POST", f"/notes/{note_id}/delete", sid)
    assert r.status_code in (403, 404), f"HTTP {r.status_code}"
    after = target.note_row(note_id)
    assert after is not None and dict(after) == before, "note was deleted or changed"


def test_R7_foreign_and_nonexistent_ids_look_identical():
    sid, _ = login("user1")
    foreign = send("GET", "/notes/4", sid)
    missing = send("GET", "/notes/999999", sid)
    assert foreign.status_code == missing.status_code, "response reveals that note 4 exists"


def test_R7_client_supplied_owner_id_is_ignored():
    sid, _ = login("user1")
    title = f"r7-owner-spoof-{secrets.token_hex(4)}"
    r = send("POST", "/notes", sid, data={"title": title, "body": "x", "owner_id": USER_IDS["user2"]})
    assert r.status_code == 302
    with target.db() as conn:
        row = conn.execute("SELECT owner_id FROM notes WHERE title = ?", (title,)).fetchone()
    assert row["owner_id"] == USER_IDS["user1"], "note was created under another user's account"


# =============================================================================
# R8  "Unauthenticated requests to protected routes shall be redirected to
#      /login, and non-admin requests to admin routes shall return HTTP 403."
# =============================================================================
@pytest.mark.parametrize("method, path, data", [
    ("GET", "/notes", None),
    ("POST", "/notes", {"title": "anon", "body": "anon"}),
    ("GET", "/notes/1", None),
    ("POST", "/notes/1/delete", None),
    ("GET", "/admin", None),
    ("POST", "/admin/notes/1/delete", None),
])
def test_R8_anonymous_requests_redirect_to_login(method, path, data):
    count = target.note_count()
    r = send(method, path, sid=None, data=data)
    assert is_login_redirect(r), f"{method} {path} -> HTTP {r.status_code}"
    assert target.note_count() == count, "anonymous request changed the notes table"
    assert NOTES[1][2] not in text(r)


@pytest.mark.parametrize("user", ["user1", "user2"])
def test_R8_standard_user_gets_403_on_admin_routes(user):
    sid, _ = login(user)
    r = send("GET", "/admin", sid)
    assert r.status_code == 403, f"GET /admin -> HTTP {r.status_code}"
    assert "admin memo" not in text(r)

    victim_note = 5                                            # admin's note
    r = send("POST", f"/admin/notes/{victim_note}/delete", sid)
    assert r.status_code == 403, f"POST admin delete -> HTTP {r.status_code}"
    assert target.note_row(victim_note) is not None, "note was deleted by a non-admin"


def test_R8_admin_positive_control():
    sid, _ = login("admin")
    r = send("GET", "/admin", sid)
    assert r.status_code == 200
    assert all(n[1] in text(r) for n in NOTES.values()), "admin page missing notes"
