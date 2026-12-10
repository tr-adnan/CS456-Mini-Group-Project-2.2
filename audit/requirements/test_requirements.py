import base64
import requests

BASE_URL = "http://localhost:8000"


def login(session: requests.Session, username: str, password: str):
    return session.post(
        f"{BASE_URL}/login",
        json={"username": username, "password": password},
    )


def test_req1_session_token_entropy():
    """Req 1: Session token has >= 256 bits (32 bytes) of cryptographic entropy."""
    s = requests.Session()
    r1 = login(s, "user1", "User1Pass!2026")
    assert r1.status_code == 200
    sid1 = s.cookies.get("sid")
    assert sid1 is not None

    # Decode base64url token to verify raw byte length (32 bytes = 256 bits)
    padded = sid1 + "=" * (-len(sid1) % 4)
    raw_bytes = base64.urlsafe_b64decode(padded)
    assert len(raw_bytes) >= 32

    # Second login produces a distinct token
    s2 = requests.Session()
    r2 = login(s2, "user1", "User1Pass!2026")
    assert r2.status_code == 200
    assert s2.cookies.get("sid") != sid1


def test_req2_new_session_id_on_login():
    """Req 2: Login mints a new sid distinct from any pre-existing client-supplied cookie."""
    planted_sid = "attacker_fixed_session_id_12345"
    r = requests.post(
        f"{BASE_URL}/login",
        json={"username": "user1", "password": "User1Pass!2026"},
        cookies={"sid": planted_sid},
    )
    assert r.status_code == 200
    new_sid = r.cookies.get("sid")
    assert new_sid is not None
    assert new_sid != planted_sid


def test_req3_invalid_and_missing_tokens_rejected():
    """Req 3: Missing, malformed, or forged tokens return HTTP 401 on protected routes."""
    # Missing cookie
    r_missing = requests.get(f"{BASE_URL}/notes")
    assert r_missing.status_code == 401

    # Forged/malformed cookie
    r_forged = requests.get(f"{BASE_URL}/notes", cookies={"sid": "not-a-real-sid"})
    assert r_forged.status_code == 401


def test_req4_cross_user_note_access_blocked():
    """Req 4: Cross-user GET, PUT, DELETE on /notes/<id> return HTTP 403 with 0 mutations."""
    s1 = requests.Session()
    assert login(s1, "user1", "User1Pass!2026").status_code == 200

    # Note #2 belongs to user2
    assert s1.get(f"{BASE_URL}/notes/2").status_code == 403
    assert s1.put(f"{BASE_URL}/notes/2", json={"title": "Hacked", "body": "Hacked"}).status_code == 403
    assert s1.delete(f"{BASE_URL}/notes/2").status_code == 403

    # Verify user2's note was not mutated
    s2 = requests.Session()
    assert login(s2, "user2", "User2Pass!2026").status_code == 200
    r_check = s2.get(f"{BASE_URL}/notes/2")
    assert r_check.status_code == 200
    assert r_check.json()["title"] == "User2 Note"


def test_req5_admin_stats_access_control():
    """Req 5: /admin/stats returns 401 for anonymous, 403 for user1, 200 for admin."""
    # Anonymous
    r_anon = requests.get(f"{BASE_URL}/admin/stats")
    assert r_anon.status_code == 401
    assert "users" not in r_anon.text

    # Standard user
    s_user = requests.Session()
    assert login(s_user, "user1", "User1Pass!2026").status_code == 200
    r_user = s_user.get(f"{BASE_URL}/admin/stats")
    assert r_user.status_code == 403
    assert "users" not in r_user.text

    # Admin
    s_admin = requests.Session()
    assert login(s_admin, "admin", "AdminPass!2026").status_code == 200
    r_admin = s_admin.get(f"{BASE_URL}/admin/stats")
    assert r_admin.status_code == 200
    assert "users" in r_admin.json() and "notes" in r_admin.json()


def test_req6_logout_revokes_session():
    """Req 6: Logout revokes sid server-side and clears cookie; reusing old sid returns 401."""
    s = requests.Session()
    assert login(s, "user1", "User1Pass!2026").status_code == 200
    old_sid = s.cookies.get("sid")

    # Confirm valid before logout
    assert s.get(f"{BASE_URL}/notes").status_code == 200

    # Logout and verify Max-Age=0 cookie clearing
    r_logout = s.post(f"{BASE_URL}/logout")
    assert r_logout.status_code == 200
    assert "Max-Age=0" in r_logout.headers.get("Set-Cookie", "")

    # Replay the old sid directly
    r_replay = requests.get(f"{BASE_URL}/notes", cookies={"sid": old_sid})
    assert r_replay.status_code == 401