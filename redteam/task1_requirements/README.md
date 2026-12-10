# Task 1: Requirement verification of Team Megaspeed's SecureNotes

**Target:** https://github.com/CameronWIll02/CS456-MP2-Megaspeed, commit `9e0e69bf9bde27b3de541be9304cd9e11c5f8f4c` (main, 2026-12-06).
The app code in this repository's root is a byte-identical copy of that commit.
**Requirements tested:** all 8 (R1–R8) from the target's [`docs/specifications.pdf`](../../docs/specifications.pdf), page 3.

## How to reproduce

From the repository root (Python 3.9+):

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate     macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt requests pytest
python -m pytest redteam/task1_requirements -v -rA
```

The test run resets the target's database with its own `seed.py` and starts `app.py` on `127.0.0.1:8000`, so stop any copy already running.
It then rewrites the files in [`evidence/`](evidence/):

| File | Contents |
|---|---|
| [`pytest_results.txt`](evidence/pytest_results.txt) | Pass/fail of every test case |
| [`http_log.txt`](evidence/http_log.txt) | Every request we sent and the server's response (status, `Location`, `Set-Cookie`), grouped by test |
| [`server_access_log.txt`](evidence/server_access_log.txt) | The target server's own access log for the same run |

To also run the 15-minute real-time idle test, set `RUN_SLOW=1` before running pytest.

## Method

- **Black-box HTTP:** the `requests` library, never following redirects. The session cookie is sent explicitly on each request, so every test states exactly which session ID it presents. A copied cookie is replayed from a fresh client.
- **Gray-box database checks:** we read the target's `app.db` to confirm server-side effects, such as a session row being deleted or a note being unchanged. For R5 we move a session's `last_seen` and `created_at` timestamps back instead of waiting 15 minutes or 8 hours.
- **Positive controls:** each denial test is paired with a request that should succeed. A denial therefore can't come from a broken login or a wrong URL.
- **Test sensitivity check:** we planted one bug per requirement in a scratch copy of the app (for example: logout keeps the session row, the ownership check is removed, the idle timeout is raised to 60 minutes, HttpOnly is off). The corresponding tests failed: 17 failures across R1 and R3–R8. The planted bugs were never applied to the audited code.

## Compliance matrix (draft)

| Req | Requirement (from target spec) | Test methodology | Verdict | Evidence |
|---|---|---|---|---|
| R1 | Session IDs from a CSPRNG with ≥ 256 bits of entropy | 20 logins as `user1`: each `sid` matches the base64url format, decodes to 32 bytes, and no two repeat. Bit balance was 0.510 over 5,120 bits. White-box: `secrets.token_urlsafe(32)` at `auth.py:109`. | Pass | `test_R1_*` |
| R2 | All session state server-side; cookie holds only the ID; every protected request checked against `sessions` | Login sets exactly one cookie (`sid`), and its decoded value contains no username or role. We deleted the session row directly in the DB, and the same cookie was immediately refused (302 to `/login`). Forged, tampered, empty and SQL-metacharacter IDs were refused. | Pass | `test_R2_*` |
| R3 | Each login deletes the browser's existing session and issues a new ID | Fixation: the attacker logs in as `user2` and plants that valid `sid`, then the victim logs in as `user1` carrying it. The victim got a new ID, the planted row was deleted, and replaying it gave 302 to `/login`. Also tested: an unknown planted ID was not adopted, and re-login rotates the ID. | Pass | `test_R3_*` |
| R4 | Logout deletes the server record; later requests with that ID go to `/login` or get 401 | For `user1` and `admin`, protected pages returned 200 before logout. `POST /logout` returned `Set-Cookie: sid=; Max-Age=0`, and the DB row was gone. Replaying the copied `sid` on `/notes`, `/notes/<own id>` and `/admin` gave 302 to `/login` with no note content. | Pass | `test_R4_*` |
| R5 | Expire after 15 min idle or 8 h after creation | Gray-box: `last_seen` set to 15 min 5 s ago gave 302 to `/login` and the row was deleted. 14 min idle still returned 200, and `last_seen` slid forward. `created_at` set to 8 h 5 s ago on an active session gave 302 and the row was deleted; 7 h 59 min returned 200. | Pass | `test_R5_*` |
| R6 | Session cookie is HttpOnly and SameSite=Strict | Parsed the raw `Set-Cookie` on login for `user1` and `admin`: `HttpOnly` and `SameSite=Strict` were both present. | Pass | `test_R6_*` |
| R7 | Standard users view and delete only their own notes; other note requests get 403 or 404 | As `user1`: `/notes` lists only notes 1–2. `GET /notes/{3,4,5}` returned 404 with no body text. `POST /notes/{3,4,5}/delete` returned 404, and the DB rows were unchanged. A missing ID and another user's ID return the same status. An `owner_id` field sent in the form was ignored. | Pass | `test_R7_*` |
| R8 | Anonymous requests to protected routes redirect to `/login`; non-admins get 403 on admin routes | Anonymous GET/POST on all 6 protected routes gave 302 to `/login`, and the notes table was unchanged. `user1` and `user2` got 403 on `GET /admin` and on `POST /admin/notes/5/delete`, and note 5 still existed. `admin` got 200 (positive control). | Pass | `test_R8_*` |

### Observations outside R1–R8 (for Task 2 and the gap analysis)
- The session cookie has no `Secure` attribute: it is set only when `request.is_secure`, and the app serves plain HTTP (`auth.py:130`).
- Expired sessions are deleted only when they are presented again (`auth.py:62-64`). Sessions that are never presented again stay in `sessions` permanently, stored as plaintext IDs.
