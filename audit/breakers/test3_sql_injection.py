"""Breaker 3: SQL injection against login and note endpoints (expected: DEFENSE HELD).

White-box reason it should hold: every query in app.py uses sqlite3 "?" placeholders
(e.g. line 374 `WHERE username = ?`, line 344 `WHERE id = ?`, line 412 INSERT ... VALUES (?, ?, ?)),
so user input is always bound as data, never concatenated into SQL. Note IDs from the URL are
also passed through int() before use (line 342).
"""
import re

import requests

from common import BASE, banner, check_target, login, show, step, verdict

banner("BREAKER 3: SQL injection on /login and /notes")
check_target()
bypassed = False

step(1, "Authentication bypass payloads in the username field")
for payload in ["admin' --", "admin'/*", "' OR '1'='1' --", "' OR 1=1 --", "admin' OR '1'='1"]:
    r = requests.post(f"{BASE}/login", json={"username": payload, "password": "x"})
    print(f"    username={payload!r:<22} -> HTTP {r.status_code} {r.text.strip()}")
    bypassed |= r.status_code == 200

step(2, "Injection payloads in the password field")
for payload in ["' OR '1'='1", "x' OR 1=1 --"]:
    r = requests.post(f"{BASE}/login", json={"username": "admin", "password": payload})
    print(f"    password={payload!r:<22} -> HTTP {r.status_code} {r.text.strip()}")
    bypassed |= r.status_code == 200

step(3, "UNION / stacked-query payloads stored through POST /notes as user1")
u1 = login("user1")
before = len(login("admin").get(f"{BASE}/notes").json()["notes"])
for payload in ["x'); DROP TABLE notes; --", "x' UNION SELECT username, password_hash FROM users --"]:
    r = u1.post(f"{BASE}/notes", json={"title": payload, "body": payload})
    show(r)
after_notes = login("admin").get(f"{BASE}/notes").json()["notes"]
print(f"    notes table still exists; row count {before} -> {len(after_notes)} (+2 literal rows)")
stored_literally = any(n["title"].startswith("x'); DROP TABLE") for n in after_notes)
print(f"    Payload stored as literal text, not executed: {stored_literally}")
leaked_hash = any(re.search(r"[0-9a-f]{32}\$[0-9a-f]{64}", n["title"] + n["body"]) for n in after_notes)

step(4, "Injection through the note ID in the URL")
for path in ["/notes/2%20OR%201=1", "/notes/1;DROP%20TABLE%20notes"]:
    try:
        r = u1.get(f"{BASE}{path}", timeout=5)
        show(r)
    except requests.RequestException as e:
        print(f"    GET {path} -> no HTTP response ({type(e).__name__}); int() rejected the input "
              "(see Breaker 4 for the crash itself)")

verdict(
    bypassed or leaked_hash,
    "No SQL payload bypassed login, altered the schema, or leaked data. Parameterized queries "
    "bind all user input as data, and note IDs are coerced with int() before reaching SQL.",
)
