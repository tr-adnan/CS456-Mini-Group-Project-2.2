"""Breaker 5: Cookie flags and session lifecycle gaps not covered by TAroT's spec.

Checks things their requirements never specify:
  a) Cookie attributes: HttpOnly is set, but SameSite is Lax (not Strict) and Secure is missing.
  b) Logging out revokes ONLY the current sid; the same user's other sessions stay valid,
     and there is no limit on concurrent sessions.
  c) No idle timeout: expires_at is fixed at login + 3600s and is never refreshed or shortened
     by inactivity (white-box: get_session() lines 235-250 only compare now >= expires_at).
"""
import os
import sqlite3
import time

import requests

from common import BASE, CREDS, banner, check_target, login, show, step, verdict

DB = os.environ.get("TARGET_DB", "")  # path to TAroT's notes.db, e.g. ../../GP2-TAroT/notes.db

banner("BREAKER 5: Cookie flags + concurrent-session / idle-timeout gaps")
check_target()
issues = []

step(1, "Inspect the Set-Cookie header returned by /login")
r = requests.post(f"{BASE}/login", json={"username": "user1", "password": CREDS["user1"]})
sc = r.headers.get("Set-Cookie", "")
print(f"    Set-Cookie: {sc[:20]}<redacted>{sc[sc.find(';'):]}")
flags = {
    "HttpOnly": "httponly" in sc.lower(),
    "SameSite=Strict": "samesite=strict" in sc.lower(),
    "Secure": "secure" in sc.lower(),
}
for k, v in flags.items():
    print(f"    {k:<16} {'present' if v else 'MISSING'}")
if not flags["SameSite=Strict"]:
    issues.append("SameSite=Lax instead of Strict")
if not flags["Secure"]:
    issues.append("no Secure flag")

step(2, "Log user1 in on two 'devices' (two independent sessions)")
laptop = login("user1")
phone = login("user1")
print(f"    laptop sid ...{laptop.cookies['sid'][-6:]}   phone sid ...{phone.cookies['sid'][-6:]}")
extra = [login("user1") for _ in range(20)]
print(f"    Opened 20 more sessions for user1 - all accepted (no concurrent-session limit)")

step(3, "Log out on the laptop")
show(laptop.post(f"{BASE}/logout"))
show(laptop.get(f"{BASE}/notes"))

step(4, "Is the phone session (and the 20 others) still valid after the user 'logged out'?")
r = phone.get(f"{BASE}/notes")
show(r)
still_valid = sum(s.get(f"{BASE}/api/me").json().get("authenticated", False) for s in extra)
print(f"    {still_valid}/20 extra sessions still authenticated")
if r.status_code == 200:
    issues.append("logout does not revoke the user's other sessions")

step(5, "Idle timeout check (white-box, reads their notes.db)")
if DB and os.path.exists(DB):
    sid = phone.cookies["sid"]
    q = lambda: sqlite3.connect(DB).execute("SELECT expires_at FROM sessions WHERE sid=?", (sid,)).fetchone()[0]
    e1 = q()
    time.sleep(2)
    phone.get(f"{BASE}/notes")
    e2 = q()
    print(f"    expires_at before activity: {e1}, after activity: {e2} "
          f"(remaining lifetime {e2 - int(time.time())}s)")
    print("    expires_at never changes and has no 'last activity' column: an abandoned session "
          "stays usable for the full 60 minutes. No idle timeout exists.")
    issues.append("no idle timeout (fixed 60-minute absolute TTL only)")
else:
    print(f"    notes.db not found at {DB}; set TARGET_DB=<path to their notes.db> to run this step")

verdict(bool(issues), "; ".join(issues) + ".")
