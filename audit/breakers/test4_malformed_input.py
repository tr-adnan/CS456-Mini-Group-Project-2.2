"""Breaker 4: Malformed input crashes request handlers (no error handling / no response).

Root cause (white-box):
  - do_GET/do_PUT/do_DELETE call int(path.rsplit("/", 1)[1]) with no try/except (lines 342, 425, 444)
  - _json_body() calls json.loads() on any body with no try/except (line 269)
  - do_PUT/do_DELETE `return` without sending any response for non-/notes paths (lines 423, 442)
Each case raises an unhandled exception (or silently returns), so the client gets a dropped
connection instead of a 400/404, and a Python traceback is written to the server console.
"""
import http.client
from urllib.parse import urlparse

from common import BASE, banner, check_target, login, step, verdict

banner("BREAKER 4: Malformed input -> unhandled exceptions / dropped connections")
check_target()
u = urlparse(BASE)
sid = login("user1").cookies.get("sid")


def raw(method, path, body=None, headers=None, auth=True):
    """Use http.client so a dropped connection is reported clearly instead of retried."""
    conn = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=5)
    h = dict(headers or {})
    if auth:
        h["Cookie"] = f"sid={sid}"
    try:
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        return f"HTTP {resp.status} {resp.read()[:80]!r}", False
    except (http.client.RemoteDisconnected, ConnectionResetError, http.client.BadStatusLine) as e:
        return f"NO RESPONSE - connection dropped ({type(e).__name__})", True
    except TimeoutError:
        return "NO RESPONSE - request hung until timeout", True
    finally:
        conn.close()


cases = [
    ("GET", "/notes/abc", None, {}, True, "non-numeric note id"),
    ("PUT", "/notes/abc", "{}", {"Content-Type": "application/json"}, True, "non-numeric id on update"),
    ("DELETE", "/notes/abc", None, {}, True, "non-numeric id on delete"),
    ("POST", "/login", "{not json", {"Content-Type": "application/json"}, False, "malformed JSON to /login (unauthenticated)"),
    ("PUT", "/admin/stats", "{}", {"Content-Type": "application/json"}, True, "PUT to a non-notes path"),
]
crashed = 0
for i, (method, path, body, headers, auth, label) in enumerate(cases, 1):
    step(i, f"{method} {path}  ({label})")
    result, dropped = raw(method, path, body, headers, auth)
    print(f"    -> {result}")
    crashed += dropped

step(len(cases) + 1, "Confirm the server is still alive afterwards")
print(f"    -> GET /api/me: {raw('GET', '/api/me', auth=False)[0]}")

verdict(
    crashed > 0,
    f"{crashed}/{len(cases)} malformed requests got no HTTP response at all. An anonymous user can "
    "trigger server-side tracebacks (the malformed /login case needs no session). The threaded "
    "server survives, so impact is low, but errors should return 400/404 and be logged.",
)
