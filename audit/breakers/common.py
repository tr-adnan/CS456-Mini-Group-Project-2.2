"""Shared helpers for Team Megaspeed's breaker tests against TAroT's Secure Notes app.

Target: https://github.com/tuythoven/GP2-TAroT  (run with `python app.py`, serves http://localhost:8000)
Override the target with:  TARGET_URL=http://host:port python <test>.py
"""
import os
import sys

import requests

BASE = os.environ.get("TARGET_URL", "http://localhost:8000").rstrip("/")

CREDS = {
    "user1": "User1Pass!2026",
    "user2": "User2Pass!2026",
    "admin": "AdminPass!2026",
}


def banner(title):
    print("=" * 78)
    print(title)
    print("=" * 78)


def step(n, text):
    print(f"\n[Step {n}] {text}")


def show(resp):
    """Print an HTTP response the way it appears in the report evidence."""
    print(f"    -> HTTP {resp.status_code}  {resp.text.strip()[:300]}")


def login(username, password=None):
    """Log in and return a requests.Session carrying the sid cookie."""
    s = requests.Session()
    r = s.post(f"{BASE}/login", json={"username": username, "password": password or CREDS[username]})
    if r.status_code != 200:
        sys.exit(f"Login as {username} failed ({r.status_code}). Is the target running at {BASE}?")
    return s


def check_target():
    try:
        requests.get(f"{BASE}/api/me", timeout=3)
    except requests.RequestException:
        sys.exit(f"Target not reachable at {BASE}. Start it with `python app.py` in the GP2-TAroT folder.")


def verdict(broken, summary):
    print("\n" + "-" * 78)
    print(("VERDICT: VULNERABLE - " if broken else "VERDICT: DEFENSE HELD - ") + summary)
    print("-" * 78)
