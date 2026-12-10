# Breaker Tests: TAroT's Secure Notes App (audited by Megaspeed)

Target: https://github.com/tuythoven/GP2-TAroT, running at http://localhost:8000

| # | Test | Weakness | Result |
|---|---|---|---|
| 1 | `test1_stored_xss.py` | Stored XSS in notes, which runs in the admin's browser and steals every user's notes | **Vulnerable (High)** |
| 2 | `test2_bruteforce_and_enum.py` | No login rate limit or lockout, plus username enumeration by response timing | **Vulnerable (Medium)** |
| 3 | `test3_sql_injection.py` | SQL injection on /login and /notes | **Defense held** |
| 4 | `test4_malformed_input.py` | Malformed input causes unhandled exceptions and dropped connections | **Vulnerable (Low)** |
| 5 | `test5_session_lifecycle.py` | Cookie flags, logout leaving other sessions active, no idle timeout | **Vulnerable (Medium)** |

Saved output from our run is in `evidence/` (one `.txt` per test, plus a screenshot for test 1).

## How to reproduce

1. Start the target with a fresh database:
   ```bash
   git clone https://github.com/tuythoven/GP2-TAroT
   cd GP2-TAroT
   python app.py          # leave running; delete notes.db first to reset
   ```
2. In a second terminal, from this folder:
   ```bash
   pip install -r requirements.txt
   python -m playwright install chromium     # needed for test 1 only
   python run_all.py
   ```
   Or run any test on its own, e.g. `python test1_stored_xss.py`.

Optional environment variables:
- `TARGET_URL`: target base URL (default `http://localhost:8000`)
- `TARGET_DB`: path to TAroT's `notes.db`, which enables the white-box idle-timeout check in test 5

Run on a **freshly reset** target. Tests 1, 3 and 5 create notes and sessions.
