# Team TAroT, audited by Megaspeed

**Auditing team:** Megaspeed
**Team members:** Peter Kenoian, Cameron Will, Cameron Hugg
**Target team:** [Target Team Name]
**Target repository:** [link], commit `[hash]`
**Audit evidence (scripts and payloads):** https://github.com/CameronWIll02/CS456-MP2-Megaspeed/tree/main/audit

---

## 1. Requirements compliance matrix (Task 1)

Tested 7 of the target team's 7 stated requirements. Scripts: [audit/requirements/](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/tree/main/audit/requirements)

| Requirement | How we tested it | Verdict (Pass / Partial / Fail) | Evidence |
|---|---|---|---|
| R1: Upon successful login, generate a cryptographically random session token with 256 bits of entropy. | `test_requirements.py` (`test_req1_session_token_entropy`) — sent two `POST /login` requests as `user1`, base64url-decoded `sid` to verify length >= 32 bytes (256 bits) and uniqueness. | Pass | [test_requirements.py](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/test_requirements.py), [results.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/results.txt) |
| R2: Upon successful authentication, generate a new `sid` distinct from any pre-existing client-supplied token and overwrite the cookie (0% retention). | `test_requirements.py` (`test_req2_new_session_id_on_login`) — sent `POST /login` with a pre-set `sid=attacker_fixed_session_id_12345` cookie and verified `Set-Cookie` returned a new, distinct `sid`. | Pass | [test_requirements.py](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/test_requirements.py), [results.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/results.txt) |
| R3: Reject 100% of missing, malformed, revoked, or expired tokens on protected endpoints with HTTP 401 and 0 session reuse. | `test_requirements.py` (`test_req3_invalid_and_missing_tokens_rejected`) — sent `GET /notes` with no cookie and with a forged cookie (`sid=not-a-real-sid`); verified both returned HTTP 401. | Pass | [test_requirements.py](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/test_requirements.py), [results.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/results.txt) |
| R4: Return HTTP 403 on 100% of cross-user `GET`, `PUT`, and `DELETE` attempts on `/notes/<id>` with 0 unauthorized reads or mutations. | `test_requirements.py` (`test_req4_cross_user_note_access_blocked`) — logged in as `user1`, sent `GET`, `PUT`, and `DELETE` to `/notes/2` (`user2`'s note), verified all returned HTTP 403, and confirmed `user2`'s note was unchanged. | Pass | [test_requirements.py](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/test_requirements.py), [results.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/results.txt) |
| R5: `/admin/stats` returns HTTP 401 to anonymous callers and HTTP 403 to non-admins with 0 counts disclosed. | `test_requirements.py` (`test_req5_admin_stats_access_control`) — sent `GET /admin/stats` unauthenticated, as `user1`, and as `admin`; verified 401/403 disclosed no counts and `admin` received 200 with counts. | Pass | [test_requirements.py](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/test_requirements.py), [results.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/results.txt) |
| R6: Logout marks the server-side session revoked and clears the cookie (`Max-Age=0`); subsequent requests with that token return HTTP 401. | `test_requirements.py` (`test_req6_logout_revokes_session`) — logged in as `user1`, saved `sid`, called `POST /logout` (verified `Max-Age=0`), then replayed the old `sid` on `GET /notes` and received HTTP 401. | Pass | [test_requirements.py](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/test_requirements.py), [results.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/results.txt) |
| R7: Generate a security log entry for every successful login, failed login, logout, and denied access attempt. | White-box review of `app.py` + captured server stdout during the full `pytest` run. Confirmed `security_log()` logs logins, failed logins, logouts, and `/admin/stats` 403 denials, but does not log 401 denials in `_auth_session()` or cross-user 403 denials on `/notes/<id>`. | Partial | [server_security_log.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/server_security_log.txt), [results.txt](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/blob/main/audit/requirements/results.txt) |

## 2. Breaker findings (Task 2)

Weaknesses outside the target's spec. Scripts and payloads: [audit/breakers/](https://github.com/CameronWIll02/CS456-MP2-Megaspeed/tree/main/audit/breakers)

### Finding B1: [title]
- **Weakness tested:** [e.g. session fixation]
- **Why it's outside their spec:** [no requirement covers it]
- **Steps to reproduce:** [exact requests / payloads]
- **Result:** [succeeded, or failed with proof of why their defense held]
- **Evidence:** [GitHub link to script + screenshot/output]

### Finding B2: [title]

### Finding B3: [title]

## 3. Gap analysis

What the target team's spec does not cover, and what to change. At least two recommendations must name a specific code or configuration fix, even if no attack succeeded.

| # | Gap (what the spec missed) | Risk | Recommended fix (specific code or config) |
|---|---|---|---|
| G1 | | | |
| G2 | | | |

### Checklist for finding gaps

Go through the target's spec and code for each item. A row belongs in the table above when **no requirement covers it** (if a requirement covers it, it is Task 1's job). The fixes below are written for Flask; translate them to the target's stack.

| Area | What to look for | Example fix |
|---|---|---|
| Transport | Cookie lacks `Secure`; app only serves HTTP | `set_cookie(..., secure=True)` / `SESSION_COOKIE_SECURE=True`; serve over TLS; add `Strict-Transport-Security` |
| Brute force | No login rate limit or lockout | Count failures per username + IP; lock for 15 min after 5 failures; or Flask-Limiter `@limiter.limit("5/minute")` on the login route |
| Password policy | Weak passwords accepted at sign-up/change | Minimum length 12 and a breached-password check at registration |
| CSRF | State-changing POSTs with no token; relies only on SameSite (or no SameSite) | Flask-WTF `CSRFProtect(app)` and `{{ csrf_token() }}` in each form |
| Caching | Private pages cached; visible via Back after logout | `Cache-Control: no-store` on authenticated responses |
| Security headers | No CSP, frame protection, nosniff | `after_request`: `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` |
| Session storage | Session IDs stored in plaintext | Store `sha256(session_id)` and look up by hash |
| Session cleanup | Expired sessions never purged; no logout-everywhere; sessions survive password/role change | Periodic `DELETE` of expired rows; delete all of a user's sessions on password or role change |
| Secrets | Hard-coded `SECRET_KEY`, debug mode on | Load `SECRET_KEY` from env; `debug=False` |
| Dependencies | Outdated packages with advisories | Run `pip-audit` / `npm audit`; pin patched versions |
| Logging | No record of failed logins or admin actions | Log failed logins (user, IP, time) and admin deletes |
| Input handling | Templates mark user input safe; no length limits | Remove `|safe` / `innerHTML`; enforce maximum lengths server-side |

## 4. GitHub link

All audit scripts, payloads and this report: https://github.com/CameronWIll02/CS456-MP2-Megaspeed/tree/main/audit

---

### Submission checklist (the same person does both)
- [ ] All placeholders above filled in; the three header lines (our team name, all three full names, target team name) present
- [ ] Repo is **public**, and every evidence link opens while logged out
- [ ] Export this file to PDF as `audit/report/Megaspeed-audit-of-[Target].pdf` and commit it
- [ ] Submit the PDF on Canvas
- [ ] Discussion post, title exactly: **`[Target Team Name], audited by Megaspeed`**, with the PDF attached
