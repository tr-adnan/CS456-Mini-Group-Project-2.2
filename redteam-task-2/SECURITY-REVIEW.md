# Security Review Report

## Summary

Three medium-severity security gaps were identified through source review, recorded Task 1 tests and reported local checks. The target source code was not modified. Tests used disposable local data; note creation and database seeding can change the local database.

| # | Severity | File | Lines | Vulnerability | Evidence status |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | [routes.py](../routes.py#L124-L142) | 124-142 | State-changing note operations lack CSRF protection | Recorded HTTP test; browser outcome not recorded |
| 2 | 🟡 MEDIUM | [auth.py](../auth.py#L124-L132) | 124-132 | Session cookie lacks `Secure` under the default HTTP configuration | Recorded cookie headers |
| 3 | 🟡 MEDIUM | [auth.py](../auth.py#L79-L101) | 79-101 | Login endpoint has no failed-attempt throttling or lockout | Local results reported; separate log unavailable |

## Local setup

From the audit repository root, install the target dependencies, seed the disposable database and start the app:

```bash
pip install -r requirements.txt
python seed.py
python app.py
```

Use `http://127.0.0.1:8000` and the pre-seeded test accounts in the [root README](../README.md). Stop any existing instance before seeding. Run all demonstrations only on the local test instance. Do not modify the audited source to apply the proposed fixes during testing.

## Findings and Verification

### 1. Missing CSRF protection on state-changing note requests

**Affected area:** `POST /notes` and other state-changing routes in [routes.py](../routes.py#L124-L142). Logout and admin note deletion are also state-changing operations noted in the review.

**Impact:** A browser with an authenticated session may submit an unwanted state-changing request if an attacker can cause the browser to send the session cookie in that context. The practical cross-site risk depends on the deployment's cookie and site configuration. The application does not require a CSRF token or validate the request origin on the tested route.

**Remediation recommendations:**

- Add `Flask-WTF` to `requirements.txt` and initialize its CSRF protection in `app.py`'s `create_app()`. Configure a securely generated Flask secret key through an environment variable before initializing protection:

  ```python
  import os
  from flask_wtf.csrf import CSRFProtect

  def create_app():
      app = Flask(__name__)
      app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
      CSRFProtect(app)
      # existing setup follows
  ```

- Add a CSRF token field to every HTML form using `method="post"`: [templates/notes.html](../templates/notes.html) (create and delete), [templates/note.html](../templates/note.html) (delete), [templates/admin.html](../templates/admin.html) (admin delete), [templates/base.html](../templates/base.html) (logout), and [templates/login.html](../templates/login.html) (login). Put this inside each form:

  ```html
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  ```

- Keep protection enabled for all state-changing routes; do not exempt login, logout, or admin actions. Add tests showing a POST without a valid token is rejected (normally HTTP 400) and a form submission with a valid token succeeds.

**Live local demonstration:**

This demonstration creates a harmless test note. Run it only against a local test instance using test data.

1. Start the app and log in as a test user at `http://127.0.0.1:8000/login`.
2. Copy the supplied [csrf-demo.html](csrf-demo.html) into a temporary folder outside the project.

3. Open PowerShell in that temporary folder and start a local page server:

   ```powershell
   python -m http.server 8001 --bind 127.0.0.1
   ```

4. In the same browser where you logged in, open `http://127.0.0.1:8001/csrf-demo.html` and click **Create demo note**.
5. The form submits to the app on port 8000. Confirm the new note appears at `http://127.0.0.1:8000/notes`. Stop the temporary page server with `Ctrl+C` and remove the test note afterward.

The two pages have different origins because they use different ports. They are nevertheless same-site (same scheme and host), which is important because the session cookie uses `SameSite=Strict`.

**Results and evidence:** The recorded Task 1 test `test_R7_client_supplied_owner_id_is_ignored` sent an authenticated POST to `/notes` without a CSRF token. The HTTP log records a 302 redirect to `/notes`; the test passed and its database assertion confirms creation of a note owned by the authenticated user. See [test source](../redteam/task1_requirements/test_requirements.py#L265-L272), [pytest results](../redteam/task1_requirements/evidence/pytest_results.txt) and [HTTP log](../redteam/task1_requirements/evidence/http_log.txt).

**Verdict:** Missing CSRF validation confirmed. The browser demonstration is supplied for reproduction, but its successful execution is not separately recorded in the available evidence. The HTTP test does not establish browser-based exploitability across every deployment.

### 2. Missing `Secure` attribute on the session cookie over HTTP

**Affected area:** Session cookie creation in [auth.py](../auth.py#L124-L132); the default HTTP binding is configured in [app.py](../app.py#L8-L9) and [app.py](../app.py#L32-L33).

**Impact:** A session cookie transmitted over unencrypted HTTP can be exposed to network interception. The cookie has `HttpOnly` and `SameSite=Strict`, but those flags do not encrypt transport.

**Remediation recommendations:**

- Serve the application through HTTPS in deployed environments, redirect HTTP to HTTPS at the trusted web server/reverse proxy, and enable HSTS there after confirming HTTPS is configured correctly.
- Do not derive the cookie's security policy solely from `request.is_secure`, which can be false when TLS terminates at a proxy. Set an explicit deployment configuration in [app.py](../app.py), defaulting to secure, and use it in [auth.py](../auth.py)'s `resp.set_cookie`:

  ```python
  # app.py, inside create_app()
  app.config["SESSION_COOKIE_SECURE"] = (
      os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
  )
  ```

  ```python
  # auth.py
  secure=current_app.config["SESSION_COOKIE_SECURE"]
  ```

  Import `os` in `app.py` and `current_app` in `auth.py` for this example. Set `SESSION_COOKIE_SECURE=true` in production and use HTTPS for local verification; only set it to `false` for an explicitly isolated HTTP development setup. If relying on forwarded HTTPS headers, trust them only from the known proxy (for example, with correctly configured Werkzeug `ProxyFix`), not from arbitrary clients.
- Verify that a successful login over HTTPS returns a `Set-Cookie` header containing `Secure`, `HttpOnly`, and `SameSite=Strict`.

**Local verification (performed):**

1. Use the Flask test client with `base_url=http://127.0.0.1:8000`.
2. Submit a valid login request.
3. Observe login status **302** and inspect the `Set-Cookie` header.
4. Alternatively, open Application → Storage → Cookies → http://127.0.0.1:8000. Find the sid row and check the Secure column. It should be unchecked/blank. If you don’t see that column, widen DevTools or scroll the cookie table horizontally.
5. The observed cookie was `sid=<opaque-id>; Expires=...; Max-Age=28800; HttpOnly; Path=/; SameSite=Strict`; it did **not** contain `Secure`.

Optional manual check against a locally running instance:

```powershell
curl.exe -i -X POST -d "username=user1&password=User1Pass!" http://127.0.0.1:8000/login
```

Inspect the `Set-Cookie` response header. Run this only against the local development instance.

**Results and evidence:** Successful authentication returned HTTP 302. The recorded [Task 1 HTTP log](../redteam/task1_requirements/evidence/http_log.txt) also shows `HttpOnly` and `SameSite=Strict` but no `Secure` on session creation. Redact the session identifier in any new screenshot or log.

**Verdict:** Secure transport configuration gap confirmed under the default HTTP configuration. No session interception was performed; the loopback-only configuration limits exposure in local development.

### 3. No login throttling for repeated failures

**Affected area:** Login handling in [auth.py](../auth.py#L79-L101).

**Impact:** Repeated password guesses are not slowed, blocked, or rate-limited by the application, increasing the feasibility of guessing credentials.

**Remediation recommendations:**

- Add `Flask-Limiter` to `requirements.txt`, initialize a limiter in `app.py`'s `create_app()`, and apply a conservative limit to POST requests handled by `auth.login` in [auth.py](../auth.py). For example, configure a route limit around five attempts per minute and return HTTP 429 when exceeded; tune the threshold to the application's needs.
- Configure a shared persistent limiter store (such as Redis) through deployment configuration. Flask-Limiter's in-memory storage is suitable only for local development because limits reset on restart and are not shared across worker processes.
- IP-based limits alone can be bypassed by distributed attempts and can affect users sharing an IP. Also track failures by normalized account name in a shared store, use progressive delay or short bounded lockouts, and avoid permanent lockouts that attackers could abuse to deny service. Continue returning the generic login error for unknown users and incorrect passwords.
- Test repeated failures from one IP and across multiple app workers: attempts over the configured limit should receive HTTP 429, while a valid login should succeed after the documented cooldown/unlock policy.

**Local verification (performed):**

1. Use an isolated local test database/client and submit 30 login requests for `user1` with an incorrect password.
2. Observe **30 responses with HTTP 401** and no throttle or lockout response.
3. Submit a correct login immediately afterward.
4. Observe **HTTP 302**, confirming the account remained available.

Optional manual check against a locally running instance:

```powershell
1..30 | ForEach-Object {
  curl.exe -s -o $null -w "%{http_code}`n" -X POST `
    -d "username=user1&password=definitely-wrong" `
    http://127.0.0.1:8000/login
}
```

These requests generate failed-login events. Use only a local test instance and a non-production account.

**Results and evidence:** The audit team's local verification reported 30 HTTP 401 responses, zero HTTP 429 responses and a subsequent valid login returning HTTP 302. No separate execution transcript is included in the available repository snapshot. The [login source](../auth.py#L79-L101) supports the absence of application-level failed-attempt tracking.

**Verdict:** Missing login throttling is supported by source review and the reported local check. No password was cracked; the check does not establish behavior under every load or deployment configuration.

## Omission and Design Gap Analysis

| Gap | Omission in the original specifications | Recommendation |
|---|---|---|
| Missing CSRF validation | R7 and R8 check ownership and roles but do not require validation of the intent or origin of state-changing requests. | Add CSRF token validation to all state-changing endpoints. |
| Insecure transport under default HTTP | R6 requires HttpOnly and SameSite=Strict but does not require HTTPS or Secure cookies. | Require HTTPS and explicit Secure cookie configuration in production. |
| Missing login throttling | R1–R8 do not require failed-attempt limits or password-guessing protections. | Add rate limiting, progressive delays and bounded account restrictions. |

The detailed remediation recommendations above address these specification gaps without contradicting the original requirements. See the [original specifications](../docs/specifications.pdf) and [Task 1 compliance matrix](../redteam/task1_requirements/README.md#compliance-matrix).

## Other Checks

- Reviewed SQLite access uses parameterized queries; no SQL injection was identified in the reviewed application code.
- Jinja2 autoescaping is enabled for displayed user content; no unsafe rendering was identified.
- Session IDs are generated with a cryptographically secure random source and stored server-side.
- The recorded Task 1 run had 37 passes, zero failures and one optional skipped test, including session revocation, fixation, timeout, note ownership, anonymous access, and admin authorization.

## Scope and Limitations

This report documents checks against the local application only. It is not a full penetration test, and the CSRF result confirms missing request validation rather than proving browser exploitability in all deployment contexts. The login-throttling results are team-reported without a separate execution transcript. No existing target source code was modified.
# Security Review Report

## Summary

Three medium-severity security gaps were identified through source review, recorded Task 1 tests and reported local checks. The target source code was not modified. Tests used disposable local data; note creation and database seeding can change the local database.

| # | Severity | File | Lines | Vulnerability | Evidence status |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | [routes.py](../routes.py#L124-L142) | 124-142 | State-changing note operations lack CSRF protection | Recorded HTTP test; browser outcome not recorded |
| 2 | 🟡 MEDIUM | [auth.py](../auth.py#L124-L132) | 124-132 | Session cookie lacks `Secure` under the default HTTP configuration | Recorded cookie headers |
| 3 | 🟡 MEDIUM | [auth.py](../auth.py#L79-L101) | 79-101 | Login endpoint has no failed-attempt throttling or lockout | Local results reported; separate log unavailable |

## Local setup

From the audit repository root, install the target dependencies, seed the disposable database and start the app:

```bash
pip install -r requirements.txt
python seed.py
python app.py
```

Use `http://127.0.0.1:8000` and the pre-seeded test accounts in the [root README](../README.md). Stop any existing instance before seeding. Run all demonstrations only on the local test instance. Do not modify the audited source to apply the proposed fixes during testing.

## Findings and Verification

### 1. Missing CSRF protection on state-changing note requests

**Affected area:** `POST /notes` and other state-changing routes in [routes.py](../routes.py#L124-L142). Logout and admin note deletion are also state-changing operations noted in the review.

**Impact:** A browser with an authenticated session may submit an unwanted state-changing request if an attacker can cause the browser to send the session cookie in that context. The practical cross-site risk depends on the deployment's cookie and site configuration. The application does not require a CSRF token or validate the request origin on the tested route.

**Remediation recommendations:**

- Add `Flask-WTF` to `requirements.txt` and initialize its CSRF protection in `app.py`'s `create_app()`. Configure a securely generated Flask secret key through an environment variable before initializing protection:

  ```python
  import os
  from flask_wtf.csrf import CSRFProtect

  def create_app():
      app = Flask(__name__)
      app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
      CSRFProtect(app)
      # existing setup follows
  ```

- Add a CSRF token field to every HTML form using `method="post"`: [templates/notes.html](../templates/notes.html) (create and delete), [templates/note.html](../templates/note.html) (delete), [templates/admin.html](../templates/admin.html) (admin delete), [templates/base.html](../templates/base.html) (logout), and [templates/login.html](../templates/login.html) (login). Put this inside each form:

  ```html
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  ```

- Keep protection enabled for all state-changing routes; do not exempt login, logout, or admin actions. Add tests showing a POST without a valid token is rejected (normally HTTP 400) and a form submission with a valid token succeeds.

**Live local demonstration:**

This demonstration creates a harmless test note. Run it only against a local test instance using test data.

1. Start the app and log in as a test user at `http://127.0.0.1:8000/login`.
2. Copy the supplied [csrf-demo.html](csrf-demo.html) into a temporary folder outside the project.

3. Open PowerShell in that temporary folder and start a local page server:

   ```powershell
   python -m http.server 8001 --bind 127.0.0.1
   ```

4. In the same browser where you logged in, open `http://127.0.0.1:8001/csrf-demo.html` and click **Create demo note**.
5. The form submits to the app on port 8000. Confirm the new note appears at `http://127.0.0.1:8000/notes`. Stop the temporary page server with `Ctrl+C` and remove the test note afterward.

The two pages have different origins because they use different ports. They are nevertheless same-site (same scheme and host), which is important because the session cookie uses `SameSite=Strict`.

**Results and evidence:** The recorded Task 1 test `test_R7_client_supplied_owner_id_is_ignored` sent an authenticated POST to `/notes` without a CSRF token. The HTTP log records a 302 redirect to `/notes`; the test passed and its database assertion confirms creation of a note owned by the authenticated user. See [test source](../redteam/task1_requirements/test_requirements.py#L265-L272), [pytest results](../redteam/task1_requirements/evidence/pytest_results.txt) and [HTTP log](../redteam/task1_requirements/evidence/http_log.txt).

**Verdict:** Missing CSRF validation confirmed. The browser demonstration is supplied for reproduction, but its successful execution is not separately recorded in the available evidence. The HTTP test does not establish browser-based exploitability across every deployment.

### 2. Missing `Secure` attribute on the session cookie over HTTP

**Affected area:** Session cookie creation in [auth.py](../auth.py#L124-L132); the default HTTP binding is configured in [app.py](../app.py#L8-L9) and [app.py](../app.py#L32-L33).

**Impact:** A session cookie transmitted over unencrypted HTTP can be exposed to network interception. The cookie has `HttpOnly` and `SameSite=Strict`, but those flags do not encrypt transport.

**Remediation recommendations:**

- Serve the application through HTTPS in deployed environments, redirect HTTP to HTTPS at the trusted web server/reverse proxy, and enable HSTS there after confirming HTTPS is configured correctly.
- Do not derive the cookie's security policy solely from `request.is_secure`, which can be false when TLS terminates at a proxy. Set an explicit deployment configuration in [app.py](../app.py), defaulting to secure, and use it in [auth.py](../auth.py)'s `resp.set_cookie`:

  ```python
  # app.py, inside create_app()
  app.config["SESSION_COOKIE_SECURE"] = (
      os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
  )
  ```

  ```python
  # auth.py
  secure=current_app.config["SESSION_COOKIE_SECURE"]
  ```

  Import `os` in `app.py` and `current_app` in `auth.py` for this example. Set `SESSION_COOKIE_SECURE=true` in production and use HTTPS for local verification; only set it to `false` for an explicitly isolated HTTP development setup. If relying on forwarded HTTPS headers, trust them only from the known proxy (for example, with correctly configured Werkzeug `ProxyFix`), not from arbitrary clients.
- Verify that a successful login over HTTPS returns a `Set-Cookie` header containing `Secure`, `HttpOnly`, and `SameSite=Strict`.

**Local verification (performed):**

1. Use the Flask test client with `base_url=http://127.0.0.1:8000`.
2. Submit a valid login request.
3. Observe login status **302** and inspect the `Set-Cookie` header.
4. Alternatively, open Application → Storage → Cookies → http://127.0.0.1:8000. Find the sid row and check the Secure column. It should be unchecked/blank. If you don’t see that column, widen DevTools or scroll the cookie table horizontally.
5. The observed cookie was `sid=<opaque-id>; Expires=...; Max-Age=28800; HttpOnly; Path=/; SameSite=Strict`; it did **not** contain `Secure`.

Optional manual check against a locally running instance:

```powershell
curl.exe -i -X POST -d "username=user1&password=User1Pass!" http://127.0.0.1:8000/login
```

Inspect the `Set-Cookie` response header. Run this only against the local development instance.

**Results and evidence:** Successful authentication returned HTTP 302. The recorded [Task 1 HTTP log](../redteam/task1_requirements/evidence/http_log.txt) also shows `HttpOnly` and `SameSite=Strict` but no `Secure` on session creation. Redact the session identifier in any new screenshot or log.

**Verdict:** Secure transport configuration gap confirmed under the default HTTP configuration. No session interception was performed; the loopback-only configuration limits exposure in local development.

### 3. No login throttling for repeated failures

**Affected area:** Login handling in [auth.py](../auth.py#L79-L101).

**Impact:** Repeated password guesses are not slowed, blocked, or rate-limited by the application, increasing the feasibility of guessing credentials.

**Remediation recommendations:**

- Add `Flask-Limiter` to `requirements.txt`, initialize a limiter in `app.py`'s `create_app()`, and apply a conservative limit to POST requests handled by `auth.login` in [auth.py](../auth.py). For example, configure a route limit around five attempts per minute and return HTTP 429 when exceeded; tune the threshold to the application's needs.
- Configure a shared persistent limiter store (such as Redis) through deployment configuration. Flask-Limiter's in-memory storage is suitable only for local development because limits reset on restart and are not shared across worker processes.
- IP-based limits alone can be bypassed by distributed attempts and can affect users sharing an IP. Also track failures by normalized account name in a shared store, use progressive delay or short bounded lockouts, and avoid permanent lockouts that attackers could abuse to deny service. Continue returning the generic login error for unknown users and incorrect passwords.
- Test repeated failures from one IP and across multiple app workers: attempts over the configured limit should receive HTTP 429, while a valid login should succeed after the documented cooldown/unlock policy.

**Local verification (performed):**

1. Use an isolated local test database/client and submit 30 login requests for `user1` with an incorrect password.
2. Observe **30 responses with HTTP 401** and no throttle or lockout response.
3. Submit a correct login immediately afterward.
4. Observe **HTTP 302**, confirming the account remained available.

Optional manual check against a locally running instance:

```powershell
1..30 | ForEach-Object {
  curl.exe -s -o $null -w "%{http_code}`n" -X POST `
    -d "username=user1&password=definitely-wrong" `
    http://127.0.0.1:8000/login
}
```

These requests generate failed-login events. Use only a local test instance and a non-production account.

**Results and evidence:** The audit team's local verification reported 30 HTTP 401 responses, zero HTTP 429 responses and a subsequent valid login returning HTTP 302. No separate execution transcript is included in the available repository snapshot. The [login source](../auth.py#L79-L101) supports the absence of application-level failed-attempt tracking.

**Verdict:** Missing login throttling is supported by source review and the reported local check. No password was cracked; the check does not establish behavior under every load or deployment configuration.

## Omission and Design Gap Analysis

| Gap | Omission in the original specifications | Recommendation |
|---|---|---|
| Missing CSRF validation | R7 and R8 check ownership and roles but do not require validation of the intent or origin of state-changing requests. | Add CSRF token validation to all state-changing endpoints. |
| Insecure transport under default HTTP | R6 requires HttpOnly and SameSite=Strict but does not require HTTPS or Secure cookies. | Require HTTPS and explicit Secure cookie configuration in production. |
| Missing login throttling | R1–R8 do not require failed-attempt limits or password-guessing protections. | Add rate limiting, progressive delays and bounded account restrictions. |

The detailed remediation recommendations above address these specification gaps without contradicting the original requirements. See the [original specifications](../docs/specifications.pdf) and [Task 1 compliance matrix](../redteam/task1_requirements/README.md#compliance-matrix).

## Other Checks

- Reviewed SQLite access uses parameterized queries; no SQL injection was identified in the reviewed application code.
- Jinja2 autoescaping is enabled for displayed user content; no unsafe rendering was identified.
- Session IDs are generated with a cryptographically secure random source and stored server-side.
- The recorded Task 1 run had 37 passes, zero failures and one optional skipped test, including session revocation, fixation, timeout, note ownership, anonymous access, and admin authorization.

## Scope and Limitations

This report documents checks against the local application only. It is not a full penetration test, and the CSRF result confirms missing request validation rather than proving browser exploitability in all deployment contexts. The login-throttling results are team-reported without a separate execution transcript. No existing target source code was modified.
