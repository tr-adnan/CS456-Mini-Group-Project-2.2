# Security Review Report

## Summary

Three medium-severity weaknesses were verified using local, isolated checks. No application code or seeded database data was changed.

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟡 MEDIUM | [routes.py](routes.py#L127-L143) | 127-143 | State-changing note operations lack CSRF protection | 9/10 |
| 2 | 🟡 MEDIUM | [auth.py](auth.py#L124-L131) | 124-131 | Session cookie lacks `Secure` under the default HTTP configuration | 9/10 |
| 3 | 🟡 MEDIUM | [auth.py](auth.py#L82-L101) | 82-101 | Login endpoint has no failed-attempt throttling or lockout | 9/10 |

## Findings and Verification

### 1. Missing CSRF protection on state-changing note requests

**Affected area:** `POST /notes` and other state-changing routes in [routes.py](routes.py#L127-L143). Logout and admin note deletion are also state-changing operations noted in the review.

**Impact:** A browser with an authenticated session may submit an unwanted state-changing request if an attacker can cause the browser to send the session cookie in that context. The practical cross-site risk depends on the deployment's cookie and site configuration. The application does not require a CSRF token or validate the request origin on the tested route.

**Remediation recommendations:**

- Add `Flask-WTF` to `requirements.txt` and initialize its CSRF protection in `app.py`'s `create_app()`:

  ```python
  from flask_wtf.csrf import CSRFProtect

  def create_app():
      app = Flask(__name__)
      CSRFProtect(app)
      # existing setup follows
  ```

- Add a CSRF token field to every HTML form using `method="post"`: [templates/notes.html](templates/notes.html) (create and delete), [templates/note.html](templates/note.html) (delete), [templates/admin.html](templates/admin.html) (admin delete), [templates/base.html](templates/base.html) (logout), and [templates/login.html](templates/login.html) (login). Put this inside each form:

  ```html
  <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
  ```

- Keep protection enabled for all state-changing routes; do not exempt login, logout, or admin actions. Add tests showing a POST without a valid token is rejected (normally HTTP 400) and a form submission with a valid token succeeds.

**Live local demonstration:**

This demonstration creates a harmless test note. Run it only against a local test instance using test data.

1. Start the app and log in as a test user at `http://127.0.0.1:8000/login`.
2. In a temporary folder outside the project, create a file named `csrf-demo.html` with this content:

   ```html
   <!doctype html>
   <html>
     <body>
       <form action="http://127.0.0.1:8000/notes" method="POST">
         <input type="hidden" name="title" value="CSRF demo">
         <input type="hidden" name="body" value="Submitted from another local origin">
         <button type="submit">Create demo note</button>
       </form>
     </body>
   </html>
   ```

3. Open PowerShell in that temporary folder and start a local page server:

   ```powershell
   python -m http.server 8001 --bind 127.0.0.1
   ```

4. In the same browser where you logged in, open `http://127.0.0.1:8001/csrf-demo.html` and click **Create demo note**.
5. The form submits to the app on port 8000. Confirm the new note appears at `http://127.0.0.1:8000/notes`. Stop the temporary page server with `Ctrl+C` and remove the test note afterward.

The two pages have different origins because they use different ports. They are nevertheless same-site (same scheme and host), which is important because the session cookie uses `SameSite=Strict`. This demonstrates acceptance of a state-changing request without a CSRF token; it does not prove exploitability across every browser or deployment configuration.

### 2. Missing `Secure` attribute on the session cookie over HTTP

**Affected area:** Session cookie creation in [auth.py](auth.py#L124-L131); the default HTTP binding is configured in [app.py](app.py#L6-L8) and [app.py](app.py#L33).

**Impact:** A session cookie transmitted over unencrypted HTTP can be exposed to network interception. The cookie has `HttpOnly` and `SameSite=Strict`, but those flags do not encrypt transport.

**Remediation recommendations:**

- Serve the application through HTTPS in deployed environments, redirect HTTP to HTTPS at the trusted web server/reverse proxy, and enable HSTS there after confirming HTTPS is configured correctly.
- Do not derive the cookie's security policy solely from `request.is_secure`, which can be false when TLS terminates at a proxy. Set an explicit deployment configuration in [app.py](app.py), defaulting to secure, and use it in [auth.py](auth.py)'s `resp.set_cookie`:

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
4. The observed cookie was `sid=<opaque-id>; Expires=...; Max-Age=28800; HttpOnly; Path=/; SameSite=Strict`; it did **not** contain `Secure`.

Optional manual check against a locally running instance:

```powershell
curl.exe -i -X POST -d "username=user1&password=User1Pass!" http://127.0.0.1:8000/login
```

Inspect the `Set-Cookie` response header. Run this only against the local development instance.

### 3. No login throttling for repeated failures

**Affected area:** Login handling in [auth.py](auth.py#L82-L101).

**Impact:** Repeated password guesses are not slowed, blocked, or rate-limited by the application, increasing the feasibility of guessing credentials.

**Remediation recommendations:**

- Add `Flask-Limiter` to `requirements.txt`, initialize a limiter in `app.py`'s `create_app()`, and apply a conservative limit to POST requests handled by `auth.login` in [auth.py](auth.py). For example, configure a route limit around five attempts per minute and return HTTP 429 when exceeded; tune the threshold to the application's needs.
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

## Other Checks

- Reviewed SQLite access uses parameterized queries; no SQL injection was identified in the reviewed application code.
- Jinja2 autoescaping is enabled for displayed user content; no unsafe rendering was identified.
- Session IDs are generated with a cryptographically secure random source and stored server-side.
- Existing access-control tests were reported as passing (37/37), including session revocation, fixation, timeout, note ownership, anonymous access, and admin authorization.

## Scope and Limitations

This report documents checks against the local application only. It is not a full penetration test, and the CSRF result confirms missing request validation rather than proving browser exploitability in all deployment contexts. No existing source code was modified.
