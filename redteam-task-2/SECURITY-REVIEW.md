# Task 2: Security Review and Architecture Breaker Findings

**Auditing Team:** ABC L  
**Audited Team:** Megaspeed  
**Target Application:** SecureNotes

## Summary

Three medium-severity security gaps were identified through source code review and isolated local testing. These weaknesses were not explicitly addressed in the defending team's original security specifications.

The original target application source code was not modified during the assessment.

| ID | Severity | Affected Source | Vulnerability | Verdict |
|---|---|---|---|---|
| V1 | Medium | [routes.py](../routes.py#L124-L142) | State-changing operations lack CSRF protection | Confirmed under same-site, cross-origin conditions |
| V2 | Medium | [auth.py](../auth.py#L124-L132) | Session cookie lacks Secure attribute under default HTTP configuration | Configuration gap confirmed |
| V3 | Medium | [auth.py](../auth.py#L79-L101) | Login endpoint has no failed-attempt throttling or lockout | Confirmed under tested conditions |

All execution screenshots are available in the [evidence directory](evidence/).

## Local Application Setup

From the repository root, install the application dependencies:

```bash
pip install -r requirements.txt
```

Initialize the database with the pre-seeded test accounts:

```bash
python seed.py
```

Start the application:

```bash
python app.py
```

The application is accessible at:

http://127.0.0.1:8000

The following standard user account was used during the demonstrations:

- Username: `user1`
- Password: `User1Pass!`

All demonstrations must be performed against the isolated local application using test accounts and disposable data.

---

## 1. State-Changing Operations Lack CSRF Protection

**Severity:** Medium

**Affected Source:** [routes.py, lines 124–142](../routes.py#L124-L142)

### 1.1 Vulnerability Description

A browser with an authenticated session may submit an unwanted state-changing request if an attacker can cause the browser to send the session cookie in that context.

The application does not require a CSRF token or validate the request origin on the tested note creation endpoint.

Although `SameSite=Strict` provides protection against many cross-site requests, it does not prevent all same-site, cross-origin requests. The practical risk depends on the application's deployment and cookie configuration.

### 1.2 Demonstration

This demonstration creates a harmless test note from a separate local origin.

1. Start the application and log in as `user1` at:

   http://127.0.0.1:8000/login

2. Copy the supplied [csrf-demo.html](csrf-demo.html) file into a temporary folder outside the application directory.

   The demonstration contains the following HTML form:

   ```html
   <form action="http://127.0.0.1:8000/notes" method="POST">
     <input type="hidden" name="title" value="CSRF demo">
     <input type="hidden" name="body" value="Submitted from another local origin">
     <button type="submit">Create demo note</button>
   </form>
   ```

3. Open a new terminal in the temporary folder and start a local HTTP server:

   ```bash
   python -m http.server 8001 --bind 127.0.0.1
   ```

4. In the same browser where the user is authenticated, open:

   http://127.0.0.1:8001/csrf-demo.html

5. Click **Create demo note**.

6. Navigate to the SecureNotes notes page:

   http://127.0.0.1:8000/notes

7. Verify that the new note titled `CSRF demo` appears in the authenticated user's account.

The demonstration page and target application have different origins because they use different ports. However, they are considered same-site because they share the same scheme and host.

### 1.3 Results and Evidence

The demonstration webpage hosted on port 8001 successfully submitted a state-changing POST request to SecureNotes on port 8000 without a CSRF token.

The application accepted the request and created a new note titled `CSRF demo` in user1's account.

Although `SameSite=Strict` was enabled, the session cookie could still accompany the request because both origins were considered same-site.

The Task 1 automated test `test_R7_client_supplied_owner_id_is_ignored` also demonstrated that the note creation endpoint accepted an authenticated POST request without a CSRF token.

**Verdict:** Vulnerability confirmed under the tested same-site, cross-origin conditions.

#### Evidence 1: Demonstration Source and Local Server

![CSRF demonstration source and local HTTP server](evidence/2.1-Lack-CSRF-Protection-1.png)

The HTML form submits a POST request to the target application without including a CSRF token. The demonstration server runs on port 8001.

#### Evidence 2: Demonstration Webpage

![CSRF demonstration webpage](evidence/2.1-Lack-CSRF-Protection-2.png)

The demonstration webpage is hosted at a different origin on port 8001.

#### Evidence 3: Successful Note Creation

![Successfully created CSRF demonstration note](evidence/2.1-Lack-CSRF-Protection-3.png)

The newly created `CSRF demo` note appears in user1's account on the target application running on port 8000.

Additional supporting evidence:

- [Task 1 Automated Test Source](../redteam/task1_requirements/test_requirements.py)
- [Task 1 HTTP Log](../redteam/task1_requirements/evidence/http_log.txt)
- [Task 1 Pytest Results](../redteam/task1_requirements/evidence/pytest_results.txt)

### 1.4 Recommended Remediation

Add `Flask-WTF` to [requirements.txt](../requirements.txt) and initialize CSRF protection in the application's `create_app()` function in [app.py](../app.py).

Configure a securely generated Flask secret key through an environment variable before initializing CSRF protection.

```python
import os
from flask_wtf.csrf import CSRFProtect

def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]
    CSRFProtect(app)

    # Existing application setup follows
```

Add a CSRF token field to every HTML form using `method="post"` in the following templates:

- [templates/notes.html](../templates/notes.html) — Note creation and deletion.
- [templates/note.html](../templates/note.html) — Note deletion.
- [templates/admin.html](../templates/admin.html) — Administrator deletion.
- [templates/base.html](../templates/base.html) — Logout.
- [templates/login.html](../templates/login.html) — Login.

Add the following inside each form:

```html
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```

Keep CSRF protection enabled for all state-changing endpoints, including login, logout, and administrative operations.

Verify that POST requests without valid CSRF tokens are rejected with HTTP 400, while legitimate requests containing valid tokens succeed.

---

## 2. Session Cookie Lacks Secure Attribute Under Default HTTP Configuration

**Severity:** Medium

**Affected Source:** [auth.py, lines 124–132](../auth.py#L124-L132) and [app.py](../app.py).

### 2.1 Vulnerability Description

A session cookie transmitted over unencrypted HTTP can be exposed to network interception.

Although the application configures `HttpOnly` and `SameSite=Strict`, these attributes do not encrypt session transport.

The application determines whether to enable the Secure attribute using:

```python
secure=request.is_secure
```

Therefore, the Secure attribute is absent when the application runs under its default HTTP configuration.

### 2.2 Demonstration

1. Start the application and log in using a valid pre-seeded test account.

2. Open browser Developer Tools.

3. Navigate to:

   Application → Storage → Cookies → http://127.0.0.1:8000

4. Locate the session cookie named `sid`.

5. Inspect the HttpOnly, Secure, and SameSite attributes.

Alternatively, inspect the `Set-Cookie` response header returned after successful authentication using the Flask test client or browser Network tab.

### 2.3 Results and Evidence

Successful authentication returned HTTP 302.

Inspection of the session cookie using browser Developer Tools confirmed the following:

| Cookie Attribute | Observed Result |
|---|---|
| HttpOnly | Enabled |
| SameSite | Strict |
| Secure | Disabled |

The recorded HTTP response headers from Task 1 also confirmed the absence of the Secure attribute.

**Verdict:** Secure transport configuration gap confirmed under the default HTTP configuration.

No actual session interception was performed. The loopback-only HTTP configuration limits exposure during local development, but production deployments should enforce encrypted transport.

#### Evidence: Session Cookie Attributes

![Session cookie attributes showing missing Secure flag](evidence/2.2-Session-Cookie-Lacks-Secure-Attribute.png)

The session cookie has HttpOnly and SameSite Strict enabled, while the Secure attribute is absent.

Additional supporting evidence:

- [Task 1 HTTP Response Headers](../redteam/task1_requirements/evidence/http_log.txt)
- [Session Cookie Configuration](../auth.py#L124-L132)

### 2.4 Recommended Remediation

Serve the application through HTTPS in deployed environments, redirect HTTP requests to HTTPS at a trusted web server or reverse proxy, and enable HSTS after confirming HTTPS is configured correctly.

Do not derive the cookie's security policy solely from `request.is_secure`, which may be false when TLS terminates at a reverse proxy.

Configure an explicit deployment setting in [app.py](../app.py):

```python
app.config["SESSION_COOKIE_SECURE"] = (
    os.environ.get("SESSION_COOKIE_SECURE", "true").lower() == "true"
)
```

Use this setting when creating the session cookie in [auth.py](../auth.py):

```python
secure=current_app.config["SESSION_COOKIE_SECURE"]
```

Import `os` in `app.py` and `current_app` in `auth.py`.

Set `SESSION_COOKIE_SECURE=true` in production and disable it only for explicitly isolated HTTP development environments.

If forwarded HTTPS headers are used, they should only be trusted from a correctly configured, known reverse proxy.

Verify that successful authentication over HTTPS returns a session cookie containing the Secure, HttpOnly, and SameSite Strict attributes.

---

## 3. Login Endpoint Has No Failed-Attempt Throttling or Lockout

**Severity:** Medium

**Affected Source:** [auth.py, lines 79–101](../auth.py#L79-L101)

### 3.1 Vulnerability Description

The login endpoint does not enforce failed-attempt limits, progressive delays, or temporary account lockouts.

This increases the feasibility of repeated password-guessing attempts against user accounts.

Although the application verifies passwords against stored hashes and returns generic authentication errors, these mechanisms do not restrict repeated login attempts.

### 3.2 Demonstration

1. Start the target application locally using the pre-seeded test accounts.

2. Submit 30 login requests for `user1` using an incorrect password through the isolated local test environment.

3. Inspect the HTTP response status codes and application server logs for evidence of throttling or temporary account lockout.

4. Submit a valid login request afterward.

5. Verify whether authentication succeeds.

The test is intended to verify the presence or absence of failed-attempt restrictions, not to discover or crack a password.

### 3.3 Results and Evidence

The audit team's local test reported 30 consecutive invalid login attempts returning HTTP 401 without triggering an observed rate limit or account lockout.

The captured server log shows 24 of these failed attempts, followed by a subsequent successful authentication.

| Test | Observed Result |
|---|---|
| Total invalid attempts reported | 30 |
| Invalid attempts visible in screenshot | 24 HTTP 401 responses |
| HTTP 429 responses visible | 0 |
| Account lockout | None observed |
| Subsequent valid login | HTTP 302 |

The screenshot shows that successful authentication occurred approximately 45 seconds after the last visible failed attempt.

Source code review confirmed that the login handler does not implement failed-attempt tracking or throttling.

**Verdict:** Missing login rate limiting confirmed under the tested conditions.

No password was cracked during the assessment.

#### Evidence: Repeated Failed Login Attempts

![Repeated failed authentication attempts followed by successful login](evidence/2.3-No-Failed-Attempt-Throttling.png)

The server logs show consecutive HTTP 401 responses without an observed HTTP 429 rate-limiting response, followed by successful authentication returning HTTP 302.

Additional supporting evidence:

- [Login Handler Source Code](../auth.py#L79-L101)

### 3.4 Recommended Remediation

Add `Flask-Limiter` to [requirements.txt](../requirements.txt), initialize a limiter in the application's `create_app()` function in [app.py](../app.py), and apply rate limiting to POST requests handled by the login endpoint in [auth.py](../auth.py).

For example, configure a limit of five attempts per minute and return HTTP 429 when the limit is exceeded. The threshold should be adjusted according to the application's requirements.

Configure a shared persistent limiter store, such as Redis, for production deployment.

In-memory storage is appropriate only for local development because limits reset upon restart and are not shared across application workers.

In addition to IP-based limits, track failed attempts by normalized account name and implement progressive delays or short temporary lockouts.

Permanent account lockouts should be avoided because they could be abused to deny legitimate users access to their accounts.

Continue returning generic authentication errors for unknown usernames and incorrect passwords.

Verify that repeated failed attempts exceeding the configured threshold return HTTP 429 and that legitimate authentication succeeds after the documented cooldown period.

---

## 4. Omission and Design Gap Analysis

Although Team Megaspeed satisfied all eight stated security requirements under the tested conditions, our assessment identified three security gaps that were not explicitly addressed in the original specifications.

These findings represent specification gaps rather than direct violations of the original security requirements.

| Identified Gap | Specification Omission | Recommended Remediation |
|---|---|---|
| Missing CSRF protection | R7 and R8 enforce resource ownership and role-based authorization but do not verify whether state-changing requests were intentionally initiated by authenticated users. | Implement CSRF token validation on all state-changing endpoints using Flask-WTF. |
| Unencrypted session transport | R6 requires HttpOnly and SameSite Strict cookie attributes but does not require HTTPS or the Secure attribute. | Enforce HTTPS and explicitly configure Secure session cookies in production. |
| Missing login rate limiting | None of the eight requirements address repeated failed authentication attempts or password-guessing threats. | Implement login rate limiting, progressive delays, and temporary account-based restrictions. |

Detailed code and configuration recommendations are provided in Sections 1.4, 2.4, and 3.4.

These security requirements should be incorporated into future versions of the application's specifications and verified through corresponding security tests.

Supporting documents:

- [Original Target Specifications](../docs/specifications.pdf)
- [Task 1 Requirements Compliance Matrix](../redteam/task1_requirements/README.md#compliance-matrix)

## 5. Other Security Observations

During the source code review and Task 1 testing, the following security mechanisms were also identified:

- Parameterized SQLite queries are used in the reviewed database operations.
- Jinja2 automatic escaping is enabled for displayed user content.
- Session identifiers are generated using a cryptographically secure random source.
- Session state is maintained server-side.
- Session regeneration and logout invalidation were verified.
- Session expiration, resource ownership, and administrator authorization were verified.

The Task 1 automated tests produced 37 passes, zero failures, and one optional skipped test.

## 6. Conclusion

Team Megaspeed's SecureNotes application satisfied all eight stated security requirements under the tested conditions.

However, the additional assessment identified three security gaps involving CSRF protection, secure session transport, and login rate limiting.

These findings demonstrate that compliance with existing security requirements does not necessarily guarantee protection against threats omitted during requirements elicitation.

The recommended remediation measures would strengthen the application's security architecture and address the identified specification gaps.

The assessment was limited to the local application, its audited configuration, and pre-seeded test accounts. It does not constitute a comprehensive penetration test.

All reproduction instructions, available execution evidence, and remediation recommendations are included in this repository.