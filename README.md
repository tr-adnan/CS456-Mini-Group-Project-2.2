# CS456 Mini Group Project 2 — Part 2: Security Assessment

**Auditing team:** ABC L  
**Team members:** Adnan Alturkestani, Bode Kaanta, Crawford Rash, Logan Uyetake  
**Audited team:** Megaspeed  
**Target application:** SecureNotes

## Overview

This repository contains Team ABC L's security assessment of Team Megaspeed's SecureNotes application. The target application is retained for reproducible local testing; the audit files are separate from its implementation.

- **Original target repository:** https://github.com/CameronWIll02/CS456-MP2-Megaspeed
- **Audit repository:** https://github.com/tr-adnan/CS456-Mini-Group-Project-2.2

## Audit deliverables

- [Original target specifications](docs/specifications.pdf)
- [Task 1 — requirement verification and compliance matrix](redteam/task1_requirements/README.md)
- [Task 1 — automated tests](redteam/task1_requirements/test_requirements.py)
- [Task 1 — recorded evidence](redteam/task1_requirements/evidence/)
- [Task 2 — architecture breaker findings, reproduction instructions and remediation](redteam-task-2/SECURITY-REVIEW.md)
- [Task 2 — local CSRF demonstration](redteam-task-2/csrf-demo.html)

<!-- After uploading the final PDF, add its link here: [Security Assessment & Audit Report](MP2.2%20WriteUp.pdf) -->

## Audit results

- All eight stated security requirements were evaluated and passed under the tested conditions.
- Recorded pytest results: 37 passed, zero failed, one optional real-time timeout test skipped (15.15 seconds).
- Three additional security gaps were identified: missing CSRF validation, missing Secure cookie attribute under default HTTP configuration, and missing login throttling.
- Three corresponding remediation recommendations are documented in the Task 2 security review.

## Reproducing the audit

Use the setup instructions below to clone the audit repository and run the target application locally. For Task 1, follow the [automated test instructions](redteam/task1_requirements/README.md); stop any running target instance before running the tests, which seed the database and launch their own server. For Task 2, follow the [security review](redteam-task-2/SECURITY-REVIEW.md).

Run checks only against the isolated local instance and pre-seeded test accounts. The setup scripts and automated tests reset the local database. The findings apply to the tested version and configuration, not to every possible deployment.

---

The following target application documentation is adapted from Megaspeed's original README. Clone instructions point to this audit repository so the audit files are available.

## Target application documentation — SecureNotes (Team Megaspeed)

A small note-keeping web app built for CS456 Mini Group Project 2. It focuses on server-side session management linking authentication and authorization.

**Original development team:** Peter Kenoian, Cameron Will, Cameron Hugg

## Requirements

- Python **3.9 or newer** (Windows, macOS Intel/Apple Silicon, or Linux)
- No database server needed: the app uses SQLite, which ships with Python

## Run it (one command)

**macOS / Linux**
```bash
git clone https://github.com/tr-adnan/CS456-Mini-Group-Project-2.2.git
cd CS456-Mini-Group-Project-2.2
chmod +x setup.sh   # first time only
./setup.sh
```

**Windows (Command Prompt or PowerShell)**
```bat
git clone https://github.com/tr-adnan/CS456-Mini-Group-Project-2.2.git
cd CS456-Mini-Group-Project-2.2
.\setup.bat
```

The script creates a virtual environment, installs dependencies and seeds the database with test accounts. Then it starts the server at:

### http://127.0.0.1:8000

Re-running the script resets the database to its seeded state.

### Manual setup (if the script fails)
```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python seed.py
python app.py
```

## Pre-seeded test accounts

| Role | Username | Password |
|---|---|---|
| Standard user | `user1` | `User1Pass!` |
| Standard user | `user2` | `User2Pass!` |
| Administrator | `admin` | `AdminPass!` |

Each standard user has two private notes. A standard user can only see or delete their own notes.

## Roles

| Role | Can do |
|---|---|
| Anonymous visitor | View the home page and log in |
| Standard user | View, create and delete **only their own** notes |
| Administrator | Everything above, plus view all users and notes and delete any note |

## Routes

| Method | Path | Access |
|---|---|---|
| GET | `/` | Anyone |
| GET/POST | `/login` | Anyone |
| POST | `/logout` | Logged in |
| GET | `/notes` | Logged in (own notes only) |
| GET | `/notes/<id>` | Owner only |
| POST | `/notes` | Logged in |
| POST | `/notes/<id>/delete` | Owner only |
| GET | `/admin` | Admin only |
| POST | `/admin/notes/<id>/delete` | Admin only |

## Project structure

```
app.py          entry point, registers blueprints
auth.py         authentication + server-side session management
routes.py       authorization + protected resources (notes, admin)
db.py           SQLite schema and connection helpers
seed.py         resets DB and creates test accounts
templates/      HTML pages
setup.sh/.bat   one-command setup
docs/           specifications PDF
```

## Specifications document

See [`docs/specifications.pdf`](docs/specifications.pdf).
