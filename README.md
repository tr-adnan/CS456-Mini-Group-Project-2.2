# CS456 Mini Group Project 2 — Part 2: Security Assessment

**Auditing Team:** ABC L  
**Team Members:** Adnan Alturkestani, Bode Kaanta, Crawford Rash, Logan Uyetake  
**Audited Team:** Megaspeed  
**Target Application:** SecureNotes

## Overview

This repository contains Team ABC L's security assessment of Team Megaspeed's SecureNotes application. The original target application is retained for reproducible local testing, while the audit files are separate from its implementation.

- **Original Target Repository:** https://github.com/CameronWIll02/CS456-MP2-Megaspeed
- **Audited Target Commit:** `9e0e69bf9bde27b3de541be9304cd9e11c5f8f4c`
- **Audit Repository:** https://github.com/tr-adnan/CS456-Mini-Group-Project-2.2

## Audit Deliverables

- [Final Security Assessment & Audit Report](Security%20Assessment%20%26%20Audit%20Report.pdf)
- [Original Target Specifications](docs/specifications.pdf)
- [Task 1 — Requirement Verification and Compliance Matrix](redteam/task1_requirements/README.md)
- [Task 1 — Automated Tests](redteam/task1_requirements/test_requirements.py)
- [Task 1 — Execution Evidence](redteam/task1_requirements/evidence/)
- [Task 2 — Security Review and Architecture Breaker Findings](redteam-task-2/SECURITY-REVIEW.md)
- [Task 2 — CSRF Demonstration](redteam-task-2/csrf-demo.html)
- [Task 2 — Execution Evidence](redteam-task-2/evidence/)

## Audit Results

### Task 1: Requirement Verification

All eight stated security requirements were evaluated and passed under the tested conditions.

| Metric | Result |
|---|---:|
| Security requirements evaluated | 8/8 |
| Test cases collected | 38 |
| Passed | 37 |
| Failed | 0 |
| Skipped | 1 |
| Execution time | 15.15 seconds |

The skipped test was an optional real-time 15-minute idle timeout test. Both timeout thresholds were verified using controlled database timestamp modifications.

### Task 2: Architecture Breaker Findings

Three additional security gaps were identified through source code review and local testing.

| ID | Finding | Severity | Verdict |
|---|---|---|---|
| V1 | Missing CSRF protection | Medium | Confirmed under same-site, cross-origin conditions |
| V2 | Missing Secure cookie attribute under default HTTP configuration | Medium | Configuration gap confirmed |
| V3 | Missing login rate limiting | Medium | Confirmed under tested conditions |

Detailed reproduction instructions, execution evidence, remediation recommendations, and specification gap analysis are available in the [Task 2 Security Review](redteam-task-2/SECURITY-REVIEW.md).

## Reproducing the Audit

Use the setup instructions below to clone the audit repository and run the target application locally.

For Task 1, follow the [automated testing instructions](redteam/task1_requirements/README.md). Stop any running instance of the target application before executing the automated tests, as the tests initialize their own database and start their own server.

For Task 2, follow the [Security Review](redteam-task-2/SECURITY-REVIEW.md).

All testing was conducted against an isolated local application using pre-seeded test accounts. The findings apply to the audited version and tested configuration.

The original target application source code remains unchanged.

## Repository Structure

```text
CS456-Mini-Group-Project-2.2/
├── docs/
│   └── specifications.pdf
├── redteam/
│   └── task1_requirements/
│       ├── evidence/
│       ├── README.md
│       ├── conftest.py
│       ├── target.py
│       └── test_requirements.py
├── redteam-task-2/
│   ├── evidence/
│   ├── SECURITY-REVIEW.md
│   └── csrf-demo.html
├── templates/
├── app.py
├── auth.py
├── db.py
├── routes.py
├── seed.py
├── setup.bat
├── setup.sh
├── requirements.txt
└── README.md
```

---

## Original Target Application Documentation — SecureNotes

The following documentation is adapted from Team Megaspeed's original README. The cloning instructions point to the audit repository so that the audit files are available.

SecureNotes is a small note-keeping web application built for CS456 Mini Group Project 2. It focuses on server-side session management linking authentication and authorization.

**Original Development Team:** Peter Kenoian, Cameron Will, Cameron Hugg

## Requirements

- Python 3.9 or newer (Windows, macOS Intel/Apple Silicon, or Linux).
- No external database server is required. The application uses SQLite.

## Run the Application

### macOS / Linux

```bash
git clone https://github.com/tr-adnan/CS456-Mini-Group-Project-2.2.git
cd CS456-Mini-Group-Project-2.2
chmod +x setup.sh
./setup.sh
```

### Windows

```powershell
git clone https://github.com/tr-adnan/CS456-Mini-Group-Project-2.2.git
cd CS456-Mini-Group-Project-2.2
.\setup.bat
```

The setup script creates a virtual environment, installs dependencies, initializes the database with pre-seeded test accounts, and starts the application at:

http://127.0.0.1:8000

Re-running the setup script resets the database to its original seeded state.

### Manual Setup

```bash
python -m venv .venv
```

Activate the virtual environment.

Windows (PowerShell):

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS / Linux:

```bash
source .venv/bin/activate
```

Install dependencies, seed the database, and start the application:

```bash
pip install -r requirements.txt
python seed.py
python app.py
```

## Pre-Seeded Test Accounts

| Role | Username | Password |
|---|---|---|
| Standard user | `user1` | `User1Pass!` |
| Standard user | `user2` | `User2Pass!` |
| Administrator | `admin` | `AdminPass!` |

Each standard user has two private notes. Standard users can only view or delete their own notes.

## User Roles

| Role | Permissions |
|---|---|
| Anonymous visitor | View the home page and log in |
| Standard user | View, create, and delete their own notes |
| Administrator | Standard user permissions, plus viewing all users and notes and deleting any note |

## Application Routes

| Method | Path | Access |
|---|---|---|
| GET | `/` | Anyone |
| GET/POST | `/login` | Anyone |
| POST | `/logout` | Authenticated users |
| GET | `/notes` | Authenticated users |
| GET | `/notes/<id>` | Owner only |
| POST | `/notes` | Authenticated users |
| POST | `/notes/<id>/delete` | Owner only |
| GET | `/admin` | Administrator only |
| POST | `/admin/notes/<id>/delete` | Administrator only |

## Application Source Files

| File | Purpose |
|---|---|
| `app.py` | Application entry point and blueprint registration |
| `auth.py` | Authentication and server-side session management |
| `routes.py` | Authorization and protected resources |
| `db.py` | SQLite schema and database connection helpers |
| `seed.py` | Database initialization and test accounts |
| `templates/` | HTML templates |
| `setup.sh` / `setup.bat` | Automated local setup |
| `docs/` | Original specifications document |

## Original Specifications

See [Team Megaspeed's Specifications Document](docs/specifications.pdf).