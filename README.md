# SecureNotes — CS456 Mini Project 2 (Team: Megaspeed)

A small note-keeping web app built for CS456 Mini Group Project 2. It focuses on server-side session management linking authentication and authorization.

**Team:** Peter Kenoian, Cameron Will, Cameron Hugg

## Requirements

- Python **3.9 or newer** (Windows, macOS Intel/Apple Silicon, or Linux)
- No database server needed: the app uses SQLite, which ships with Python

## Run it (one command)

**macOS / Linux**
```bash
git clone https://github.com/CameronWIll02/CS456-MP2-Megaspeed.git
cd CS456-MP2-Megaspeed
chmod +x setup.sh   # first time only
./setup.sh
```

**Windows (Command Prompt or PowerShell)**
```bat
git clone https://github.com/CameronWIll02/CS456-MP2-Megaspeed.git
cd CS456-MP2-Megaspeed
setup.bat
```

The script creates a virtual environment, installs dependencies and seeds the database with test accounts. Then it starts the server at:

### ➜ http://localhost:8000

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
