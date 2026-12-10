"""Reset the database and create the pre-seeded test accounts.

Run:  python seed.py
These credentials are intentionally public (the Part 2 audit team needs them).
"""
import os

from werkzeug.security import generate_password_hash

from db import DB_PATH, connect, init_db

USERS = [
    # username, password, role
    ("user1", "User1Pass!", "user"),
    ("user2", "User2Pass!", "user"),
    ("admin", "AdminPass!", "admin"),
]

NOTES = [
    # owner, title, body
    ("user1", "user1 grocery list", "eggs, milk, coffee"),
    ("user1", "user1 secret", "user1's private note - user2 must never see this"),
    ("user2", "user2 todo", "finish CS456 project"),
    ("user2", "user2 secret", "user2's private note - user1 must never see this"),
    ("admin", "admin memo", "quarterly audit notes"),
]


def main():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)  # fresh start every time

    conn = connect()
    init_db(conn)

    ids = {}
    for username, password, role in USERS:
        cur = conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), role),
        )
        ids[username] = cur.lastrowid

    for owner, title, body in NOTES:
        conn.execute(
            "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
            (ids[owner], title, body),
        )

    conn.commit()
    conn.close()
    print(f"Database seeded at {DB_PATH}")
    for username, password, role in USERS:
        print(f"  {role:5}  {username} / {password}")


if __name__ == "__main__":
    main()
