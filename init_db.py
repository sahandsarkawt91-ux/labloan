"""Makes labloan.db with the invented equipment, demo accounts and demo loans.

Run it again at any time to start fresh (before every demo):   python init_db.py
"""

import os
import sqlite3

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

# (code, name, how many the lab has) - invented
EQUIPMENT = [
    ("MM-01", "Digital multimeter", 4),
    ("RP-02", "Raspberry Pi 5 kit", 3),
    ("AR-03", "Arduino Uno starter kit", 5),
    ("OS-04", "Portable oscilloscope", 1),
    ("SS-05", "Soldering station", 2),
    ("BB-06", "Breadboard and jumper wires", 8),
]


def create_database(path, admin_password, student_password, data_key):
    box = Fernet(data_key)
    db = sqlite3.connect(path)
    db.execute("DROP TABLE IF EXISTS loans")
    db.execute("DROP TABLE IF EXISTS equipment")
    db.execute("DROP TABLE IF EXISTS users")
    db.execute(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, "
        "password_hash TEXT NOT NULL, role TEXT NOT NULL, phone TEXT NOT NULL)"
    )
    db.execute(
        "CREATE TABLE equipment (id INTEGER PRIMARY KEY, code TEXT NOT NULL, "
        "name TEXT NOT NULL, quantity INTEGER NOT NULL)"
    )
    db.execute(
        "CREATE TABLE loans (id INTEGER PRIMARY KEY, student_id INTEGER NOT NULL, "
        "equipment_id INTEGER NOT NULL, days INTEGER NOT NULL, reason TEXT NOT NULL, "
        "status TEXT NOT NULL, created TEXT NOT NULL)"
    )

    # Demo accounts (invented). Passwords are hashed, phone numbers encrypted.
    accounts = [
        ("labadmin", admin_password, "admin", "07501110000"),     # user 1
        ("lana", student_password, "student", "07501112222"),     # user 2
        ("dara", student_password, "student", "07701113333"),     # user 3
    ]
    for username, password, role, phone in accounts:
        db.execute(
            "INSERT INTO users (username, password_hash, role, phone) VALUES (?, ?, ?, ?)",
            (username, generate_password_hash(password), role, box.encrypt(phone.encode()).decode()),
        )

    db.executemany("INSERT INTO equipment (code, name, quantity) VALUES (?, ?, ?)", EQUIPMENT)

    # Demo loans: (student, item, days, reason, status)
    loans = [
        (2, 2, 7, "Smart greenhouse project", "pending"),       # loan 1: lana, Raspberry Pi
        (3, 4, 3, "Signals lab report", "pending"),             # loan 2: dara, oscilloscope
        (2, 1, 5, "Circuits homework", "approved"),             # loan 3: lana, multimeter
        (2, 3, 10, "Line-following robot", "pending"),          # loan 4: lana, Arduino
    ]
    db.executemany(
        "INSERT INTO loans (student_id, equipment_id, days, reason, status, created) "
        "VALUES (?, ?, ?, ?, ?, '2026-12-18')",
        loans,
    )
    db.commit()
    db.close()


if __name__ == "__main__":
    load_dotenv()
    admin_password = os.environ.get("ADMIN_PASSWORD")
    student_password = os.environ.get("STUDENT_PASSWORD")
    data_key = os.environ.get("DATA_KEY")
    if not admin_password or not student_password or not data_key:
        raise SystemExit("Missing values: check ADMIN_PASSWORD, STUDENT_PASSWORD and DATA_KEY in .env")
    create_database("labloan.db", admin_password, student_password, data_key)
    print("labloan.db is ready.")
