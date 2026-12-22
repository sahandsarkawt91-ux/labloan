"""LabLoan: students ask to borrow lab equipment, and a lab admin approves or rejects
each request. Every student sees only their own loans.

Secure Software Development mini project, UKH, CS-CS Sec 2.
Sahand Sarkawt & Mustafa Mohammad. Invented data only, localhost only.
"""

import hmac
import logging
import os
import re
import secrets
import sqlite3
from datetime import date, timedelta

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash


# ---------------------------------------------------------------------------
# Week 5: secrets come from .env, never from the code. No keys = no start.
# ---------------------------------------------------------------------------
load_dotenv()
SECRET_KEY = os.environ.get("SECRET_KEY")   # signs the session cookie (Week 6)
DATA_KEY = os.environ.get("DATA_KEY")       # Fernet key for the phone numbers
if not SECRET_KEY or not DATA_KEY:
    raise SystemExit("Missing secrets: copy .env.example to .env and fill it in")
box = Fernet(DATA_KEY)

app = Flask(__name__)
app.secret_key = SECRET_KEY
app.logger.setLevel(logging.INFO)           # Week 4: show INFO lines too
app.config["DATABASE"] = "labloan.db"

# Week 6: a safe session cookie
app.config["SESSION_COOKIE_HTTPONLY"] = True    # JavaScript cannot read it
app.config["SESSION_COOKIE_SECURE"] = True      # only over HTTPS (browsers allow localhost)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"   # not sent with most requests from other sites
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)


# The three new concepts each have a switch in .env: 1 = defence ON, 0 = OFF.
# Only an exact 0 turns a defence off, so a typo keeps it safely ON.
def switch(name):
    return os.environ.get(name, "1").strip() != "0"


app.config["RBAC_ON"] = switch("RBAC_ON")                  # new concept 1
app.config["CSRF_ON"] = switch("CSRF_ON")                  # new concept 2
app.config["FRAME_GUARD_ON"] = switch("FRAME_GUARD_ON")    # new concept 3


# ---------------------------------------------------------------------------
# Week 3: allowlists. We describe what IS allowed and refuse everything else.
# ---------------------------------------------------------------------------
USERNAME_RULE = r"[a-z][a-z0-9]{2,19}"      # 3 to 20 small letters or digits
PHONE_RULE = r"07[0-9]{9}"                  # a mobile number like 07501234567
DAYS_RULE = r"[0-9]{1,2}"                   # the shape; the range 1 to 14 is checked after
REASON_RULE = r"[A-Za-z0-9 .,'()-]{3,80}"   # short plain text (the ' is allowed: Ma'ruf)
ID_RULE = r"[0-9]{1,6}"                     # ids in URLs and forms

# What the admin may do with a loan, depending on its status now
ALLOWED_ACTIONS = {"pending": ["approve", "reject"], "approved": ["return"]}
NEW_STATUS = {"approve": "approved", "reject": "rejected", "return": "returned"}


# ---------------------------------------------------------------------------
# Database (Week 3): one connection per request, closed at the end of it
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:                       # g lives for one request only
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row      # lets us write row["name"]
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def current_user():
    """Who is logged in? The role is read from the database, never from the browser."""
    user_id = session.get("user_id")
    if user_id is None:
        return None
    return get_db().execute(
        "SELECT id, username, role FROM users WHERE id = ?", (user_id,)
    ).fetchone()


def equipment_list():
    """Every item, with how many are free (quantity minus the approved loans)."""
    db = get_db()
    items = []
    for row in db.execute("SELECT id, code, name, quantity FROM equipment ORDER BY id"):
        lent = db.execute(
            "SELECT COUNT(*) FROM loans WHERE equipment_id = ? AND status = 'approved'",
            (row["id"],),
        ).fetchone()[0]
        items.append({"id": row["id"], "code": row["code"], "name": row["name"],
                      "quantity": row["quantity"], "free": row["quantity"] - lent})
    return items


def find_loan(loan_id):
    """Week 3: the id must be 1 to 6 digits. No such loan = 404."""
    if not re.fullmatch(ID_RULE, loan_id):
        abort(404)
    loan = get_db().execute(
        "SELECT loans.id, loans.student_id, loans.equipment_id, loans.days, loans.reason, "
        "loans.status, loans.created, equipment.name AS item, users.username, users.phone "
        "FROM loans JOIN equipment ON equipment.id = loans.equipment_id "
        "JOIN users ON users.id = loans.student_id WHERE loans.id = ?",
        (int(loan_id),),
    ).fetchone()
    if loan is None:
        abort(404)
    return loan


def get_own_loan(user, loan_id):
    """Week 2: a student may only touch their OWN loan. Someone else's = 403."""
    loan = find_loan(loan_id)
    if loan["student_id"] != user["id"]:
        app.logger.warning("DENIED: user %s asked for loan %s", user["id"], loan_id)
        abort(403)
    return loan


# ---------------------------------------------------------------------------
# New concept 1: role-based access control (student vs admin)
# ---------------------------------------------------------------------------
def require_admin(user):
    """Only the admin role may use the admin desk. Anyone else gets 403."""
    if app.config["RBAC_ON"] and user["role"] != "admin":
        app.logger.warning("DENIED: user %s tried to use the admin desk", user["id"])
        abort(403)


# ---------------------------------------------------------------------------
# New concept 2: CSRF token, written by hand (no library)
# ---------------------------------------------------------------------------
def csrf_token():
    """One random secret per session. Every form sends it back in a hidden field."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.before_request
def check_csrf_token():
    """Runs before every route. A POST without the right token is refused."""
    if request.method == "POST" and app.config["CSRF_ON"]:
        expected = session.get("csrf")
        sent = request.form.get("csrf_token", "")
        if not expected or not hmac.compare_digest(sent, expected):
            app.logger.warning("CSRF BLOCKED: token missing or wrong on %s", request.endpoint)
            abort(400)


# ---------------------------------------------------------------------------
# New concept 3: clickjacking protection (security headers)
# ---------------------------------------------------------------------------
@app.after_request
def add_frame_guard(response):
    """Tell the browser: never show our pages inside a frame on another page."""
    if app.config["FRAME_GUARD_ON"]:
        response.headers["X-Frame-Options"] = "ALLOWALL"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'"
    return response


@app.context_processor
def add_to_every_template():
    """Every template can use {{ user }} and {{ csrf_token() }}."""
    try:
        user = current_user()
    except sqlite3.Error:       # a broken database must not break the error page too
        user = None
    return {"user": user, "csrf_token": csrf_token}


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("home.html", items=equipment_list())


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    phone = request.form.get("phone", "")
    if not re.fullmatch(USERNAME_RULE, username):
        return render_template("register.html", error="Username: 3 to 20 small letters or digits, starting with a letter."), 400
    if not 15 <= len(password) <= 64:
        return render_template("register.html", error="Password: 15 to 64 characters."), 400
    if not re.fullmatch(PHONE_RULE, phone):
        return render_template("register.html", error="Phone: 11 digits starting with 07."), 400
    db = get_db()
    if db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
        return render_template("register.html", error="That username is taken."), 400
    # Week 6: salted, slow scrypt hash. Week 5: the phone number is encrypted.
    # The role is always "student": nobody can choose "admin" in a form.
    db.execute(
        "INSERT INTO users (username, password_hash, role, phone) VALUES (?, ?, 'student', ?)",
        (username, generate_password_hash(password), box.encrypt(phone.encode()).decode()),
    )
    db.commit()
    app.logger.info("REGISTERED: new student %s", username)
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    user = None
    if re.fullmatch(USERNAME_RULE, username):
        user = get_db().execute(
            "SELECT id, role, password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
    # One message for both mistakes, so nobody can find out which usernames exist
    if user is None or not check_password_hash(user["password_hash"], password):
        app.logger.warning("LOGIN FAILED")
        return render_template("login.html", error="Wrong username or password."), 401
    session.clear()                 # Week 6: a fresh session at every login
    session["user_id"] = user["id"]
    session.permanent = True        # ends after 30 minutes
    app.logger.info("LOGIN OK: user %s", user["id"])
    if user["role"] == "admin":
        return redirect(url_for("admin_desk"))
    return redirect(url_for("my_loans"))


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


def show_my_loans(user, error=None, code=200):
    """The student's page: ONLY their own loans (WHERE student_id = ?)."""
    loans = get_db().execute(
        "SELECT loans.id, equipment.name AS item, loans.days, loans.status, loans.created "
        "FROM loans JOIN equipment ON equipment.id = loans.equipment_id "
        "WHERE loans.student_id = ? ORDER BY loans.id DESC",
        (user["id"],),
    ).fetchall()
    return render_template("loans.html", loans=loans, items=equipment_list(), error=error), code


@app.route("/loans")
def my_loans():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    return show_my_loans(user)


@app.route("/loans/new", methods=["POST"])
def new_loan():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    equipment_id = request.form.get("equipment_id", "")
    days = request.form.get("days", "")
    reason = request.form.get("reason", "")
    if not re.fullmatch(ID_RULE, equipment_id) or get_db().execute(
            "SELECT id FROM equipment WHERE id = ?", (int(equipment_id),)).fetchone() is None:
        return show_my_loans(user, "Choose an item from the list.", 400)
    if not re.fullmatch(DAYS_RULE, days) or not 1 <= int(days) <= 14:
        return show_my_loans(user, "Days: a whole number from 1 to 14.", 400)
    if not re.fullmatch(REASON_RULE, reason):
        return show_my_loans(user, "Reason: 3 to 80 letters, digits, spaces or . , ' ( ) -", 400)
    db = get_db()
    cursor = db.execute(
        "INSERT INTO loans (student_id, equipment_id, days, reason, status, created) "
        "VALUES (?, ?, ?, ?, 'pending', ?)",
        (user["id"], int(equipment_id), int(days), reason, date.today().isoformat()),
    )
    db.commit()
    app.logger.info("REQUESTED: loan %s by user %s", cursor.lastrowid, user["id"])
    return redirect(url_for("my_loans"))


@app.route("/loans/<loan_id>")
def loan_detail(loan_id):
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    loan = get_own_loan(user, loan_id)
    return render_template("loan.html", loan=loan)


@app.route("/loans/<loan_id>/cancel", methods=["POST"])
def cancel_loan(loan_id):
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    loan = get_own_loan(user, loan_id)
    if loan["status"] != "pending":
        abort(400)                  # only a pending request can be cancelled
    db = get_db()
    db.execute("UPDATE loans SET status = 'cancelled' WHERE id = ?", (loan["id"],))
    db.commit()
    app.logger.info("CANCELLED: loan %s by user %s", loan["id"], user["id"])
    return redirect(url_for("my_loans"))


@app.route("/admin")
def admin_desk():
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    require_admin(user)
    query = ("SELECT loans.id, users.username, equipment.name AS item, loans.days, "
             "loans.status, loans.created FROM loans "
             "JOIN users ON users.id = loans.student_id "
             "JOIN equipment ON equipment.id = loans.equipment_id ")
    db = get_db()
    waiting = db.execute(query + "WHERE loans.status = 'pending' ORDER BY loans.id").fetchall()
    others = db.execute(query + "WHERE loans.status != 'pending' ORDER BY loans.id DESC").fetchall()
    return render_template("admin.html", waiting=waiting, others=others, items=equipment_list())


def show_review(loan, error=None, code=200):
    """One request, with the student's phone number decrypted for the admin."""
    phone = box.decrypt(loan["phone"].encode()).decode()
    free = 0
    for item in equipment_list():
        if item["id"] == loan["equipment_id"]:
            free = item["free"]
    actions = ALLOWED_ACTIONS.get(loan["status"], [])
    return render_template("review.html", loan=loan, phone=phone, free=free,
                           actions=actions, error=error), code


@app.route("/admin/loans/<loan_id>")
def review_loan(loan_id):
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    require_admin(user)
    return show_review(find_loan(loan_id))


@app.route("/admin/loans/<loan_id>/decide", methods=["POST"])
def decide_loan(loan_id):
    user = current_user()
    if user is None:
        return redirect(url_for("login"))
    require_admin(user)
    loan = find_loan(loan_id)
    action = request.form.get("action", "")
    # Allowlist: only the actions that make sense for this status
    if action not in ALLOWED_ACTIONS.get(loan["status"], []):
        abort(400)
    if action == "approve":
        for item in equipment_list():
            if item["id"] == loan["equipment_id"] and item["free"] < 1:
                return show_review(loan, "None left: every one of these is out on loan.", 400)
    db = get_db()
    db.execute("UPDATE loans SET status = ? WHERE id = ?", (NEW_STATUS[action], loan["id"]))
    db.commit()
    app.logger.info("DECIDED: loan %s is now %s (by user %s)", loan["id"], NEW_STATUS[action], user["id"])
    return redirect(url_for("admin_desk"))


# ---------------------------------------------------------------------------
# Week 4: one error page, a short safe message, never the details
# ---------------------------------------------------------------------------
@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, message="That request was not accepted."), 400


@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="You are not allowed to do that."), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found."), 404


@app.errorhandler(405)
def wrong_method(e):
    return render_template("error.html", code=405, message="That is not allowed here."), 405


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", code=500, message="Something went wrong."), 500


if __name__ == "__main__":
    if not os.path.exists(app.config["DATABASE"]):
        raise SystemExit("No database yet: run  python init_db.py  first")
    app.run()                       # Week 4: debug stays OFF
