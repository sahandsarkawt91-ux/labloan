"""Tests for LabLoan. Run them with:   pytest -q

Every test gets a NEW database in a temporary folder, with the demo data from
init_db.py: labadmin (user 1), lana (user 2), dara (user 3) and loans 1 to 4.
Loan 2 belongs to dara; loans 1, 3 and 4 belong to lana.
"""

import os
import re
import sqlite3
import subprocess
import sys

import pytest
from cryptography.fernet import Fernet

# Test keys only. They are set BEFORE the app is imported, and load_dotenv()
# never overwrites a value that is already set, so the real .env is not used.
# In the pipeline SECRET_KEY comes from the GitHub repository secret, so we keep it.
os.environ.setdefault("SECRET_KEY", "pytest-only-secret-key-not-a-real-one")
os.environ["DATA_KEY"] = Fernet.generate_key().decode()

import init_db                      # noqa: E402  (must come after the keys)
from app import app                 # noqa: E402

ADMIN_PASSWORD = "admin-test-password-0001"
STUDENT_PASSWORD = "student-test-password-0001"


@pytest.fixture
def client(tmp_path):
    db_path = str(tmp_path / "test.db")
    init_db.create_database(db_path, ADMIN_PASSWORD, STUDENT_PASSWORD, os.environ["DATA_KEY"])
    app.config.update(DATABASE=db_path, RBAC_ON=True, CSRF_ON=True, FRAME_GUARD_ON=True)
    return app.test_client()


# ---------- helpers ----------
def token_from(page):
    """Read the hidden CSRF token from a page, like a browser would."""
    return re.search(rb'name="csrf_token" value="([0-9a-f]+)"', page.data).group(1).decode()


def login(client, username, password):
    page = client.get("/login")
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf_token": token_from(page)})


def post_with_token(client, url, data):
    """Send a form the normal way: with the token from one of our pages."""
    data["csrf_token"] = token_from(client.get("/login"))
    return client.post(url, data=data)


def loan_status(loan_id):
    db = sqlite3.connect(app.config["DATABASE"])
    status = db.execute("SELECT status FROM loans WHERE id = ?", (loan_id,)).fetchone()[0]
    db.close()
    return status


def read_user(username):
    db = sqlite3.connect(app.config["DATABASE"])
    row = db.execute("SELECT password_hash, role, phone FROM users WHERE username = ?",
                     (username,)).fetchone()
    db.close()
    return row


# ---------- the app works ----------
def test_home_page_lists_the_equipment(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"Raspberry Pi 5 kit" in r.data


def test_student_can_log_in_and_request_an_item(client):
    assert login(client, "lana", STUDENT_PASSWORD).status_code == 302
    r = post_with_token(client, "/loans/new", {"equipment_id": "6", "days": "4", "reason": "Week 9 lab"})
    assert r.status_code == 302
    assert loan_status(5) == "pending"
    assert b"Breadboard and jumper wires" in client.get("/loans").data


def test_admin_can_approve_a_request(client):
    login(client, "labadmin", ADMIN_PASSWORD)
    r = post_with_token(client, "/admin/loans/1/decide", {"action": "approve"})
    assert r.status_code == 302
    assert loan_status(1) == "approved"


def test_admin_cannot_approve_when_none_are_left(client):
    login(client, "labadmin", ADMIN_PASSWORD)
    post_with_token(client, "/admin/loans/2/decide", {"action": "approve"})   # the only oscilloscope
    client.post("/logout", data={"csrf_token": token_from(client.get("/admin"))})
    login(client, "lana", STUDENT_PASSWORD)
    post_with_token(client, "/loans/new", {"equipment_id": "4", "days": "2", "reason": "Signals"})
    client.post("/logout", data={"csrf_token": token_from(client.get("/loans"))})
    login(client, "labadmin", ADMIN_PASSWORD)
    r = post_with_token(client, "/admin/loans/5/decide", {"action": "approve"})
    assert r.status_code == 400
    assert loan_status(5) == "pending"


# ---------- Week 3: allowlist validation ----------
def test_bad_registration_values_are_refused(client):
    good = {"username": "rawa", "password": "a-long-enough-password", "phone": "07501234567"}
    for field, bad_value in [("username", "Rawa!"), ("username", "ab"), ("password", "short"),
                             ("phone", "0750123456"), ("phone", "075012345678"),
                             ("phone", "+9647501234567")]:
        data = dict(good)
        data[field] = bad_value
        assert post_with_token(client, "/register", data).status_code == 400
    assert read_user("rawa") is None
    assert post_with_token(client, "/register", good).status_code == 302


def test_bad_loan_values_are_refused(client):
    login(client, "lana", STUDENT_PASSWORD)
    bad_forms = [
        {"equipment_id": "99", "days": "3", "reason": "No such item"},
        {"equipment_id": "1 OR 1=1", "days": "3", "reason": "Not an id"},
        {"equipment_id": "1", "days": "0", "reason": "Too few days"},
        {"equipment_id": "1", "days": "15", "reason": "Too many days"},
        {"equipment_id": "1", "days": "3x", "reason": "Not a number"},
        {"equipment_id": "1", "days": "3", "reason": "<script>alert(1)</script>"},
        {"equipment_id": "1", "days": "3", "reason": "ok"},
    ]
    for form in bad_forms:
        assert post_with_token(client, "/loans/new", form).status_code == 400
    db = sqlite3.connect(app.config["DATABASE"])
    assert db.execute("SELECT COUNT(*) FROM loans").fetchone()[0] == 4    # nothing saved
    db.close()


def test_admin_action_must_be_on_the_allowlist(client):
    login(client, "labadmin", ADMIN_PASSWORD)
    assert post_with_token(client, "/admin/loans/1/decide", {"action": "delete"}).status_code == 400
    assert post_with_token(client, "/admin/loans/1/decide", {"action": "return"}).status_code == 400
    assert loan_status(1) == "pending"


def test_ids_in_the_url_must_be_digits(client):
    login(client, "lana", STUDENT_PASSWORD)
    assert client.get("/loans/abc").status_code == 404
    assert client.get("/loans/99999999999999999999999").status_code == 404
    assert client.get("/loans/999").status_code == 404


# ---------- Week 3: parameterized queries ----------
def test_sql_injection_in_login_does_not_work(client):
    r = login(client, "labadmin' --", "anything")
    assert r.status_code == 401
    assert b"Wrong username or password" in r.data


def test_apostrophe_is_stored_as_data_not_sql(client):
    login(client, "lana", STUDENT_PASSWORD)
    post_with_token(client, "/loans/new", {"equipment_id": "1", "days": "2", "reason": "Ma'ruf's robot"})
    r = client.get("/loans/5")
    assert r.status_code == 200
    assert b"Ma&#39;ruf&#39;s robot" in r.data      # saved exactly, and encoded on the way out


# ---------- Week 4: debug off, one error page, safe logging ----------
def test_error_page_shows_no_details(client):
    def broken():
        raise RuntimeError("secret internal detail")
    app.view_functions["home"], real_home = broken, app.view_functions["home"]
    try:
        r = client.get("/")
    finally:
        app.view_functions["home"] = real_home
    assert r.status_code == 500
    assert b"Something went wrong" in r.data
    assert b"secret internal detail" not in r.data
    assert b"Traceback" not in r.data
    assert app.debug is False


def test_unknown_page_uses_our_error_page(client):
    r = client.get("/no-such-page")
    assert r.status_code == 404
    assert b"Error 404" in r.data


def test_log_has_the_event_but_never_the_password(client, caplog):
    login(client, "lana", "a-wrong-password-typed-here")
    assert "LOGIN FAILED" in caplog.text
    assert "a-wrong-password-typed-here" not in caplog.text


# ---------- Week 5: secrets in .env, one encrypted field ----------
def test_app_refuses_to_start_without_its_keys():
    env = dict(os.environ, SECRET_KEY="", DATA_KEY="")
    result = subprocess.run([sys.executable, "-c", "import app"], env=env,
                            cwd=os.path.dirname(os.path.abspath(__file__)),
                            capture_output=True, text=True)
    assert result.returncode != 0
    assert "Missing secrets" in result.stderr


def test_phone_number_is_encrypted_in_the_database(client):
    post_with_token(client, "/register", {"username": "rawa", "password": "a-long-enough-password",
                                          "phone": "07509998877"})
    phone = read_user("rawa")[2]
    assert phone.startswith("gAAAA")
    assert "07509998877" not in phone


def test_admin_sees_the_decrypted_phone_number(client):
    login(client, "labadmin", ADMIN_PASSWORD)
    r = client.get("/admin/loans/2")
    assert b"07701113333" in r.data


# ---------- Week 6: hashed passwords, secure session, logout ----------
def test_password_is_stored_as_a_salted_slow_hash(client):
    post_with_token(client, "/register", {"username": "rawa", "password": "a-long-enough-password",
                                          "phone": "07501234567"})
    password_hash = read_user("rawa")[0]
    assert password_hash.startswith("scrypt:")
    assert "a-long-enough-password" not in password_hash
    assert password_hash != read_user("lana")[0]


def test_session_cookie_is_httponly_secure_and_samesite(client):
    r = login(client, "lana", STUDENT_PASSWORD)
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie


def test_logout_ends_the_session(client):
    login(client, "lana", STUDENT_PASSWORD)
    assert client.get("/loans").status_code == 200
    client.post("/logout", data={"csrf_token": token_from(client.get("/loans"))})
    r = client.get("/loans")
    assert r.status_code == 302
    assert "/login" in r.headers["Location"]


def test_nobody_can_register_as_admin(client):
    post_with_token(client, "/register", {"username": "rawa", "password": "a-long-enough-password",
                                          "phone": "07501234567", "role": "admin"})
    assert read_user("rawa")[1] == "student"


# ---------- Each student sees only their own loans ----------
def test_student_sees_only_their_own_loans(client):
    login(client, "lana", STUDENT_PASSWORD)
    r = client.get("/loans")
    # Look for the links to each loan (an item name is also in the "Ask for an item" list)
    assert b'href="/loans/1"' in r.data              # lana's own loan
    assert b'href="/loans/2"' not in r.data          # dara's loan is not there


def test_student_cannot_open_someone_elses_loan(client, caplog):
    login(client, "lana", STUDENT_PASSWORD)
    r = client.get("/loans/2")
    assert r.status_code == 403
    assert b"Signals lab report" not in r.data
    assert "DENIED: user 2 asked for loan 2" in caplog.text


def test_student_cannot_cancel_someone_elses_loan(client):
    login(client, "lana", STUDENT_PASSWORD)
    assert post_with_token(client, "/loans/2/cancel", {}).status_code == 403
    assert loan_status(2) == "pending"
    assert post_with_token(client, "/loans/1/cancel", {}).status_code == 302   # her own: allowed
    assert loan_status(1) == "cancelled"


def test_pages_need_a_login(client):
    for url in ["/loans", "/loans/1", "/admin", "/admin/loans/1"]:
        r = client.get(url)
        assert r.status_code == 302
        assert "/login" in r.headers["Location"]


# ---------- New concept 1: role-based access control ----------
def test_rbac_off_student_can_approve_her_own_request(client):
    app.config["RBAC_ON"] = False
    login(client, "lana", STUDENT_PASSWORD)
    assert client.get("/admin").status_code == 200
    post_with_token(client, "/admin/loans/1/decide", {"action": "approve"})
    assert loan_status(1) == "approved"           # the attack works


def test_rbac_on_student_is_refused(client, caplog):
    login(client, "lana", STUDENT_PASSWORD)
    assert client.get("/admin").status_code == 403
    assert post_with_token(client, "/admin/loans/1/decide", {"action": "approve"}).status_code == 403
    assert loan_status(1) == "pending"            # the attack is blocked
    assert "DENIED: user 2 tried to use the admin desk" in caplog.text


def test_rbac_on_admin_still_gets_in(client):
    login(client, "labadmin", ADMIN_PASSWORD)
    assert client.get("/admin").status_code == 200


# ---------- New concept 2: CSRF token ----------
def test_csrf_off_forged_approve_works(client):
    app.config["CSRF_ON"] = False
    login(client, "labadmin", ADMIN_PASSWORD)
    r = client.post("/admin/loans/1/decide", data={"action": "approve"})    # no token, like demos/forged_approve.html
    assert r.status_code == 302
    assert loan_status(1) == "approved"           # the attack works


def test_csrf_on_forged_approve_is_blocked(client, caplog):
    login(client, "labadmin", ADMIN_PASSWORD)
    assert client.post("/admin/loans/1/decide", data={"action": "approve"}).status_code == 400
    assert client.post("/admin/loans/1/decide",
                       data={"action": "approve", "csrf_token": "0" * 32}).status_code == 400
    assert loan_status(1) == "pending"            # the attack is blocked
    assert "CSRF BLOCKED" in caplog.text


def test_csrf_on_empty_token_is_not_accepted(client):
    # A new visitor has no token in the session yet: an empty token must not count as a match
    assert client.post("/login", data={"username": "lana", "password": STUDENT_PASSWORD,
                                       "csrf_token": ""}).status_code == 400


# ---------- New concept 3: clickjacking protection ----------
def test_frame_guard_off_pages_can_be_framed(client):
    app.config["FRAME_GUARD_ON"] = False
    r = client.get("/")
    assert "X-Frame-Options" not in r.headers
    assert "Content-Security-Policy" not in r.headers


def test_frame_guard_on_every_page_refuses_frames(client):
    login(client, "labadmin", ADMIN_PASSWORD)
    for url in ["/", "/login", "/admin", "/admin/loans/4", "/no-such-page"]:
        r = client.get(url)
        assert r.headers["X-Frame-Options"] == "DENY"
        assert r.headers["Content-Security-Policy"] == "frame-ancestors 'none'"
