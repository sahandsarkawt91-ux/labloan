# LabLoan

A small Flask web app where university students ask to borrow lab equipment (like a
multimeter or a Raspberry Pi) and a lab admin approves or rejects each request.
Every student sees only their own loans.

Secure Software Development mini project, UKH, CS-CS Sec 2 –
Sahand Sarkawt & Mustafa Mohammad. **Invented data only. Test only on localhost.**

Built with Python, Flask, Jinja, SQLite and pytest, as in our labs. No JavaScript.

## Run it (Windows PowerShell, in this folder)

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env      # then open .env and fill in your own values
python init_db.py           # makes labloan.db with the demo data
python app.py               # then open http://localhost:5000
```

Make the two keys for `.env`:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"                                  # SECRET_KEY
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"  # DATA_KEY
```

Always open **http://localhost:5000** (the word localhost). The session cookie is `Secure`,
and browsers send Secure cookies over plain http only to localhost.

To start again with fresh demo data: stop the app (Ctrl+C), run `python init_db.py`, start it again.

## Test accounts (invented)

| Username | Role    | Password                              | Loans |
|----------|---------|---------------------------------------|-------|
| labadmin | admin   | `ADMIN_PASSWORD` in your `.env`       | –     |
| lana     | student | `STUDENT_PASSWORD` in your `.env`     | 1, 3, 4 |
| dara     | student | `STUDENT_PASSWORD` in your `.env`     | 2     |

You can also register new student accounts at `/register`.

## Run the tests

```powershell
pytest -q        # 32 passed
```

The tests make their own database and keys, so they also work without a `.env`.

## Routes

| Route | What it does | Who |
|---|---|---|
| `/` | Equipment list and how many are free | everyone |
| `/register` | Create a student account | everyone |
| `/login`, `/logout` | Log in, log out (logout is a POST) | everyone |
| `/loans` | My loans + the form to ask for an item | student (own loans only) |
| `/loans/new` | Send a request (POST) | student |
| `/loans/<id>` | One of my loans | its owner only (else 403) |
| `/loans/<id>/cancel` | Cancel my pending request (POST) | its owner only |
| `/admin` | Admin desk: requests waiting, all loans | admin only |
| `/admin/loans/<id>` | Review one request (phone number decrypted) | admin only |
| `/admin/loans/<id>/decide` | Approve, reject or mark returned (POST) | admin only |

## Security controls

| Control (week) | Where |
|---|---|
| Allowlist validation (W3) | `USERNAME_RULE`, `PHONE_RULE`, `DAYS_RULE` + range 1–14, `REASON_RULE`, `ID_RULE`, `ALLOWED_ACTIONS` with `re.fullmatch` |
| Parameterized queries (W3) | every `execute("... = ?", (value,))` |
| Output encoding (W4) | Jinja escapes every `{{ }}`; no `|safe` anywhere |
| Debug off, one error page, safe logging (W4) | `app.run()`, `error.html` + 5 error handlers, `app.logger` logs events, never passwords or typed text |
| Secrets in .env, one encrypted field (W5) | `SECRET_KEY`, `DATA_KEY` via `load_dotenv()`; the phone number is Fernet-encrypted; no keys = no start |
| Hashed passwords, secure session, logout (W6) | `generate_password_hash` (scrypt), HttpOnly + Secure + SameSite=Lax cookie, 30 minutes, `session.clear()` at login and logout |
| Own data only (W2) | `WHERE loans.student_id = ?`; `get_own_loan()` answers 403 and logs DENIED |

## The three new concepts and their switches

Each one has a switch in `.env`: `1` = defence ON, `0` = OFF. Only an exact `0` turns it off.
After changing a switch, restart the app (Ctrl+C, `python app.py`). Set them back to 1 after a demo.

| Concept | Switch | Stops |
|---|---|---|
| 1. Role-based access control (student vs admin) | `RBAC_ON` | a student using the admin desk to approve her own request |
| 2. CSRF token (hand-written, no library) | `CSRF_ON` | another page making the admin's browser send "approve" |
| 3. Clickjacking protection (`X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`) | `FRAME_GUARD_ON` | another page hiding LabLoan in an invisible frame and stealing the admin's click |

### The attack demos

Serve the demo pages from a second terminal (in this folder):

```powershell
python -m http.server 8000 --bind 127.0.0.1 --directory demos
```

1. **RBAC**: log in as `lana`, type `http://localhost:5000/admin` in the address bar.
   ON: Error 403 and `DENIED: user 2 tried to use the admin desk` in the terminal.
   OFF: lana sees the admin desk and can approve her own loan.
2. **CSRF**: log in as `labadmin`, then open `http://localhost:8000/forged_approve.html`.
   ON: Error 400 and `CSRF BLOCKED` in the terminal; loan 1 stays pending.
   OFF: loan 1 is approved without the admin clicking anything.
3. **Clickjacking**: log in as `labadmin`, open `http://localhost:8000/clickjack.html`, click VOTE.
   Tick "Show the hidden page" to show the class the hidden frame.
   ON: the frame is empty (the browser refuses to show LabLoan in it); nothing happens.
   OFF: the click lands on LabLoan's Approve button and loan 4 is approved.

Do each demo ON first, then OFF (the OFF demo changes the data), then run `python init_db.py`.

## The pipeline (GitHub Actions)

`.github/workflows/ci.yml` runs pytest after every push and on every pull request.
`SECRET_KEY` comes from a GitHub repository secret. `main` is protected: a change needs
a pull request, 1 approval and a green `test` check.

## Run it with Docker

Fill in `.env` first (see above, no quotes). Then, in this folder:

```
docker build -t myapp:v1 .
docker run --rm -p 5000:5000 --env-file .env myapp:v1
```

Open **http://localhost:5000**. Stop it with Ctrl+C. Every start makes fresh demo data.
On a Mac, AirPlay Receiver also uses port 5000: turn it off first in
System Settings > General > AirDrop & Handoff.

## Run it on Kubernetes (Docker Desktop)

```
kubectl create secret generic labloan-secrets --from-env-file=.env
kubectl apply -f deployment.yaml -f service.yaml
kubectl get pods                               # 2 Pods, both Running
kubectl port-forward service/labloan 5000:5000 # then open http://localhost:5000
kubectl delete pod <one-pod-name>              # Kubernetes starts a new one
```

Each Pod has its own SQLite file with its own demo data.
To remove everything: `kubectl delete -f deployment.yaml -f service.yaml` and
`kubectl delete secret labloan-secrets`.
