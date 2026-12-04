"""Run with python server.py, then open http://localhost:8000."""
import hashlib
import hmac
import html
import os
import re
import secrets
import sqlite3
import time
import unicodedata
from contextlib import closing
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from string import Template
from urllib.parse import parse_qs, urlsplit
from gmail_mail import GmailError, send_verification

ROOT = Path(__file__).resolve().parent
DATABASE = Path(os.environ.get("DATABASE_PATH", str(ROOT / "database.sqlite")))
PUBLIC_URL = os.environ.get("RENDER_EXTERNAL_URL", "").rstrip("/")
PUBLIC_HOST = urlsplit(PUBLIC_URL).netloc
if PUBLIC_URL and (not PUBLIC_HOST or PUBLIC_URL != "https://" + PUBLIC_HOST):
    raise ValueError("RENDER_EXTERNAL_URL must be an HTTPS origin.")
PORT = int(os.environ.get("PORT", "8000"))
HOST = "0.0.0.0" if PUBLIC_URL else "127.0.0.1"
WEEK = 7 * 24 * 60 * 60
COOKIE_NAME = "basic_auth_session"
COOKIE_OPTIONS = "; Path=/; HttpOnly; SameSite=Strict"
if PUBLIC_URL:
    COOKIE_OPTIONS += "; Secure"
CLEAR_COOKIE = COOKIE_NAME + "=; Max-Age=0" + COOKIE_OPTIONS
VERIFY_COOKIE = "basic_auth_verification"
VERIFY_LIFETIME = 10 * 60
CLEAR_VERIFY_COOKIE = VERIFY_COOKIE + "=; Max-Age=0" + COOKIE_OPTIONS
RESET_COOKIE = "basic_auth_reset"
CLEAR_RESET_COOKIE = RESET_COOKIE + "=; Max-Age=0" + COOKIE_OPTIONS
ADMIN_EXPORT_PASSWORD = os.environ.get("ADMIN_EXPORT_PASSWORD", "")


def initialize():
    with closing(sqlite3.connect(DATABASE)) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id),
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pending_registrations (
                token_hash TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                salt BLOB NOT NULL,
                password_hash BLOB NOT NULL,
                code_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS password_resets (
                token_hash TEXT PRIMARY KEY,
                email TEXT NOT NULL UNIQUE,
                user_id INTEGER REFERENCES users(id),
                code_hash TEXT NOT NULL,
                requested_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                verified INTEGER NOT NULL DEFAULT 0
            );
        """)


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def valid_email(email):
    return len(email) <= 254 and re.fullmatch(r"[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9.-]+\.[a-z0-9-]+", email)


def mailbox_key(email):
    address = email.strip().lower()
    name, _, domain = address.rpartition("@")
    if domain in ("gmail.com", "googlemail.com"):
        name = name.split("+", 1)[0].replace(".", "")
        return name + "@gmail.com"
    return address


def password_error(password, confirmation):
    if not 12 <= len(password) <= 128:
        return "Use a password between 12 and 128 characters."
    if not re.search(r"[A-Z]", password):
        return "Include at least one uppercase letter (A-Z)."
    if not re.search(r"[a-z]", password):
        return "Include at least one lowercase letter (a-z)."
    if not re.search(r"[0-9]", password):
        return "Include at least one number (0-9)."
    if not any(unicodedata.category(c)[0] in "PS" for c in password):
        return "Include a special character, such as !, #, or @."
    if password != confirmation:
        return "The passwords do not match."
    return ""


class AuthSite(BaseHTTPRequestHandler):
    def reply(self, status, body=b"", kind="text/plain; charset=utf-8", **headers):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for name, value in headers.items():
            if isinstance(value, tuple):
                for item in value:
                    self.send_header(name, item)
            else:
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def redirect(self, path, cookie=None):
        headers = {"Location": path}
        if cookie:
            headers["Set-Cookie"] = cookie
        self.reply(303, **headers)

    def page(self, filename, message="", status=200, **fields):
        values = {"name": "", "email": "", "message": message, "remember": "", **fields}
        source = Template((ROOT / filename).read_text(encoding="utf-8"))
        body = source.substitute({k: html.escape(v, quote=True) for k, v in values.items()})
        self.reply(status, body.encode(), "text/html; charset=utf-8")

    def allowed_host(self):
        if PUBLIC_URL:
            return self.headers.get("Host") == PUBLIC_HOST
        port = self.server.server_port
        return self.headers.get("Host") in (f"localhost:{port}", f"127.0.0.1:{port}")

    def cookie_token(self, cookie_name):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except CookieError:
            return ""
        token = cookies.get(cookie_name)
        if not token or not re.fullmatch(r"[0-9a-f]{64}", token.value):
            return ""
        return token.value

    def session_key(self, cookie_name=COOKIE_NAME):
        token = self.cookie_token(cookie_name)
        return hashlib.sha256(token.encode()).hexdigest() if token else ""

    def verification_code_hash(self, token, code):
        return hmac.new(bytes.fromhex(token), code.encode(), "sha256").hexdigest()

    def current_user(self, db):
        return db.execute("""SELECT users.* FROM sessions JOIN users ON users.id = sessions.user_id
                             WHERE token_hash = ? AND expires_at > ?""",
                          (self.session_key(), int(time.time()))).fetchone()

    def do_GET(self):
        if not self.allowed_host():
            return self.reply(403, b"Open the site using its assigned address.")
        url = urlsplit(self.path)
        if url.path == "/admin":
            if len(ADMIN_EXPORT_PASSWORD) < 32:
                return self.reply(404, b"Page not found.")
            return self.page("admin.html")
        assets = {"/style.css": "text/css", "/script.js": "text/javascript"}
        if url.path in assets:
            return self.reply(200, (ROOT / url.path[1:]).read_bytes(), assets[url.path])
        if url.path not in ("/", "/login.html", "/register.html", "/dashboard.html",
                            "/verify.html", "/forgot.html", "/reset-code.html", "/reset-password.html"):
            return self.reply(404, b"Page not found.")
        with closing(sqlite3.connect(DATABASE)) as db:
            db.row_factory = sqlite3.Row
            user = self.current_user(db)
            pending = db.execute(
                "SELECT email FROM pending_registrations WHERE token_hash=? AND expires_at>?",
                (self.session_key(VERIFY_COOKIE), int(time.time()))
            ).fetchone() if url.path == "/verify.html" else None
            if url.path == "/forgot.html":
                message = "The code expired. Request a new one." if url.query == "expired" else ""
                return self.page("forgot.html", message, email=user["email"] if user else "")
            if url.path in ("/reset-code.html", "/reset-password.html"):
                reset = db.execute(
                    "SELECT * FROM password_resets WHERE token_hash=? AND expires_at>?",
                    (self.session_key(RESET_COOKIE), int(time.time()))
                ).fetchone()
                if not reset:
                    return self.redirect("/forgot.html?expired", CLEAR_RESET_COOKIE)
                if reset["verified"]:
                    return self.page("reset-password.html") if url.path == "/reset-password.html" else self.redirect("/reset-password.html")
                if url.path == "/reset-password.html":
                    return self.redirect("/reset-code.html")
                return self.page("reset-code.html")
        if url.path == "/dashboard.html":
            if not user:
                return self.redirect("/login.html")
            return self.page("dashboard.html", name=user["name"])
        if user:
            return self.redirect("/dashboard.html")
        if url.path == "/verify.html":
            if not pending:
                return self.redirect("/register.html?expired", CLEAR_VERIFY_COOKIE)
            return self.page("verify.html", email=pending["email"])
        if url.path == "/register.html":
            message = "Registration expired. Create your account again." if url.query == "expired" else ""
            return self.page("register.html", message)
        notices = {"registered": "Email verified. You can sign in now.",
                   "changed": "Password changed. Sign in with your new password."}
        self.page("login.html", notices.get(url.query, ""))

    def do_POST(self):
        if not self.allowed_host():
            return self.reply(403, b"Open the site using its assigned address.")
        origin = PUBLIC_URL or "http://" + self.headers["Host"]
        if self.headers.get("Origin") != origin:
            return self.reply(403, b"Open the form on the site and try again.")
        if self.headers.get_content_type() != "application/x-www-form-urlencoded":
            return self.reply(415, b"Submit the form on the page.")
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 <= size <= 8192:
                return self.reply(413, b"Form is too large.")
            values = parse_qs(self.rfile.read(size).decode(), keep_blank_values=True, max_num_fields=10)
            if any(len(v) != 1 for v in values.values()):
                raise ValueError()
            form = {k: v[0] for k, v in values.items()}
        except ValueError:
            return self.reply(400, b"Invalid form.")
        # Commit each successful write before redirecting the browser.
        with closing(sqlite3.connect(DATABASE, timeout=10)) as db:
            db.row_factory = sqlite3.Row
            db.create_function("mailbox_key", 1, mailbox_key)
            if self.path == "/admin/export":
                return self.export_users(db, form)
            if self.path == "/register":
                return self.register(db, form)
            if self.path == "/verify":
                return self.verify(db, form)
            if self.path == "/forgot":
                return self.forgot(db, form)
            if self.path == "/reset-code":
                return self.reset_code(db, form)
            if self.path == "/reset-password":
                return self.reset_password(db, form)
            if self.path == "/login":
                return self.login(db, form)
            if self.path == "/logout":
                with db:
                    db.execute("DELETE FROM sessions WHERE token_hash = ?", (self.session_key(),))
                return self.redirect("/login.html", CLEAR_COOKIE)
        self.reply(404, b"Page not found.")

    def export_users(self, db, form):
        if len(ADMIN_EXPORT_PASSWORD) < 32:
            return self.reply(404, b"Page not found.")
        supplied = form.get("password", "").encode()
        if not hmac.compare_digest(supplied, ADMIN_EXPORT_PASSWORD.encode()):
            return self.page("admin.html", "Incorrect administrator password.", 403)

        # Create a separate database containing only the account directory.
        rows = db.execute("SELECT id, name, email FROM users ORDER BY id").fetchall()
        with closing(sqlite3.connect(":memory:")) as snapshot:
            snapshot.execute("""
                CREATE TABLE users (
                    id INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE
                )
            """)
            snapshot.executemany("INSERT INTO users VALUES (?, ?, ?)", rows)
            snapshot.commit()
            data = snapshot.serialize()
        self.reply(200, data, "application/vnd.sqlite3",
                   **{"Content-Disposition": 'attachment; filename="registered-users.sqlite"'})

    def register(self, db, form):
        name = form.get("name", "").strip()
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        error = password_error(password, form.get("confirm", ""))
        if not name or len(name) > 80:
            error = "Enter a name of up to 80 characters."
        elif not valid_email(email):
            error = "Enter a valid email address."
        if not error:
            salt = secrets.token_bytes(16)
            hashed_password = password_hash(password, salt)
            raw = secrets.token_hex(32)
            key = hashlib.sha256(raw.encode()).hexdigest()
            code = str(secrets.randbelow(1000000)).zfill(6)
            now = int(time.time())
            mailbox = mailbox_key(email)
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("DELETE FROM pending_registrations WHERE expires_at<=?", (now,))
                exists = db.execute("SELECT id FROM users WHERE mailbox_key(email)=?", (mailbox,)).fetchone()
                recent = db.execute("SELECT expires_at FROM pending_registrations WHERE mailbox_key(email)=? ORDER BY expires_at DESC", (mailbox,)).fetchone()
                if exists:
                    error = "This email is already registered."
                elif recent and recent["expires_at"] > now + VERIFY_LIFETIME - 60:
                    error = "A code was recently requested. Wait one minute and try again."
                else:
                    db.execute("DELETE FROM pending_registrations WHERE mailbox_key(email)=?", (mailbox,))
                    db.execute(
                        """INSERT INTO pending_registrations
                        (token_hash,email,name,salt,password_hash,code_hash,expires_at)
                        VALUES(?,?,?,?,?,?,?)""",
                        (key, email, name, salt, hashed_password,
                         self.verification_code_hash(raw, code), now + VERIFY_LIFETIME)
                    )
            if not error:
                try:
                    send_verification(email, code)
                except GmailError as gmail_error:
                    print("Gmail setup error:", gmail_error, flush=True)
                    error = "Unable to send the email. Check the Gmail configuration and try again in one minute."
                except Exception as gmail_error:
                    print("Gmail email failed:", type(gmail_error).__name__, flush=True)
                    error = "Unable to send the email. Check the Gmail configuration and try again in one minute."
                if not error:
                    cookie = VERIFY_COOKIE + "=" + raw + f"; Max-Age={VERIFY_LIFETIME}" + COOKIE_OPTIONS
                    return self.redirect("/verify.html", cookie)
        self.page("register.html", error, 422, name=name, email=email)

    def verify(self, db, form):
        key = self.session_key(VERIFY_COOKIE)
        code = form.get("code", "")
        with db:
            db.execute("BEGIN IMMEDIATE")
            pending = db.execute("SELECT * FROM pending_registrations WHERE token_hash=? AND expires_at>?",
                                 (key, int(time.time()))).fetchone()
            if not pending:
                return self.redirect("/register.html?expired", CLEAR_VERIFY_COOKIE)
            if pending["attempts"] >= 5:
                return self.page("verify.html", "Too many attempts. Start registration again.", 429, email=pending["email"])
            if not re.fullmatch(r"[0-9]{6}", code) or not hmac.compare_digest(
                self.verification_code_hash(self.cookie_token(VERIFY_COOKIE), code), pending["code_hash"]
            ):
                db.execute("UPDATE pending_registrations SET attempts=attempts+1 WHERE token_hash=?", (key,))
                return self.page("verify.html", "Incorrect verification code.", 422, email=pending["email"])
            if db.execute("SELECT id FROM users WHERE mailbox_key(email)=?", (mailbox_key(pending["email"]),)).fetchone():
                db.execute("DELETE FROM pending_registrations WHERE token_hash=?", (key,))
                return self.page("register.html", "This email is already registered.", 422,
                                 name=pending["name"], email=pending["email"])
            db.execute("INSERT INTO users(name,email,salt,password_hash) VALUES(?,?,?,?)",
                       (pending["name"], pending["email"], pending["salt"], pending["password_hash"]))
            db.execute("DELETE FROM pending_registrations WHERE token_hash=?", (key,))
        self.redirect("/login.html?registered", CLEAR_VERIFY_COOKIE)

    def login(self, db, form):
        email = form.get("email", "").strip().lower()
        password = form.get("password", "")
        remember = form.get("remember") == "yes"
        user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and hmac.compare_digest(password_hash(password, user["salt"]), user["password_hash"]):
            raw = secrets.token_hex(32)
            key = hashlib.sha256(raw.encode()).hexdigest()
            now = int(time.time())
            expires = now + (WEEK if remember else 8 * 60 * 60)
            with db:
                db.execute("DELETE FROM sessions WHERE expires_at <= ? OR token_hash = ?", (now, self.session_key()))
                # Recheck the hash in case another request just changed the password.
                added = db.execute("""INSERT INTO sessions(token_hash,user_id,expires_at)
                                      SELECT ?,id,? FROM users WHERE id = ? AND password_hash = ?""",
                                   (key, expires, user["id"], user["password_hash"])).rowcount
            if added:
                cookie = COOKIE_NAME + "=" + raw + COOKIE_OPTIONS
                if remember:
                    cookie += f"; Max-Age={WEEK}"
                return self.redirect("/dashboard.html", cookie)
        self.page("login.html", "Incorrect email or password.", 401, email=email,
                  remember="checked" if remember else "")

    def forgot(self, db, form):
        email = form.get("email", "").strip().lower()
        if not valid_email(email):
            return self.page("forgot.html", "Enter a valid email address.", 422, email=email)
        raw = secrets.token_hex(32)
        key = hashlib.sha256(raw.encode()).hexdigest()
        code = str(secrets.randbelow(1000000)).zfill(6)
        now = int(time.time())
        with db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM password_resets WHERE expires_at<=?", (now,))
            recent = db.execute("SELECT requested_at FROM password_resets WHERE email=?", (email,)).fetchone()
            if recent and recent["requested_at"] > now - 60:
                return self.page("forgot.html", "Wait one minute before requesting another code.", 429, email=email)
            user = db.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
            db.execute("DELETE FROM password_resets WHERE email=?", (email,))
            db.execute("""INSERT INTO password_resets
                          (token_hash,email,user_id,code_hash,requested_at,expires_at)
                          VALUES(?,?,?,?,?,?)""",
                       (key, email, user["id"] if user else None,
                        self.verification_code_hash(raw, code), now, now + VERIFY_LIFETIME))
        cookie = RESET_COOKIE + "=" + raw + f"; Max-Age={VERIFY_LIFETIME + 300}" + COOKIE_OPTIONS
        self.redirect("/reset-code.html", cookie)
        if user:
            try:
                send_verification(email, code, "reset")
            except GmailError as gmail_error:
                print("Gmail setup error:", gmail_error, flush=True)
            except Exception as gmail_error:
                print("Password reset email failed:", type(gmail_error).__name__, flush=True)

    def reset_code(self, db, form):
        key = self.session_key(RESET_COOKIE)
        code = form.get("code", "")
        with db:
            db.execute("BEGIN IMMEDIATE")
            reset = db.execute("SELECT * FROM password_resets WHERE token_hash=? AND expires_at>?",
                               (key, int(time.time()))).fetchone()
            if not reset:
                return self.redirect("/forgot.html?expired", CLEAR_RESET_COOKIE)
            if reset["verified"]:
                return self.redirect("/reset-password.html")
            if reset["attempts"] >= 5:
                return self.page("reset-code.html", "Too many attempts. Request a new code.", 429)
            if not re.fullmatch(r"[0-9]{6}", code) or not hmac.compare_digest(
                self.verification_code_hash(self.cookie_token(RESET_COOKIE), code), reset["code_hash"]
            ) or reset["user_id"] is None:
                db.execute("UPDATE password_resets SET attempts=attempts+1 WHERE token_hash=?", (key,))
                return self.page("reset-code.html", "Incorrect verification code.", 422)
            db.execute("UPDATE password_resets SET verified=1,expires_at=? WHERE token_hash=?",
                       (int(time.time()) + 300, key))
        self.redirect("/reset-password.html")

    def reset_password(self, db, form):
        key = self.session_key(RESET_COOKIE)
        password = form.get("password", "")
        with db:
            db.execute("BEGIN IMMEDIATE")
            reset = db.execute("SELECT * FROM password_resets WHERE token_hash=? AND verified=1 AND expires_at>?",
                               (key, int(time.time()))).fetchone()
            if not reset:
                return self.redirect("/forgot.html?expired", CLEAR_RESET_COOKIE)
            error = password_error(password, form.get("confirm", ""))
            if error:
                return self.page("reset-password.html", error, 422)
            salt = secrets.token_bytes(16)
            db.execute("UPDATE users SET salt=?,password_hash=? WHERE id=?",
                       (salt, password_hash(password, salt), reset["user_id"]))
            db.execute("DELETE FROM sessions WHERE user_id=? OR token_hash=?", (reset["user_id"], self.session_key()))
            db.execute("DELETE FROM password_resets WHERE user_id=?", (reset["user_id"],))
        self.redirect("/login.html?changed", (CLEAR_COOKIE, CLEAR_RESET_COOKIE))


if __name__ == "__main__":
    initialize()
    with ThreadingHTTPServer((HOST, PORT), AuthSite) as server:
        address = PUBLIC_URL or f"http://localhost:{PORT}"
        print(f"Open {address} in your browser. Press Ctrl+C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
