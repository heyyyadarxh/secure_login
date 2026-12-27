# Secure Login System
# Flask + SQLite + bcrypt + 2FA (Google Authenticator)

import io
import re
import secrets
import sqlite3
import time
from datetime import timedelta

import bcrypt
import pyotp
import qrcode
import qrcode.image.svg
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for

app = Flask(__name__)

# used to sign the session cookie. a new key is made every time the app starts
app.secret_key = secrets.token_hex(32)
app.permanent_session_lifetime = timedelta(minutes=15)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

DATABASE = "users.db"
MAX_ATTEMPTS = 5
LOCK_SECONDS = 300


# ---------- database ----------

def run_query(query, values=()):
    # values are passed separately with ? so SQL injection does not work
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    cursor = conn.execute(query, values)
    row = cursor.fetchone()
    conn.commit()
    conn.close()
    return row


def create_table():
    run_query("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            otp_secret TEXT,
            otp_enabled INTEGER DEFAULT 0,
            failed_attempts INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0
        )
    """)


def get_user(username):
    return run_query("SELECT * FROM users WHERE username = ?", (username,))


# ---------- helper functions ----------

def check_input(username, password):
    # returns an error message, or None if everything is fine
    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", username):
        return "Username must be 3-20 letters, numbers or _"
    if len(password) < 8:
        return "Password must be at least 8 characters"
    if len(password.encode()) > 72:
        return "Password is too long"  # bcrypt only supports 72 bytes
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must have at least one letter and one number"
    return None


def add_failed_attempt(user):
    attempts = user["failed_attempts"] + 1
    locked_until = 0
    if attempts >= MAX_ATTEMPTS:
        locked_until = time.time() + LOCK_SECONDS
        attempts = 0
    run_query("UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
              (attempts, locked_until, user["id"]))


def reset_attempts(user):
    run_query("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (user["id"],))


def login_user(username):
    session.clear()  # remove old session data first
    session.permanent = True
    session["username"] = username


# CSRF protection: every form sends a secret token that we check
@app.before_request
def check_csrf():
    if request.method == "POST":
        token = session.get("csrf_token")
        if not token or token != request.form.get("csrf_token"):
            abort(400, "Form expired. Go back, refresh the page and try again.")


@app.context_processor
def add_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf_token"]}


# ---------- pages ----------

@app.route("/")
def home():
    if "username" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        error = check_input(username, password)
        if error is None and password != confirm:
            error = "Passwords do not match"
        if error is None and get_user(username):
            error = "Username is already taken"

        if error:
            flash(error)
        else:
            # never save the real password, only the hash
            password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
            run_query("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                      (username, password_hash))
            flash("Account created. Please log in.")
            return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip().lower()
        password = request.form.get("password", "")
        user = get_user(username)

        if user and user["locked_until"] > time.time():
            flash("Too many wrong attempts. Try again after 5 minutes.")
        elif (user and len(password.encode()) <= 72
              and bcrypt.checkpw(password.encode(), user["password_hash"].encode())):
            if user["otp_enabled"]:
                session.clear()
                session["waiting_for_otp"] = username  # not logged in yet
                return redirect(url_for("verify_otp"))
            reset_attempts(user)
            login_user(username)
            return redirect(url_for("dashboard"))
        else:
            if user:
                add_failed_attempt(user)
            # same message for both, so nobody can guess which usernames exist
            flash("Wrong username or password")

    return render_template("login.html")


@app.route("/verify", methods=["GET", "POST"])
def verify_otp():
    username = session.get("waiting_for_otp")
    if not username:
        return redirect(url_for("login"))

    if request.method == "POST":
        user = get_user(username)
        code = request.form.get("code", "").strip()

        if user["locked_until"] > time.time():
            flash("Too many wrong attempts. Try again after 5 minutes.")
        elif pyotp.TOTP(user["otp_secret"]).verify(code, valid_window=1):
            reset_attempts(user)
            login_user(username)
            return redirect(url_for("dashboard"))
        else:
            add_failed_attempt(user)
            flash("Wrong code")

    return render_template("verify.html")


@app.route("/dashboard")
def dashboard():
    if "username" not in session:
        flash("Please log in first")
        return redirect(url_for("login"))
    user = get_user(session["username"])
    return render_template("dashboard.html", user=user)


@app.route("/setup-2fa", methods=["GET", "POST"])
def setup_2fa():
    if "username" not in session:
        return redirect(url_for("login"))
    user = get_user(session["username"])
    if user["otp_enabled"]:
        return redirect(url_for("dashboard"))

    secret = user["otp_secret"]
    if not secret:
        secret = pyotp.random_base32()
        run_query("UPDATE users SET otp_secret = ? WHERE id = ?", (secret, user["id"]))

    if request.method == "POST":
        # turn on 2FA only after the user proves the app works
        if pyotp.TOTP(secret).verify(request.form.get("code", "").strip(), valid_window=1):
            run_query("UPDATE users SET otp_enabled = 1 WHERE id = ?", (user["id"],))
            flash("2FA is now turned on")
            return redirect(url_for("dashboard"))
        flash("Wrong code, try again")

    # make the QR code
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["username"], issuer_name="SecureLogin")
    buffer = io.BytesIO()
    qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).save(buffer)
    qr_svg = buffer.getvalue().decode()
    qr_svg = qr_svg[qr_svg.find("<svg"):]  # remove the xml line at the top

    return render_template("setup_2fa.html", qr_svg=qr_svg, secret=secret)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out")
    return redirect(url_for("login"))


create_table()

if __name__ == "__main__":
    # port 5001 because Mac already uses 5000 for AirPlay
    app.run(port=5001)
