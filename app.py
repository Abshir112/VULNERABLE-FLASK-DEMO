"""
============================================================================
  VULNERABLE FLASK DEMO  -  Web Security Fundamentals
============================================================================
  An intentionally vulnerable web app for EDUCATIONAL use only.
  It demonstrates four classic web vulnerabilities, each with a one-click
  toggle between the VULNERABLE version and the SECURE (fixed) version:

      1. Broken Authorization  (IDOR / Broken Access Control)
      2. SSRF                  (Server-Side Request Forgery)
      3. XSS                   (Stored Cross-Site Scripting)
      4. CSRF                  (Cross-Site Request Forgery)

============================================================================
"""

import secrets
import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import (
    Flask, request, redirect, url_for, render_template,
    session, abort, Response, render_template_string
)

app = Flask(__name__)
# A fixed key is fine for a local demo so sessions survive a restart.
app.secret_key = "demo-not-secret-key-change-me"

# ---------------------------------------------------------------------------
# Fake "database" (in memory).
# ---------------------------------------------------------------------------
USERS = {
    1: {"username": "alice", "password": "alice123", "role": "user",
        "email": "alice@example.com", "balance": 1500,
        "secret_note": "Alice's diary: I still use 'password' everywhere."},
    2: {"username": "bob", "password": "bob123", "role": "user",
        "email": "bob@example.com", "balance": 40,
        "secret_note": "Bob's diary: my crypto seed phrase is taped to my monitor."},
    3: {"username": "admin", "password": "admin123", "role": "admin",
        "email": "admin@example.com", "balance": 999999,
        "secret_note": "Admin master recovery code: HUNTER2-OMEGA."},
}

# Stored guestbook comments (used by the XSS demo).
GUESTBOOK = [
    {"author": "system", "text": "Welcome! Leave a comment below."},
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def current_user():
    uid = session.get("uid")
    return USERS.get(uid)


def secure_mode(feature):
    """Per-feature toggle stored in the session. Default = vulnerable (False)."""
    return session.get(f"secure_{feature}", False)


@app.context_processor
def inject_globals():
    # Makes these available inside every template.
    return {"user": current_user(), "secure_mode": secure_mode}


@app.route("/toggle/<feature>")
def toggle(feature):
    """Flip a feature between vulnerable and secure, then go back."""
    key = f"secure_{feature}"
    session[key] = not session.get(key, False)
    return redirect(request.referrer or url_for("index"))


# ---------------------------------------------------------------------------
# Auth (intentionally minimal)
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        for uid, u in USERS.items():
            if u["username"] == username and u["password"] == password:
                session["uid"] = uid
                return redirect(url_for("index"))
        error = "Invalid credentials."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.pop("uid", None)
    return redirect(url_for("index"))


# ===========================================================================
# 1) BROKEN AUTHORIZATION  (IDOR — Insecure Direct Object Reference)
# ===========================================================================
# The account page is fetched by /account/<user_id>. A logged-in user should
# only be able to view THEIR OWN account. The vulnerable version trusts the
# id in the URL and performs no ownership check, so any logged-in user can
# read anyone else's private data just by editing the number in the URL.
# ===========================================================================
@app.route("/account/<int:user_id>")
def account(user_id):
    me = current_user()
    if not me:
        return redirect(url_for("login"))

    target = USERS.get(user_id)
    if not target:
        abort(404)

    if secure_mode("auth"):
        # SECURE: only the owner (or an admin) may view the account.
        my_uid = session.get("uid")
        if my_uid != user_id and me["role"] != "admin":
            abort(403, description="You are not authorized to view this account.")

    # VULNERABLE: no check at all — whatever id is in the URL gets returned.
    return render_template("account.html", target=target, target_id=user_id)


# ===========================================================================
# 2) SSRF  (Server-Side Request Forgery)
# ===========================================================================
# A "URL preview" tool. The server fetches a URL the user supplies. Because
# the request comes FROM the server, it can reach internal-only services the
# user's browser never could — like the /internal/metadata endpoint below,
# which only answers requests originating from localhost.
# ===========================================================================
@app.route("/internal/metadata")
def internal_metadata():
    # Simulates a cloud metadata service / internal admin API. It refuses any
    # request that doesn't come from the loopback address, so a browser on the
    # network can't reach it directly — but the server itself can.
    if request.remote_addr not in ("127.0.0.1", "::1"):
        abort(403)
    return Response(
        "INTERNAL SERVICE — NOT FOR PUBLIC ACCESS\n"
        "aws_access_key_id = AKIAFAKE1234567890\n"
        "aws_secret_access_key = wJalrFAKEsecretKEYexampledonotuse\n"
        "db_root_password = sup3r-s3cr3t-internal\n",
        mimetype="text/plain",
    )


def is_safe_url(raw_url):
    """SECURE-mode validation: only http/https, and never resolve to a
    private / loopback / link-local address."""
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https"):
        return False, "Only http/https URLs are allowed."
    host = parsed.hostname
    if not host:
        return False, "Could not parse a hostname."
    try:
        # Resolve the hostname and check EVERY address it points to.
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False, "Hostname could not be resolved."
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast):
            return False, f"Blocked: {ip} is an internal address."
    return True, "ok"


@app.route("/ssrf", methods=["GET", "POST"])
def ssrf():
    result = None
    error = None
    fetched_url = None
    if request.method == "POST":
        fetched_url = request.form.get("url", "").strip()

        if secure_mode("ssrf"):
            ok, reason = is_safe_url(fetched_url)
            if not ok:
                error = reason
                return render_template("ssrf.html", result=result,
                                       error=error, fetched_url=fetched_url)

        # VULNERABLE: blindly fetch whatever the user gave us.
        try:
            resp = requests.get(fetched_url, timeout=4)
            result = resp.text[:4000]
        except Exception as exc:
            error = f"Request failed: {exc}"

    return render_template("ssrf.html", result=result,
                           error=error, fetched_url=fetched_url)


# ===========================================================================
# 3) XSS  (Stored Cross-Site Scripting)
# ===========================================================================
# A public guestbook. The vulnerable version renders each comment as raw HTML
# (Jinja2's autoescaping is bypassed with |safe), so a comment containing
# <script> runs in the browser of everyone who views the page. The secure
# version lets Jinja2 escape the output, so the same input is shown as text.
# ===========================================================================
@app.route("/xss", methods=["GET", "POST"])
def xss():
    if request.method == "POST":
        text = request.form.get("comment", "")
        author = (current_user() or {}).get("username", "anonymous")
        GUESTBOOK.append({"author": author, "text": text})
        return redirect(url_for("xss"))
    return render_template("xss.html", comments=GUESTBOOK)


# ===========================================================================
# 4) CSRF  (Cross-Site Request Forgery)
# ===========================================================================
# "Change my email" is a state-changing POST. The vulnerable version accepts
# the request based only on the session cookie, with no anti-CSRF token — so a
# malicious page on another site can forge the request while the victim is
# logged in (see attacker/csrf_attack.html). The secure version requires a
# per-session token that the attacker's page cannot know.
# ===========================================================================
def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(16)
        session["csrf_token"] = token
    return token


@app.route("/csrf", methods=["GET", "POST"])
def csrf():
    me = current_user()
    if not me:
        return redirect(url_for("login"))

    message = None
    if request.method == "POST":
        if secure_mode("csrf"):
            # SECURE: the token must match the one stored in the session.
            sent = request.form.get("csrf_token", "")
            if not sent or sent != session.get("csrf_token"):
                abort(403, description="CSRF token missing or invalid.")

        # VULNERABLE: change the email with no token check at all.
        new_email = request.form.get("email", "").strip()
        if new_email:
            USERS[session["uid"]]["email"] = new_email
            message = f"Email changed to {new_email}"

    return render_template("csrf.html", message=message,
                           csrf_token=get_csrf_token())


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
