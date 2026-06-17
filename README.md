# Web Attacks Flask Demo Lab

A tiny, intentionally vulnerable Flask web app for a **web security
fundamentals** course. It demonstrates four classic web vulnerabilities, and
each one has a **one-click toggle** between the *vulnerable* version and the
*fixed* version so you can show the attack working and then show the fix
blocking it.

| # | Vulnerability | Page |
|---|---------------|------|
| 01 | Broken Authorization (IDOR / Broken Access Control) | `/account/<id>` |
| 02 | SSRF — Server-Side Request Forgery | `/ssrf` |
| 03 | Stored XSS — Cross-Site Scripting | `/xss` |
| 04 | CSRF — Cross-Site Request Forgery | `/csrf` |

> ⚠️ **For local learning only.** This app is deliberately insecure. Run it on
> `127.0.0.1` and never deploy it to a public server.

---

## Setup

Requires Python 3.9+.

```bash
# 1. create a virtual environment
python -m venv venv

# Windows: 
venv\Scripts\activate

# Mac/Linux:
source venv/bin/activate          


# 2. install dependencies
pip install -r requirements.txt

# 3. run it
python app.py
```

Open <http://127.0.0.1:5000> in your browser.

**Demo accounts:** `alice`/`alice123`, `bob`/`bob123`, `admin`/`admin123`.

---

## The four demos

### 01 — Broken Authorization (IDOR)
Log in as **bob**, then visit `/account/2` (your own account). Now change the
URL to `/account/1` or `/account/3` — you can read Alice's and the admin's
private data. The server never checks that the record belongs to you. Click
**Apply the fix** and the same URLs return `403 Forbidden`.

### 02 — SSRF
The app runs an internal-only endpoint at `/internal/metadata` that refuses
direct browser requests (open it and you get `403`). On the **URL Preview** page,
paste `http://127.0.0.1:5000/internal/metadata` — the *server* fetches it for
you and leaks fake cloud credentials. **Apply the fix** and the URL is rejected
because it resolves to a loopback address.

### 03 — Stored XSS
On the **Guestbook**, post a comment containing
`<script>alert('XSS')</script>` and reload. In vulnerable mode the script runs
for everyone who views the page. **Apply the fix** and the same comment is shown
as plain text.

### 04 — CSRF
Log in, then open `attacker/csrf_attack.html` (just double-click the file) in the
same browser. It silently submits a forged form to the app and changes your email
to `hacked@evil.com` — no clicks needed. **Apply the fix** and the forged request
is rejected because it lacks the per-session token.





