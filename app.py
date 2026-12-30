"""WebShield - basic website security scanner (Flask MVP)."""
import json
import logging
import os
import re
import secrets
import sqlite3
from time import time
from functools import wraps

from werkzeug.security import check_password_hash, generate_password_hash

from flask import (Flask, Response, abort, flash, jsonify, redirect,
                   render_template, request, session, url_for)

from database import db
from scanner.domain import lookup_domain
from scanner.phishing_detector import analyze_url
from scanner.security_checks import ScanError, run_scan, validate_url

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=65536)
logging.basicConfig(level=logging.INFO)

db.init_db()


def login_required(view):
    @wraps(view)
    def protected(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return protected


@app.template_global()
def csrf_token():
    return session.setdefault("csrf", secrets.token_hex(32))


@app.before_request
def expire_temporary_session():
    if "expires_at" in session and time() >= session["expires_at"]:
        session.clear()


@app.before_request
def verify_form():
    if request.method != "POST" or request.endpoint == "api_phishing_check":
        return
    if request.endpoint not in {"login", "register", "domain_page"} and "user_id" not in session:
        return redirect(url_for("login"))
    token = request.form.get("csrf_token", "")
    if not token.isascii() or not secrets.compare_digest(csrf_token(), token):
        abort(400, "Form expired. Reload the page and try again.")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/domain", methods=["GET", "POST"])
def domain_page():
    value = request.form.get("domain", "").strip()
    details = lookup_domain(value) if request.method == "POST" else None
    return render_template("domain.html", value=value, details=details)


@app.route("/login", methods=["GET", "POST"])
@app.route("/register", methods=["GET", "POST"], endpoint="register")
def login():
    if "user_id" in session:
        return redirect(url_for("scan_page"))
    registering = request.endpoint == "register"
    username = request.form.get("username", "").strip()
    phone = request.form.get("phone", "").strip()
    error = None
    if request.method == "POST":
        password = request.form.get("password", "")
        expires_at = None
        if registering:
            number = re.sub(r"[ ()-]", "", phone)
            if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}", username):
                error = "Use 3-32 letters, numbers, dots, underscores or hyphens."
            elif len(phone) > 32 or not re.fullmatch(r"\+?[0-9]{7,15}", number):
                error = "Enter a phone number with 7 to 15 digits."
            elif not 8 <= len(password) <= 256:
                error = "Use a password with 8-256 characters."
            elif password != request.form.get("confirm_password"):
                error = "Passwords do not match. Enter the same password twice."
            else:
                try:
                    user_id = db.create_user(username, generate_password_hash(password), number)
                except sqlite3.IntegrityError:
                    error = "That username is taken."
        else:
            user = db.find_user(username)
            if user and check_password_hash(user["password_hash"], password):
                user_id = user["id"]
                expires_at = user["expires_at"]
                if expires_at is not None and time() >= expires_at:
                    error = "This temporary account has expired."
            else:
                error = "Incorrect username or password."
        if not error:
            session.clear()
            session["user_id"] = user_id
            if expires_at is not None:
                session["expires_at"] = expires_at
            return redirect(url_for("scan_page"))
    return render_template("auth.html", registering=registering, username=username,
                           phone=phone, error=error)


@app.post("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("index"))


@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    return render_template("dashboard.html", stats=db.get_stats(uid), recent=db.list_scans(uid, limit=6))


@app.route("/scan", methods=["GET", "POST"])
@login_required
def scan_page():
    if request.method == "GET":
        return render_template("scan.html", url=request.args.get("url", ""))

    url = request.form.get("url", "").strip()
    if not request.form.get("consent"):
        flash("Please confirm you own this website or have permission to assess it.", "error")
        return render_template("scan.html", url=url), 400
    try:
        result = run_scan(url)
    except ScanError as exc:
        flash(str(exc), "error")
        return render_template("scan.html", url=url), 400
    except Exception:  # unexpected - log it, keep the UI friendly
        app.logger.exception("Unexpected scan failure for %s", url)
        flash("Unexpected error while scanning. Please try again.", "error")
        return render_template("scan.html", url=url), 500

    result["domain"] = lookup_domain(result["url"])
    scan_id = db.save_scan(session["user_id"], result)
    return redirect(url_for("report", scan_id=scan_id))


@app.route("/history")
@login_required
def history():
    q = request.args.get("q", "").strip()
    risk = request.args.get("risk", "")
    return render_template("history.html", scans=db.list_scans(session["user_id"], q, risk), q=q, risk=risk)


@app.route("/report/<int:scan_id>")
@login_required
def report(scan_id):
    scan = db.get_scan(session["user_id"], scan_id)
    if not scan:
        abort(404)
    return render_template("report.html", scan=scan)


@app.route("/report/<int:scan_id>/download")
@login_required
def report_download(scan_id):
    scan = db.get_scan(session["user_id"], scan_id)
    if not scan:
        abort(404)
    body = json.dumps({"id": scan["id"], "scanned_at": scan["created_at"], **scan["result"]}, indent=2)
    return Response(body, mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=webshield-report-{scan_id}.json"})


@app.route("/history/<int:scan_id>/delete", methods=["POST"])
@login_required
def delete_scan_route(scan_id):
    db.delete_scan(session["user_id"], scan_id)
    flash("Scan deleted.", "success")
    return redirect(url_for("history"))


@app.route("/history/clear", methods=["POST"])
@login_required
def clear_history():
    db.clear_scans(session["user_id"])
    flash("Scan history cleared.", "success")
    return redirect(url_for("history"))


@app.route("/api/phishing-check", methods=["POST"])
def api_phishing_check():
    """URL-text-only analysis (no network request is made to the target)."""
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict) or not isinstance(data.get("url", ""), str):
        return jsonify(error="Please enter a URL."), 400
    try:
        url = validate_url(data.get("url", ""))
    except ScanError as exc:
        return jsonify({"error": str(exc)}), 400
    except ValueError:
        return jsonify(error="Please enter a valid URL."), 400
    return jsonify(analyze_url(url))


@app.errorhandler(404)
def not_found(_):
    return render_template("index.html", not_found=True), 404


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
