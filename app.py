"""WebShield - basic website security scanner (Flask MVP)."""
import json
import logging
import os
import secrets
import sqlite3
from time import time
from functools import wraps
from urllib.parse import urlsplit, urlunsplit
import click

from werkzeug.security import check_password_hash, generate_password_hash

from flask import (Flask, Response, abort, flash, jsonify, redirect,
                   render_template, request, session, url_for)

from database import db
from scanner.domain import lookup_domain
from scanner.rate_limit import RateLimiter
from ML.prediction_service import predict_url
from scanner.security_checks import ScanError, run_scan, validate_url
from flask_wtf.csrf import CSRFProtect, CSRFError

from forms import (
    LoginForm,
    RegistrationForm,
    DomainForm,
    ScanForm
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SECURE=os.getenv("WEBSHIELD_HTTPS_DEPLOYMENT", "0") == "1", MAX_CONTENT_LENGTH=65536)
rate_limiter = RateLimiter()
logging.basicConfig(level=logging.INFO)

db.init_db()
from database import governance
governance.register_baseline()


def login_required(view):
    @wraps(view)
    def protected(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return protected


@app.before_request
def expire_temporary_session():
    if session.get("user_id"):
        with db._connect() as conn:
            row = conn.execute("SELECT disabled FROM users WHERE id=?", (session["user_id"],)).fetchone()
        if row and row["disabled"]:
            session.clear()
    if "expires_at" in session and time() >= session["expires_at"]:
        session.clear()


@app.before_request
def redirect_anonymous_actions():

    protected = {
        "scan_page",
        "logout",
        "delete_scan_route",
        "clear_history"
    }

    if (
        request.method == "POST"
        and request.endpoint in protected
        and "user_id" not in session
    ):
        return redirect(url_for("login"))


@app.before_request
def limit_public_actions():
    limits = {"api_phishing_check": 60, "submit_feedback": 15, "login": 30, "register": 20, "scan_page": 12, "domain_page": 15, "report_explain": 6}
    limit = limits.get(request.endpoint)
    if request.method == "POST" and limit and not app.testing:
        if not rate_limiter.allow((request.remote_addr, request.endpoint), limit):
            response = jsonify(error="Too many requests. Try again in a minute.")
            response.headers["Retry-After"] = "60"
            return response, 429

csrf = CSRFProtect(app)


@app.errorhandler(CSRFError)
def invalid_csrf(error):
    return "Form expired or invalid. Reload the page and try again.", 400
    

@app.context_processor
def navigation_permissions():
    uid = session.get("user_id")
    return {"is_admin": bool(uid and db.is_admin(uid))}

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/domain", methods=["GET", "POST"])
def domain_page():

    form = DomainForm()
    value = form.domain.data
    details = None

    if form.validate_on_submit():
        details = lookup_domain(value) if os.getenv("WEBSHIELD_RDAP_ENABLED","1") == "1" else {"error":"External lookup disabled."}

    elif form.errors:
        details = {
            "error": next(iter(form.errors.values()))[0]
        }

    return render_template(
        "domain.html",
        value=value,
        details=details
    )

@app.route("/login", methods=["GET", "POST"])
@app.route("/register", methods=["GET", "POST"], endpoint="register")
def login():

    if "user_id" in session:
        return redirect(url_for("scan_page"))

    registering = request.endpoint == "register"

    form = RegistrationForm() if registering else LoginForm()

    username = form.username.data
    error = None

    if form.validate_on_submit():

        password = form.password.data
        expires_at = None

        if registering:

            try:
                user_id = db.create_user(
                    username,
                    generate_password_hash(password),
                    form.phone.data
                )

            except sqlite3.IntegrityError:
                error = "That username is taken."

        else:

            user = db.find_user(username)

            if user and not user["disabled"] and check_password_hash(
                user["password_hash"], password
            ):

                user_id = user["id"]
                expires_at = user["expires_at"]

                if expires_at is not None and time() >= expires_at:
                    error = "This temporary account has expired."

            else:
                error = "Incorrect username or password."

        if not error:

            session.clear()
            session["user_id"] = user_id
            with db._connect() as conn:
                governance.record(conn, user_id, "register" if registering else "login")

            if expires_at is not None:
                session["expires_at"] = expires_at

            return redirect(url_for("scan_page"))

    elif form.errors:
        error = next(iter(form.errors.values()))[0]

    phone = form.phone.data if registering else ""

    return render_template(
        "auth.html",
        registering=registering,
        username=username,
        phone=phone,
        error=error
    )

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

    form = ScanForm()

    url = form.url.data

    if not form.validate_on_submit():
      flash(next(iter(form.errors.values()))[0], "error")
      return render_template("scan.html", url=url), 400
    try:
        result = run_scan(url)
    except ScanError as exc:
        flash(str(exc), "error")
        return render_template("scan.html", url=url), 400
    except Exception:  # unexpected - log it, keep the UI friendly
        app.logger.error("Unexpected scan failure")
        flash("Unexpected error while scanning. Please try again.", "error")
        return render_template("scan.html", url=url), 500

    if request.form.get("rdap") == "1" and os.getenv("WEBSHIELD_RDAP_ENABLED", "1") == "1":
        result["domain"] = lookup_domain(result["url"])
    else:
        result["domain"] = {"error": "Optional external registration lookup skipped."}
    from scanner.privacy import redact_scan
    redact_scan(result)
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
    return render_template("report.html", scan=scan, explanation=scan["result"].get("explanation"))


@app.route("/report/<int:scan_id>/download")
@login_required
def report_download(scan_id):
    scan = db.get_scan(session["user_id"], scan_id)
    if not scan:
        abort(404)
    body = json.dumps({"id": scan["id"], "scanned_at": scan["created_at"], **scan["result"]}, indent=2)
    return Response(body, mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=webshield-report-{scan_id}.json"})


@app.get("/report/<int:scan_id>/pdf")
@login_required
def report_pdf(scan_id):
    scan = db.get_scan(session["user_id"], scan_id)
    if not scan:
        abort(404)
    try:
        from scanner.pdf_report import create_pdf
        body = create_pdf(scan)
    except ImportError:
        flash("PDF reporting requires ReportLab. JSON download remains available.", "error")
        return redirect(url_for("report", scan_id=scan_id))
    return Response(body, mimetype="application/pdf",
                    headers={"Content-Disposition": f"attachment; filename=webshield-report-{scan_id}.pdf"})


@app.post("/report/<int:scan_id>/explain")
@login_required
def report_explain(scan_id):
    scan = db.get_scan(session["user_id"], scan_id)
    if not scan:
        abort(404)
    from scanner.explanations import explain_scan
    explanation = explain_scan(scan["result"])
    with db._connect() as conn:
        conn.execute("UPDATE scans SET result_json=json_set(result_json, '$.explanation', json(?)) WHERE id=? AND user_id=?",
                     (json.dumps(explanation), scan_id, session["user_id"]))
    return render_template("report.html", scan=scan, explanation=explanation)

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
@csrf.exempt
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
    result = predict_url(url, governance.active())
    result["domain_policy"] = governance.rule_for(urlsplit(url).hostname)
    return jsonify(result)


@app.cli.command("promote-admin")
@click.argument("username")
def promote_admin_command(username):
    """Grant an existing permanent account admin access from the local console."""
    if not db.promote_admin(username):
        raise click.ClickException("Permanent user not found.")
    click.echo("Administrator role granted.")


def admin_required(view):
    @wraps(view)
    def protected(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        if not db.is_admin(session["user_id"]):
            abort(403)
        return view(*args, **kwargs)
    return protected


@app.cli.command("train-candidate")
def train_candidate_command():
    """Train from eligible reviewed feedback and store a separate validation result."""
    from ML.retraining import train_candidate
    try:
        click.echo(train_candidate())
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc


@app.route("/admin", methods=["GET","POST"])
@admin_required
def administration():
    if request.method == "POST":
        try:
            governance.manage(session["user_id"], request.form.get("action",""), request.form.get("target",""))
            flash("Change saved.", "success")
        except (ValueError, OSError):
            flash("Invalid selection or unavailable model.", "error")
        return redirect(url_for("administration"))
    page = min(100000, max(1, request.args.get("page",1,type=int)))
    return render_template("admin.html", **governance.overview(page))


@app.post("/feedback")
def submit_feedback():
    try:
        raw = request.form.get("url", "")
        label = int(request.form.get("label", "-1"))
        if label not in (0, 1) or request.form.get("consent") != "1":
            raise ValueError()
        parsed = urlsplit(validate_url(raw))
        host = parsed.hostname
        authority = f"[{host}]" if ":" in host else host
        if parsed.port is not None:
            authority += f":{parsed.port}"
        # Never store query, credentials or fragment. The form explains this limitation.
        sanitized = urlunsplit((parsed.scheme, authority, parsed.path, "", ""))
    except (ScanError, ValueError):
        flash("Enter a valid URL, select a label and confirm feedback consent.", "error")
        return redirect(url_for("index"))
    if db.submit_feedback(sanitized, label):
        flash("Feedback saved for administrator review. It will not train a model automatically.", "success")
    else:
        flash("That feedback is already in the review queue.", "success")
    return redirect(url_for("index"))


@app.get("/admin/feedback")
@admin_required
def admin_feedback():
    page = min(100000, max(1, request.args.get("page",1,type=int)))
    return render_template("admin_feedback.html", feedback=db.list_feedback(page), page=page)


@app.post("/admin/feedback/<int:feedback_id>")
@admin_required
def admin_review(feedback_id):
    decision = request.form.get("decision")
    if decision not in ("approved", "rejected"):
        abort(400)
    if db.review_feedback(feedback_id, session["user_id"], decision):
        flash("Review recorded. Models are unchanged.", "success")
    else:
        flash("Could not review: item already reviewed or conflicts with an approved label.", "error")
    return redirect(url_for("admin_feedback"))

@app.errorhandler(404)
def not_found(_):
    return render_template("index.html", not_found=True), 404


if __name__ == "__main__":
    if os.getenv("WEBSHIELD_EXPERIMENTAL_ML", "1") == "1":
        predict_url("https://example.org", governance.active())
    app.run(host="127.0.0.1", port=5000)
