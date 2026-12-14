import os
import re
import hmac
import ssl
import smtplib
import random
import unicodedata
from pathlib import Path
from html import unescape
from email.message import EmailMessage
from email.utils import formataddr, parseaddr, make_msgid, formatdate

from flask import (
    Flask, jsonify, redirect, render_template,
    request, session, url_for
)


# --------------------------------------------------
# APP CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static"
)

SECRET_KEY = os.environ.get("SESSION_SECRET")

if not SECRET_KEY and os.environ.get("VERCEL") == "1":
    raise RuntimeError("SESSION_SECRET must be configured.")

app.secret_key = SECRET_KEY or "local-development-only-change-this"

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("VERCEL", "").lower() == "1",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1024 * 1024
)


# --------------------------------------------------
# EMAIL SETTINGS (ONE-BY-ONE DISPATCH)
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 10

MAX_RECIPIENTS = 25


# --------------------------------------------------
# RESPONSE HELPERS
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({"error": message}), status


# --------------------------------------------------
# EMAIL VALIDATION
# --------------------------------------------------

def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        ch for ch in value
        if ch.isprintable() and not unicodedata.category(ch).startswith("C")
    )
    value = value.replace("\xa0", "").strip().replace(" ", "")
    return value


def valid_email(value):
    value = clean_email(value)
    if not value or len(value) > 254:
        return False

    _, address = parseaddr(value)
    if address != value or "@" not in address:
        return False

    local, domain = address.rsplit("@", 1)
    if not local or not domain or len(local) > 64:
        return False

    if "." not in domain or domain.startswith(".") or domain.endswith(".") or ".." in address:
        return False

    return True


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item.replace('"', "").replace("'", ""))

    if isinstance(item, dict):
        return clean_email(str(item.get("email", "")).replace('"', "").replace("'", ""))

    return ""


# --------------------------------------------------
# SPINTAX & PERSONALIZATION
# --------------------------------------------------

def expand_spintax(text):
    pattern = re.compile(r"\{([^{}]+)\}")
    while pattern.search(text):
        text = pattern.sub(
            lambda match: random.choice(match.group(1).split("|")),
            text
        )
    return text


def html_to_plain_text(html_content):
    text = re.sub(r"(?i)<br\s*/?>", "\n", html_content)
    text = re.sub(r"(?i)</(p|div|tr|li|h[1-6])>", "\n", text)
    text = re.sub(r"<[^>]+?>", "", text)
    text = unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def build_email(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    html_mode=False
):
    local_part = recipient.split("@", 1)[0]
    display_name = re.sub(r"[._-]+", " ", local_part).strip().title() or local_part

    personalized_body = (
        body.replace("{{name}}", display_name)
        .replace("{{username}}", local_part)
        .replace("{{email}}", recipient)
    )

    personalized_body = expand_spintax(personalized_body)
    personalized_subject = expand_spintax(subject)

    clean_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()[:100]
    clean_subject = re.sub(r"[\r\n]+", " ", personalized_subject).strip()

    message = EmailMessage()
    message["Subject"] = clean_subject
    message["From"] = (
        formataddr((clean_sender_name, sender_email))
        if clean_sender_name
        else sender_email
    )
    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=sender_email.split("@", 1)[1])

    if html_mode:
        plain_text = html_to_plain_text(personalized_body)
        message.set_content(
            plain_text or "Please read this message in an HTML-supported email client.",
            charset="utf-8"
        )
        message.add_alternative(
            personalized_body,
            subtype="html",
            charset="utf-8"
        )
    else:
        message.set_content(personalized_body, charset="utf-8")

    return message


# --------------------------------------------------
# SMTP CONNECTION & SINGLE DISPATCH
# --------------------------------------------------

def create_smtp_connection(sender_email, app_password):
    context = ssl.create_default_context()
    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=context,
        timeout=SMTP_TIMEOUT
    )
    smtp.login(sender_email, app_password)
    return smtp


def deliver_one_email(
    sender_email,
    sender_name,
    subject,
    body,
    html_mode,
    recipient
):
    message = build_email(
        sender_email=sender_email,
        sender_name=sender_name,
        recipient=recipient,
        subject=subject,
        body=body,
        html_mode=html_mode
    )

    smtp = None
    try:
        smtp = create_smtp_connection(sender_email, app_password_global)
        smtp.send_message(message)
        return {
            "status": "sent",
            "email": recipient,
            "detail": "Accepted by Gmail"
        }
    finally:
        if smtp:
            try:
                smtp.quit()
            except Exception:
                pass


# --------------------------------------------------
# ROUTES
# --------------------------------------------------

@app.get("/")
def home():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if session.get("logged_in"):
            return redirect(url_for("home"))
        return render_template("login.html")

    supplied_password = request.form.get("password", "")
    configured_password = os.environ.get("LOGIN_PASSWORD", "")

    if not configured_password:
        return render_template(
            "login.html",
            error="LOGIN_PASSWORD is not configured."
        ), 500

    if not hmac.compare_digest(supplied_password, configured_password):
        return render_template(
            "login.html",
            error="Incorrect workspace password."
        ), 401

    session.clear()
    session["logged_in"] = True
    session.permanent = True
    return redirect(url_for("home"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.post("/send-single")
def send_single():
    global app_password_global

    if not session.get("logged_in"):
        return json_error("Your session has expired. Please sign in again.", 401)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("A valid JSON request body is required.")

    sender_email = clean_email(
        str(data.get("senderEmail") or data.get("gmail") or "").lower()
    )
    app_password = str(
        data.get("appPassword") or data.get("app_password") or ""
    ).strip().replace(" ", "")
    sender_name = str(
        data.get("senderName") or data.get("sender_name") or ""
    ).strip()[:100]
    subject = str(data.get("subject") or "").strip()
    body = str(data.get("body") or "")
    html_mode = data.get("htmlMode", data.get("is_html", False)) is True
    consent = data.get("consentConfirmed", data.get("consent_confirmed", False)) is True
    recipient = recipient_address(data.get("recipient", ""))

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return json_error("Please enter a valid Gmail sender address.")

    if not app_password:
        return json_error("Google App Password is required.")

    if not subject or len(subject) > 998:
        return json_error("Please enter a valid email subject.")

    if not body.strip():
        return json_error("Email message body is required.")

    if not consent:
        return json_error("Please confirm that all recipients have consented to receive your email.")

    if not recipient or not valid_email(recipient):
        return json_error(f"Invalid recipient email: {recipient or 'empty'}")

    app_password_global = app_password

    try:
        item = deliver_one_email(
            sender_email=sender_email,
            sender_name=sender_name,
            subject=subject,
            body=body,
            html_mode=html_mode,
            recipient=recipient
        )
        return jsonify({"result": item}), 200

    except smtplib.SMTPAuthenticationError:
        return jsonify({
            "result": {
                "status": "failed",
                "email": recipient,
                "detail": "Gmail authentication failed. Check your Google App Password."
            }
        }), 200

    except smtplib.SMTPRecipientsRefused:
        return jsonify({
            "result": {
                "status": "failed",
                "email": recipient,
                "detail": "Gmail refused this recipient address."
            }
        }), 200

    except Exception as exc:
        return jsonify({
            "result": {
                "status": "failed",
                "email": recipient,
                "detail": str(exc)[:200]
            }
        }), 200


@app.post("/send-batch")
def send_batch():
    # Backward-compatible endpoint if anything calls /send-batch directly
    if not session.get("logged_in"):
        return json_error("Your session has expired. Please sign in again.", 401)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("A valid JSON request body is required.")

    sender_email = clean_email(
        str(data.get("senderEmail") or data.get("gmail") or "").lower()
    )
    app_password = str(
        data.get("appPassword") or data.get("app_password") or ""
    ).strip().replace(" ", "")
    sender_name = str(
        data.get("senderName") or data.get("sender_name") or ""
    ).strip()[:100]
    subject = str(data.get("subject") or "").strip()
    body = str(data.get("body") or "")
    html_mode = data.get("htmlMode", data.get("is_html", False)) is True
    consent = data.get("consentConfirmed", data.get("consent_confirmed", False)) is True
    raw_recipients = data.get("recipients", [])

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return json_error("Please enter a valid Gmail sender address.")
    if not app_password:
        return json_error("Google App Password is required.")
    if not subject or len(subject) > 998:
        return json_error("Please enter a valid email subject.")
    if not body.strip():
        return json_error("Email message body is required.")
    if not consent:
        return json_error("Please confirm that all recipients have consented to receive your email.")
    if not isinstance(raw_recipients, list) or not raw_recipients:
        return json_error("Please provide at least one valid recipient.")
    if len(raw_recipients) > MAX_RECIPIENTS:
        return json_error(f"Maximum {MAX_RECIPIENTS} recipients allowed per batch.")

    global app_password_global
    app_password_global = app_password

    results = []
    for raw in raw_recipients:
        addr = recipient_address(raw)
        if not valid_email(addr):
            results.append({"status": "failed", "email": addr, "detail": "Invalid email address"})
            continue
        try:
            results.append(deliver_one_email(sender_email, sender_name, subject, body, html_mode, addr))
        except Exception as exc:
            results.append({"status": "failed", "email": addr, "detail": str(exc)[:200]})

    sent_count = sum(1 for r in results if r["status"] == "sent")
    failed_count = sum(1 for r in results if r["status"] == "failed")
    return jsonify({
        "success": failed_count == 0,
        "total": len(results),
        "accepted": sent_count,
        "failed": failed_count,
        "results": results
    }), 200


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    return json_error("An internal server error occurred.", 500)


# --------------------------------------------------
# VERCEL ENTRY POINT
# --------------------------------------------------

application = app
