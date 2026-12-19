import os
import re
import hmac
import ssl
import time
import smtplib
import logging
import unicodedata

from pathlib import Path
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formataddr, parseaddr, make_msgid, formatdate

from flask import Flask, jsonify, redirect, render_template, request, session, url_for

PROJECT_ROOT = Path(__file__).resolve().parent.parent
app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static",
)

secret = os.environ.get("SESSION_SECRET")
if not secret and os.environ.get("VERCEL") == "1":
    raise RuntimeError("Set SESSION_SECRET in Vercel environment variables.")
app.secret_key = secret or "local-development-only-change-this"

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("VERCEL") == "1",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25
MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100_000

# Deliberately conservative pacing. Do not lower this to evade provider limits.
try:
    SEND_INTERVAL_SECONDS = max(
        3.0, min(float(os.environ.get("SEND_INTERVAL_SECONDS", "5")), 30.0)
    )
except (TypeError, ValueError):
    SEND_INTERVAL_SECONDS = 0.5


def json_error(message, status=400):
    return jsonify({"error": message}), status


def clean_email(value):
    if not isinstance(value, str):
        return ""
    value = unicodedata.normalize("NFKC", value).strip()
    return "".join(ch for ch in value if ch.isprintable()).replace(" ", "")


def valid_email(value):
    value = clean_email(value)
    if not value or len(value) > 254 or value.count("@") != 1:
        return False
    parsed_name, address = parseaddr(value)
    if parsed_name or address != value:
        return False
    local, domain = value.rsplit("@", 1)
    return bool(
        local and domain and "." in domain and len(local) <= 64
        and not domain.startswith(".") and not domain.endswith(".")
        and ".." not in value
    )


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item)
    if isinstance(item, dict):
        return clean_email(str(item.get("email", "")))
    return ""


def html_to_plain_text(value):
    value = re.sub(r"(?i)<br\s*/?>", "\n", value)
    value = re.sub(r"(?i)</(p|div|li)>", "\n", value)
    value = re.sub(r"<[^>]*>", "", value)
    return re.sub(r"\n{3,}", "\n\n", value).strip()


def plain_to_html(value):
    escaped = (value.replace("&", "&amp;").replace("<", "&lt;")
               .replace(">", "&gt;"))
    paragraphs = [
        "<p>" + part.strip().replace("\n", "<br>") + "</p>"
        for part in re.split(r"\n\s*\n", escaped) if part.strip()
    ]
    return (
        '<div style="font-family:Arial,sans-serif;font-size:14px;'
        'line-height:1.6;color:#222;">' + "".join(paragraphs) + "</div>"
    )


def build_email(sender_email, sender_name, recipient, subject, body, html_mode):
    local = recipient.split("@", 1)[0]
    display_name = re.sub(r"[._-]+", " ", local).strip().title() or local
    personalized = (body.replace("{{name}}", display_name)
                    .replace("{{username}}", local)
                    .replace("{{email}}", recipient))

    sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()[:100]
    subject = re.sub(r"[\r\n]+", " ", subject).strip()

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = formataddr((sender_name, sender_email)) if sender_name else sender_email
    msg["To"] = formataddr((display_name, recipient))
    msg["Reply-To"] = sender_email
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=sender_email.rsplit("@", 1)[1])

    if html_mode:
        msg.set_content(html_to_plain_text(personalized) or "Hello,", charset="utf-8")
        msg.add_alternative(personalized, subtype="html", charset="utf-8")
    else:
        msg.set_content(personalized, charset="utf-8")
        msg.add_alternative(plain_to_html(personalized), subtype="html", charset="utf-8")
    return msg


def get_email_data(data):
    sender = clean_email(str(data.get("senderEmail") or "").lower())
    password = str(data.get("appPassword") or "").strip().replace(" ", "")
    sender_name = str(data.get("senderName") or "").strip()[:100]
    subject = str(data.get("subject") or "").strip()
    body = str(data.get("body") or "")
    html_mode = data.get("htmlMode") is True
    consent = data.get("consentConfirmed") is True

    if not sender.endswith("@gmail.com") or not valid_email(sender):
        raise ValueError("Enter a valid Gmail sender address.")
    if not password:
        raise ValueError("Google App Password is required.")
    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        raise ValueError("Enter a valid subject (maximum 200 characters).")
    if not body.strip() or len(body) > MAX_BODY_LENGTH:
        raise ValueError("Enter a valid message body.")
    if not consent:
        raise ValueError("Confirm that every recipient has agreed to receive this email.")

    return {
        "sender_email": sender, "app_password": password,
        "sender_name": sender_name, "subject": subject,
        "body": body, "html_mode": html_mode,
    }


def create_smtp_connection(sender_email, app_password):
    smtp = smtplib.SMTP_SSL(
        SMTP_HOST, SMTP_PORT, context=ssl.create_default_context(),
        timeout=SMTP_TIMEOUT
    )
    try:
        smtp.login(sender_email, app_password)
        return smtp
    except Exception:
        try:
            smtp.quit()
        except Exception:
            pass
        raise


def send_one(smtp, settings, recipient):
    msg = build_email(
        settings["sender_email"], settings["sender_name"], recipient,
        settings["subject"], settings["body"], settings["html_mode"]
    )
    refused = smtp.send_message(
        msg, from_addr=settings["sender_email"], to_addrs=[recipient]
    )
    if refused:
        return {
            "status": "failed", "email": recipient,
            "detail": "The SMTP provider refused this recipient."
        }
    return {
        "status": "accepted", "email": recipient,
        "detail": "Accepted by Gmail SMTP; inbox placement and final delivery are not confirmed."
    }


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

    configured = os.environ.get("LOGIN_PASSWORD", "")
    supplied = request.form.get("password", "")
    if not configured:
        return render_template("login.html", error="LOGIN_PASSWORD is not configured."), 500
    if not hmac.compare_digest(supplied, configured):
        return render_template("login.html", error="Incorrect workspace password."), 401

    session.clear()
    session["logged_in"] = True
    session.permanent = True
    return redirect(url_for("home"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.get("/session-check")
def session_check():
    return jsonify({"logged_in": bool(session.get("logged_in"))})


@app.post("/send-single")
def send_single():
    if not session.get("logged_in"):
        return json_error("Session expired. Please sign in again.", 401)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("Invalid JSON request.")

    recipient = recipient_address(data.get("recipient"))
    if not valid_email(recipient):
        return json_error("Invalid recipient email.")

    try:
        settings = get_email_data(data)
        smtp = create_smtp_connection(settings["sender_email"], settings["app_password"])
        try:
            result = send_one(smtp, settings, recipient)
        finally:
            try:
                smtp.quit()
            except Exception:
                pass
        return jsonify({"result": result})
    except smtplib.SMTPAuthenticationError:
        return jsonify({"result": {
            "status": "failed", "email": recipient,
            "detail": "Gmail authentication failed. Check the App Password and account security settings."
        }}), 401
    except smtplib.SMTPRecipientsRefused:
        return jsonify({"result": {
            "status": "failed", "email": recipient,
            "detail": "Gmail refused this recipient address."
        }})
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        logger.warning("SMTP failure (%s)", type(exc).__name__)
        return jsonify({"result": {
            "status": "failed", "email": recipient,
            "detail": "SMTP connection or sending error. Check provider limits and retry later."
        }}), 502
    except ValueError as exc:
        return json_error(str(exc))
    except Exception:
        logger.exception("Unexpected single-send error")
        return jsonify({"result": {
            "status": "failed", "email": recipient,
            "detail": "Unexpected server error. Check Vercel function logs."
        }}), 500


@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(_error):
    return json_error("Internal server error.", 500)


application = app
