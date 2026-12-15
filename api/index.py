import os
import re
import hmac
import ssl
import time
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
# EMAIL SETTINGS (0.10s PACING)
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 15

MAX_RECIPIENTS = 25
MAIL_DELAY_SEC = 0.10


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


def plain_to_clean_html(plain_text):
    escaped = (
        plain_text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    paragraphs = [
        '<p style="margin:0 0 12px 0;">' + p.strip().replace("\n", "<br>") + "</p>"
        for p in re.split(r"\n\s*\n", escaped.strip())
        if p.strip()
    ]
    joined = "".join(paragraphs) or "<p>" + escaped.replace("\n", "<br>") + "</p>"
    return (
        '<div style="font-family:Arial,Helvetica,sans-serif;font-size:14px;'
        'line-height:1.55;color:#1f2937;">'
        f"{joined}</div>"
    )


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
    sender_domain = sender_email.split("@", 1)[1]

    message = EmailMessage()
    message["Subject"] = clean_subject
    message["From"] = (
        formataddr((clean_sender_name, sender_email))
        if clean_sender_name
        else sender_email
    )
    message["To"] = formataddr((display_name, recipient))
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=sender_domain)

    if html_mode:
        plain_text = html_to_plain_text(personalized_body)
        message.set_content(
            plain_text or "Hello,",
            charset="utf-8"
        )
        message.add_alternative(
            personalized_body,
            subtype="html",
            charset="utf-8"
        )
    else:
        message.set_content(personalized_body, charset="utf-8")
        message.add_alternative(
            plain_to_clean_html(personalized_body),
            subtype="html",
            charset="utf-8"
        )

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


def send_one_with_delay(
    sender_email,
    app_password,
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
        smtp = create_smtp_connection(sender_email, app_password)
        smtp.send_message(message)
        time.sleep(MAIL_DELAY_SEC)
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

    try:
        item = send_one_with_delay(
            sender_email=sender_email,
            app_password=app_password,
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
