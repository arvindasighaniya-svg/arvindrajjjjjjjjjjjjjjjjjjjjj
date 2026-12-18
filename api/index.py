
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
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1024 * 1024
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --------------------------------------------------
# SMTP SETTINGS
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000

# Conservative minimum interval between batch messages.
SEND_INTERVAL_SECONDS = max(
    0.10,
    min(float(os.environ.get("SEND_INTERVAL_SECONDS", "2")), 30.0)
)


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({"error": message}), status


def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        ch for ch in value
        if ch.isprintable()
        and not unicodedata.category(ch).startswith("C")
    )

    return value.replace("\xa0", "").strip().replace(" ", "")


def valid_email(value):
    value = clean_email(value)

    if not value or len(value) > 254:
        return False

    _, address = parseaddr(value)

    if address != value or "@" not in address:
        return False

    local, domain = address.rsplit("@", 1)

    if (
        not local
        or not domain
        or len(local) > 64
        or "." not in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in address
    ):
        return False

    return True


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
    value = re.sub(r"\n{3,}", "\n\n", value)

    return value.strip()


def plain_to_html(value):
    escaped = (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )

    paragraphs = [
        "<p>" + part.strip().replace("\n", "<br>") + "</p>"
        for part in re.split(r"\n\s*\n", escaped)
        if part.strip()
    ]

    return (
        '<div style="font-family:Arial,sans-serif;'
        'font-size:14px;line-height:1.6;color:#222;">'
        + "".join(paragraphs)
        + "</div>"
    )


def build_email(sender_email, sender_name, recipient,
                subject, body, html_mode=False):

    local_part = recipient.split("@", 1)[0]

    display_name = re.sub(
        r"[._-]+", " ", local_part
    ).strip().title() or local_part

    personalized_body = (
        body.replace("{{name}}", display_name)
        .replace("{{username}}", local_part)
        .replace("{{email}}", recipient)
    )

    sender_name = re.sub(
        r"[\r\n]+", " ", sender_name
    ).strip()[:100]

    subject = re.sub(
        r"[\r\n]+", " ", subject
    ).strip()

    message = EmailMessage()

    message["Subject"] = subject
    message["From"] = (
        formataddr((sender_name, sender_email))
        if sender_name else sender_email
    )
    message["To"] = formataddr((display_name, recipient))
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(
        domain=sender_email.split("@", 1)[1]
    )

    if html_mode:
        message.set_content(
            html_to_plain_text(personalized_body) or "Hello,",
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
            plain_to_html(personalized_body),
            subtype="html",
            charset="utf-8"
        )

    return message


# --------------------------------------------------
# SMTP CONNECTION
# --------------------------------------------------

def create_smtp_connection(sender_email, app_password):
    context = ssl.create_default_context()

    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=context,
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


def send_one(smtp, sender_email, sender_name,
             recipient, subject, body, html_mode):

    message = build_email(
        sender_email,
        sender_name,
        recipient,
        subject,
        body,
        html_mode
    )

    refused = smtp.send_message(message)

    if refused:
        return {
            "status": "failed",
            "email": recipient,
            "detail": "Gmail refused this recipient."
        }

    return {
        "status": "sent",
        "email": recipient,
        "detail": "Accepted by Gmail SMTP; final delivery is not confirmed."
    }


# --------------------------------------------------
# REQUEST VALIDATION
# --------------------------------------------------

def get_email_data(data):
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

    html_mode = data.get(
        "htmlMode", data.get("is_html", False)
    ) is True

    consent = data.get(
        "consentConfirmed",
        data.get("consent_confirmed", False)
    ) is True

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        raise ValueError("Enter a valid Gmail sender address.")

    if not app_password:
        raise ValueError("Google App Password is required.")

    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        raise ValueError("Invalid email subject.")

    if not body.strip() or len(body) > MAX_BODY_LENGTH:
        raise ValueError("Invalid email message body.")

    if not consent:
        raise ValueError("Recipient consent confirmation is required.")

    return {
        "sender_email": sender_email,
        "app_password": app_password,
        "sender_name": sender_name,
        "subject": subject,
        "body": body,
        "html_mode": html_mode
    }


# --------------------------------------------------
# HOME AND AUTHENTICATION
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

    supplied = request.form.get("password", "")
    configured = os.environ.get("LOGIN_PASSWORD", "")

    if not configured:
        return render_template(
            "login.html",
            error="LOGIN_PASSWORD is not configured."
        ), 500

    if not hmac.compare_digest(supplied, configured):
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


@app.get("/session-check")
def session_check():
    return jsonify({"logged_in": bool(session.get("logged_in"))})


# --------------------------------------------------
# SINGLE EMAIL API
# --------------------------------------------------

@app.post("/send-single")
def send_single():

    if not session.get("logged_in"):
        return json_error("Session expired. Please sign in again.", 401)

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("Invalid JSON request.")

    recipient = recipient_address(data.get("recipient", ""))

    if not valid_email(recipient):
        return json_error("Invalid recipient email.")

    try:
        settings = get_email_data(data)

        smtp = create_smtp_connection(
            settings["sender_email"],
            settings["app_password"]
        )

        try:
            result = send_one(
                smtp,
                settings["sender_email"],
                settings["sender_name"],
                recipient,
                settings["subject"],
                settings["body"],
                settings["html_mode"]
            )
        finally:
            try:
                smtp.quit()
            except Exception:
                pass

        return jsonify({"result": result})

    except smtplib.SMTPAuthenticationError:
        return jsonify({
            "result": {
                "status": "failed",
                "email": recipient,
                "detail": "Gmail authentication failed. Check App Password."
            }
        })

    except smtplib.SMTPRecipientsRefused:
        detail = "Gmail refused this recipient."
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        logger.warning("SMTP error: %s", type(exc).__name__)
        detail = "SMTP connection or delivery error. Please retry later."
    except ValueError as exc:
        return json_error(str(exc))
    except Exception:
        logger.exception("Unexpected email error")
        detail = "Unexpected server error."

    return jsonify({
        "result": {
            "status": "failed",
            "email": recipient,
            "detail": detail
        }
    })


# --------------------------------------------------
# BATCH EMAIL API
# --------------------------------------------------

@app.post("/send-batch")
def send_batch():

    if not session.get("logged_in"):
        return json_error("Session expired.", 401)

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("Invalid JSON request.")

    recipients = data.get("recipients", [])

    if not isinstance(recipients, list) or not recipients:
        return json_error("Add at least one recipient.")

    if len(recipients) > MAX_RECIPIENTS:
        return json_error("Maximum 25 recipients allowed.")

    unique = []
    seen = set()

    for item in recipients:
        address = recipient_address(item)

        if not valid_email(address):
            return json_error("Invalid recipient: " + (address or "empty"))

        key = address.lower()

        if key not in seen:
            seen.add(key)
            unique.append(address)

    try:
        settings = get_email_data(data)
    except ValueError as exc:
        return json_error(str(exc))

    results = []
    smtp = None

    try:
        smtp = create_smtp_connection(
            settings["sender_email"],
            settings["app_password"]
        )

        total = len(unique)

        for index, recipient in enumerate(unique):

            try:
                result = send_one(
                    smtp,
                    settings["sender_email"],
                    settings["sender_name"],
                    recipient,
                    settings["subject"],
                    settings["body"],
                    settings["html_mode"]
                )

            except smtplib.SMTPAuthenticationError:
                result = {
                    "status": "failed",
                    "email": recipient,
                    "detail": "Gmail authentication failed."
                }

            except (smtplib.SMTPException, OSError, TimeoutError) as exc:
                logger.warning(
                    "Batch SMTP error for recipient %s: %s",
                    index + 1,
                    type(exc).__name__
                )

                result = {
                    "status": "failed",
                    "email": recipient,
                    "detail": "SMTP error. Remaining messages were not attempted."
                }

                results.append(result)

                for remaining in unique[index + 1:]:
                    results.append({
                        "status": "not_attempted",
                        "email": remaining,
                        "detail": "Previous SMTP error stopped the batch."
                    })

                break

            results.append(result)

            if index < total - 1:
                time.sleep(SEND_INTERVAL_SECONDS)

    except smtplib.SMTPAuthenticationError:
        return json_error("Gmail authentication failed.", 401)

    except (smtplib.SMTPException, OSError, TimeoutError):
        logger.exception("Batch connection failed")
        return json_error("Could not connect to Gmail SMTP.", 502)

    finally:
        if smtp:
            try:
                smtp.quit()
            except Exception:
                pass

    sent = sum(r["status"] == "sent" for r in results)
    failed = sum(r["status"] == "failed" for r in results)
    pending = sum(r["status"] == "not_attempted" for r in results)

    return jsonify({
        "total": len(unique),
        "sent": sent,
        "failed": failed,
        "not_attempted": pending,
        "results": results
    })


# --------------------------------------------------
# SECURITY HEADERS
# --------------------------------------------------

@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"

    return response


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    return json_error("Internal server error.", 500)


# --------------------------------------------------
# VERCEL ENTRY POINT
# --------------------------------------------------

application = app
