
import os
import re
import hmac
import ssl
import smtplib
import time
import logging
import secrets
import socket
import unicodedata

from pathlib import Path
from datetime import timedelta
from html import unescape
from html.parser import HTMLParser
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, formatdate
from threading import Lock

from flask import (
    Flask,
    request,
    jsonify,
    render_template,
    redirect,
    url_for,
    session,
    make_response,
)

# =========================================================
# LOGGING
# =========================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# =========================================================
# PROJECT PATHS
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static",
)

# =========================================================
# SECURITY SETTINGS
# =========================================================

LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "").strip()
SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip()

IS_VERCEL = os.environ.get("VERCEL") == "1"

if IS_VERCEL and not SESSION_SECRET:
    raise RuntimeError("SESSION_SECRET must be configured in Vercel.")

if not SESSION_SECRET:
    if LOGIN_PASSWORD:
        import hashlib
        SESSION_SECRET = hashlib.sha256(
            LOGIN_PASSWORD.encode("utf-8")
        ).hexdigest()
    else:
        SESSION_SECRET = secrets.token_hex(32)

app.secret_key = SESSION_SECRET

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_VERCEL,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

# =========================================================
# EMAIL SETTINGS
# =========================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000

# One recipient per email. Wait 2 seconds between recipients.
SEND_INTERVAL_SECONDS = 2.0

# This lock protects only this Python process.
# It is NOT a distributed lock across Vercel instances.
SEND_LOCK = Lock()

# =========================================================
# RESPONSE HELPERS
# =========================================================

def json_error(message, status=400):
    return jsonify({
        "success": False,
        "message": message
    }), status


def login_required():
    return bool(session.get("logged_in"))


def clean_text(value, max_length=None):
    if value is None:
        return ""

    value = unicodedata.normalize("NFKC", str(value))
    value = value.replace("\x00", "").strip()

    if max_length:
        value = value[:max_length]

    return value


# =========================================================
# EMAIL VALIDATION
# =========================================================

EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}"
    r"[A-Za-z0-9])?(?:\.[A-Za-z0-9]"
    r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def clean_email(value):
    return clean_text(value, 254).lower()


def valid_email(value):
    if not value or len(value) > 254:
        return False

    if any(char.isspace() for char in value):
        return False

    return bool(EMAIL_PATTERN.fullmatch(value))


def recipient_address(item):
    if isinstance(item, dict):
        email = item.get("email", "")
        name = item.get("name", "")
    else:
        email = item
        name = ""

    email = clean_email(email)
    name = clean_text(name, 120)

    if not valid_email(email):
        return None

    return {
        "email": email,
        "name": name
    }


def safe_header(value, max_length=200):
    value = clean_text(value, max_length)

    # Prevent header injection.
    value = value.replace("\r", " ").replace("\n", " ")

    return value


# =========================================================
# HTML TO PLAIN TEXT
# =========================================================

class PlainTextParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        if data:
            self.parts.append(data)

    def get_text(self):
        return "\n".join(
            part.strip()
            for part in self.parts
            if part.strip()
        )


def html_to_plain_text(html):
    parser = PlainTextParser()

    try:
        parser.feed(html)
        return unescape(parser.get_text()).strip()
    except Exception:
        return unescape(re.sub(r"<[^>]+>", " ", html)).strip()


# =========================================================
# PERSONALIZATION
# =========================================================

def personalize_message(text, recipient):
    name = recipient.get("name", "")
    email = recipient.get("email", "")

    username = email.split("@", 1)[0] if email else ""

    replacements = {
        "{{name}}": name,
        "{{username}}": username,
        "{{email}}": email,
    }

    result = str(text or "")

    for placeholder, value in replacements.items():
        result = result.replace(placeholder, value)

    return result


# =========================================================
# EMAIL BUILDING
# =========================================================

def build_email(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    is_html=False
):
    message = EmailMessage()

    sender_name = safe_header(sender_name, 120)
    subject = safe_header(subject, MAX_SUBJECT_LENGTH)

    recipient_email = recipient["email"]
    recipient_name = safe_header(recipient.get("name", ""), 120)

    if sender_name:
        message["From"] = formataddr(
            (sender_name, sender_email)
        )
    else:
        message["From"] = sender_email

    if recipient_name:
        message["To"] = formataddr(
            (recipient_name, recipient_email)
        )
    else:
        message["To"] = recipient_email

    message["Subject"] = subject
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    personalized_body = personalize_message(
        body,
        recipient
    )

    if is_html:
        plain_body = html_to_plain_text(personalized_body)

        if not plain_body:
            plain_body = "Please view this message in an HTML-compatible email client."

        message.set_content(plain_body)

        message.add_alternative(
            personalized_body,
            subtype="html"
        )
    else:
        message.set_content(personalized_body)

    return message


# =========================================================
# SMTP CONNECTION
# =========================================================

def create_smtp_connection(sender_email, app_password):
    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=ssl.create_default_context(),
        timeout=SMTP_TIMEOUT
    )

    smtp.ehlo()
    smtp.login(sender_email, app_password)

    return smtp


def close_smtp(smtp):
    if smtp is None:
        return

    try:
        smtp.quit()
    except Exception:
        try:
            smtp.close()
        except Exception:
            pass


# =========================================================
# SEND ONE EMAIL TO ONE RECIPIENT
# =========================================================

def send_single_email(
    sender_email,
    app_password,
    sender_name,
    recipient,
    subject,
    body,
    is_html
):
    smtp = None

    try:
        message = build_email(
            sender_email=sender_email,
            sender_name=sender_name,
            recipient=recipient,
            subject=subject,
            body=body,
            is_html=is_html
        )

        # A separate SMTP connection and a single recipient
        # for each send operation.
        smtp = create_smtp_connection(
            sender_email,
            app_password
        )

        refused = smtp.send_message(
            message,
            from_addr=sender_email,
            to_addrs=[recipient["email"]]
        )

        if refused:
            return {
                "email": recipient["email"],
                "status": "failed",
                "message": "Recipient was refused by the SMTP server."
            }

        return {
            "email": recipient["email"],
            "status": "accepted",
            "message": "Accepted by Gmail SMTP. Inbox delivery is not guaranteed."
        }

    except smtplib.SMTPAuthenticationError:
        logger.warning("Gmail SMTP authentication failed.")

        return {
            "email": recipient["email"],
            "status": "failed",
            "message": "Gmail authentication failed. Check your App Password."
        }

    except smtplib.SMTPRecipientsRefused:
        return {
            "email": recipient["email"],
            "status": "failed",
            "message": "Gmail refused the recipient address."
        }

    except smtplib.SMTPException as exc:
        logger.warning("SMTP error for recipient: %s", recipient["email"])

        return {
            "email": recipient["email"],
            "status": "failed",
            "message": "SMTP rejected or failed this email."
        }

    except (socket.timeout, TimeoutError):
        return {
            "email": recipient["email"],
            "status": "unknown",
            "message": "SMTP timed out. The final acceptance status is unknown."
        }

    except OSError:
        logger.exception("Network error while sending email.")

        return {
            "email": recipient["email"],
            "status": "unknown",
            "message": "Network error. The final acceptance status is unknown."
        }

    except Exception:
        logger.exception("Unexpected email sending error.")

        return {
            "email": recipient["email"],
            "status": "failed",
            "message": "Unexpected sending error."
        }

    finally:
        close_smtp(smtp)


# =========================================================
# RECIPIENT VALIDATION
# =========================================================

def validate_batch(data):
    sender_email = clean_email(
        data.get("senderEmail", data.get("sender_email", ""))
    )

    sender_name = safe_header(
        data.get("senderName", data.get("sender_name", "")),
        120
    )

    app_password = clean_text(
        data.get("appPassword", data.get("app_password", ""))
    ).replace(" ", "")

    subject = safe_header(
        data.get("subject", ""),
        MAX_SUBJECT_LENGTH
    )

    body = clean_text(
        data.get("body", data.get("message", ""))
    )

    is_html = data.get(
        "isHtml",
        data.get("is_html", False)
    )

    consent = data.get(
        "consentConfirmed",
        data.get("consent_confirmed", False)
    )

    if not isinstance(consent, bool) or not consent:
        return None, "Please confirm that recipients have given permission to receive these emails."

    if not sender_email.endswith("@gmail.com"):
        return None, "Please use a valid Gmail sender address."

    if not valid_email(sender_email):
        return None, "Invalid sender email address."

    if not app_password or len(app_password) != 16:
        return None, "Please enter your valid 16-character Gmail App Password."

    if not subject:
        return None, "Email subject is required."

    if not body:
        return None, "Email message cannot be empty."

    if len(body) > MAX_BODY_LENGTH:
        return None, "Email body is too long."

    if not isinstance(is_html, bool):
        return None, "Invalid HTML email setting."

    raw_recipients = data.get("recipients", [])

    if isinstance(raw_recipients, str):
        raw_recipients = re.split(r"[,;\n]+", raw_recipients)

    if not isinstance(raw_recipients, list):
        return None, "Recipients must be a list."

    recipients = []
    seen = set()

    for item in raw_recipients:
        recipient = recipient_address(item)

        if not recipient:
            continue

        email = recipient["email"]

        if email == sender_email:
            continue

        if email in seen:
            continue

        seen.add(email)
        recipients.append(recipient)

    if not recipients:
        return None, "No valid recipient addresses were found."

    if len(recipients) > MAX_RECIPIENTS:
        return None, f"You can send a maximum of {MAX_RECIPIENTS} recipients per request."

    validated = {
        "sender_email": sender_email,
        "sender_name": sender_name,
        "app_password": app_password,
        "subject": subject,
        "body": body,
        "is_html": is_html,
        "recipients": recipients,
    }

    return validated, None


# =========================================================
# SECURITY HEADERS
# =========================================================

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"

    return response


# =========================================================
# MAIN DASHBOARD
# =========================================================

@app.route("/", methods=["GET"])
def index():
    if not login_required():
        return redirect(url_for("login"))

    return render_template("index.html")


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if login_required():
            return redirect(url_for("index"))

        return render_template("login.html")

    if not LOGIN_PASSWORD:
        return render_template(
            "login.html",
            error="LOGIN_PASSWORD is not configured."
        ), 500

    data = request.form

    submitted_password = data.get("password", "")

    if not hmac.compare_digest(
        submitted_password,
        LOGIN_PASSWORD
    ):
        return render_template(
            "login.html",
            error="Incorrect password. Please try again."
        ), 401

    session.clear()
    session["logged_in"] = True
    session.permanent = True

    return redirect(url_for("index"))


# =========================================================
# SESSION CHECK
# =========================================================

@app.route("/session-check", methods=["GET"])
def session_check():
    return jsonify({
        "success": True,
        "authenticated": login_required()
    })


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# =========================================================
# SEND EMAILS ONE BY ONE
# =========================================================

@app.route("/send-batch", methods=["POST"])
def send_batch():
    if not login_required():
        return json_error(
            "Your session has expired. Please sign in again.",
            401
        )

    if not request.is_json:
        return json_error("Request must contain JSON data.", 400)

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("Invalid request data.", 400)

    validated, error = validate_batch(data)

    if error:
        return json_error(error, 400)

    # Prevent overlapping jobs in this Python process.
    if not SEND_LOCK.acquire(blocking=False):
        return json_error(
            "Another sending job is already running. Please wait.",
            409
        )

    results = []
    accepted = 0
    failed = 0
    unknown = 0
    not_attempted = 0

    recipients = validated["recipients"]
    total = len(recipients)

    try:
        for index, recipient in enumerate(recipients):

            result = send_single_email(
                sender_email=validated["sender_email"],
                app_password=validated["app_password"],
                sender_name=validated["sender_name"],
                recipient=recipient,
                subject=validated["subject"],
                body=validated["body"],
                is_html=validated["is_html"]
            )

            results.append(result)

            status = result["status"]

            if status == "accepted":
                accepted += 1

            elif status == "unknown":
                unknown += 1

                # Do not automatically retry an uncertain send.
                # Stop the job to avoid accidental duplicate emails.
                not_attempted = total - index - 1
                break

            else:
                failed += 1

                # Authentication and network problems should not
                # trigger repeated attempts for the remaining users.
                if "authentication" in result["message"].lower():
                    not_attempted = total - index - 1
                    break

            # Wait between recipient sends, not after the final one.
            if index < total - 1:
                time.sleep(SEND_INTERVAL_SECONDS)

        success = failed == 0 and unknown == 0

        return jsonify({
            "success": success,
            "total": total,
            "accepted": accepted,
            "failed": failed,
            "unknown": unknown,
            "not_attempted": not_attempted,
            "results": results,
            "message": (
                "Sending process completed. Accepted by Gmail SMTP does not mean Inbox delivery."
            )
        })

    except Exception:
        logger.exception("Sending job failed unexpectedly.")

        return jsonify({
            "success": False,
            "total": total,
            "accepted": accepted,
            "failed": failed,
            "unknown": unknown,
            "not_attempted": max(
                0,
                total - len(results)
            ),
            "results": results,
            "message": "The sending process stopped because of an unexpected error."
        }), 500

    finally:
        SEND_LOCK.release()


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/send"):
        return json_error("Requested endpoint was not found.", 404)

    return "Page not found.", 404


@app.errorhandler(500)
def internal_error(error):
    logger.exception("Internal server error.")

    if request.path.startswith("/send"):
        return json_error("Internal server error.", 500)

    return "Internal server error.", 500


# =========================================================
# LOCAL DEVELOPMENT
# =========================================================

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
