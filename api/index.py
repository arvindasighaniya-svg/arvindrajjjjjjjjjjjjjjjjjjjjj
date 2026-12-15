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
import hashlib

from pathlib import Path
from datetime import timedelta
from html import unescape
from html.parser import HTMLParser
from email.message import EmailMessage
from email.utils import formataddr, make_msgid, formatdate
from threading import Lock

from flask import (
    Flask, request, jsonify, render_template,
    redirect, url_for, session
)

# =========================================================
# LOGGING AND PROJECT
# =========================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static"
)

# =========================================================
# SECURITY
# =========================================================

LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "").strip()
SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip()
IS_VERCEL = os.environ.get("VERCEL") == "1"

if IS_VERCEL and not SESSION_SECRET:
    raise RuntimeError("SESSION_SECRET must be configured in Vercel.")

if not SESSION_SECRET:
    if LOGIN_PASSWORD:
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
    MAX_CONTENT_LENGTH=1024 * 1024
)

# =========================================================
# EMAIL CONFIGURATION
# =========================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000

GROUP_SIZE = 8  # Display-only grouping; emails are still sent one at a time.
SEND_INTERVAL_SECONDS = 1.0  # Small, conservative pause between recipients.
INITIAL_PROCESSING_SECONDS = 0.0

SEND_LOCK = Lock()

# =========================================================
# HELPERS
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


def safe_header(value, max_length=200):
    value = clean_text(value, max_length)
    return value.replace("\r", " ").replace("\n", " ")


# =========================================================
# EMAIL VALIDATION
# =========================================================

EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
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

    return {"email": email, "name": name}


# =========================================================
# HTML TO TEXT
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
    email = recipient.get("email", "")
    name = recipient.get("name", "")
    username = email.split("@", 1)[0] if email else ""

    replacements = {
        "{{name}}": name,
        "{{username}}": username,
        "{{email}}": email
    }

    result = str(text or "")

    for placeholder, value in replacements.items():
        result = result.replace(placeholder, value)

    return result


# =========================================================
# BUILD EMAIL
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
    recipient_name = safe_header(
        recipient.get("name", ""), 120
    )

    if sender_name:
        message["From"] = formataddr(
            (sender_name, sender_email)
        )
    else:
        message["From"] = sender_email

    if recipient_name:
        message["To"] = formataddr(
            (recipient_name, recipient["email"])
        )
    else:
        message["To"] = recipient["email"]

    message["Subject"] = safe_header(
        subject, MAX_SUBJECT_LENGTH
    )
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid()

    personalized_body = personalize_message(
        body, recipient
    )

    if is_html:
        plain_body = html_to_plain_text(personalized_body)

        if not plain_body:
            plain_body = (
                "Please view this message in an "
                "HTML-compatible email client."
            )

        message.set_content(plain_body)
        message.add_alternative(
            personalized_body,
            subtype="html"
        )
    else:
        message.set_content(personalized_body)

    return message


# =========================================================
# SMTP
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
# SEND ONE RECIPIENT (SEQUENTIAL, SHARED SMTP CONNECTION)
# =========================================================

def send_one_on_connection(
    smtp,
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    is_html
):
    """Send exactly one message using the already-authenticated SMTP session."""
    message = build_email(
        sender_email,
        sender_name,
        recipient,
        subject,
        body,
        is_html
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
            "message": "Recipient refused by SMTP."
        }

    return {
        "email": recipient["email"],
        "status": "accepted",
        "message": "Accepted by Gmail SMTP; Inbox delivery is not confirmed."
    }


# =========================================================
# VALIDATE REQUEST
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
        "isHtml", data.get("is_html", data.get("htmlMode", False))
    )

    consent = data.get(
        "consentConfirmed",
        data.get("consent_confirmed", False)
    )

    if not isinstance(consent, bool) or not consent:
        return None, "Recipient permission confirmation is required."

    if not valid_email(sender_email):
        return None, "Invalid sender email address."

    if not sender_email.endswith("@gmail.com"):
        return None, "Please use a valid Gmail sender address."

    if len(app_password) != 16:
        return None, "A valid 16-character Gmail App Password is required."

    if not subject:
        return None, "Email subject is required."

    if not body:
        return None, "Email body cannot be empty."

    if len(body) > MAX_BODY_LENGTH:
        return None, "Email body is too long."

    if not isinstance(is_html, bool):
        return None, "Invalid HTML setting."

    raw_recipients = data.get(
        "recipients", data.get("recipient", data.get("email", []))
    )

    if isinstance(raw_recipients, dict):
        raw_recipients = [raw_recipients]
    elif isinstance(raw_recipients, str):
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

        if email == sender_email or email in seen:
            continue

        seen.add(email)
        recipients.append(recipient)

    if not recipients:
        return None, "No valid recipients found."

    if len(recipients) > MAX_RECIPIENTS:
        return None, f"Maximum {MAX_RECIPIENTS} recipients allowed."

    return {
        "sender_email": sender_email,
        "sender_name": sender_name,
        "app_password": app_password,
        "subject": subject,
        "body": body,
        "is_html": is_html,
        "recipients": recipients
    }, None


# =========================================================
# SECURITY HEADERS
# =========================================================

@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )
    response.headers["Cache-Control"] = "no-store"

    return response


# =========================================================
# DASHBOARD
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

    submitted_password = request.form.get("password", "")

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
# SEND RECIPIENTS ONE BY ONE
# =========================================================

@app.route("/send-batch", methods=["POST"])
@app.route("/send-single", methods=["POST"])
def send_batch():
    if not login_required():
        return json_error(
            "Your session has expired. Please sign in again.",
            401
        )

    if not request.is_json:
        return json_error("JSON request required.", 400)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("Invalid request data.", 400)

    validated, error = validate_batch(data)
    if error:
        return json_error(error, 400)

    recipients = validated["recipients"]
    single_endpoint = request.path == "/send-single"
    if single_endpoint and len(recipients) != 1:
        return json_error("/send-single accepts exactly one recipient. Use /send-batch for a list.", 400)

    if not SEND_LOCK.acquire(blocking=False):
        return json_error("Another sending job is already running.", 409)

    total = len(recipients)
    total_groups = (total + GROUP_SIZE - 1) // GROUP_SIZE

    results = []
    accepted = 0
    failed = 0
    unknown = 0
    not_attempted = 0
    smtp = None

    try:
        # The legacy /send-single route opens a fresh SMTP session per request.
        # Enforce a conservative pause there as well; do not let a 0.10s browser
        # timer create rapid repeated SMTP logins.
        if single_endpoint:
            time.sleep(SEND_INTERVAL_SECONDS)

        # Authenticate once. Reusing this connection avoids a new TLS/login
        # handshake for every recipient while preserving one-by-one sending.
        smtp = create_smtp_connection(
            validated["sender_email"],
            validated["app_password"]
        )

        for index, recipient in enumerate(recipients):
            group_number = (index // GROUP_SIZE) + 1
            position_in_group = (index % GROUP_SIZE) + 1

            logger.info(
                "Sending recipient %s/%s (group %s/%s, position %s/%s)",
                index + 1,
                total,
                group_number,
                total_groups,
                position_in_group,
                min(GROUP_SIZE, total - ((group_number - 1) * GROUP_SIZE))
            )

            try:
                result = send_one_on_connection(
                    smtp=smtp,
                    sender_email=validated["sender_email"],
                    sender_name=validated["sender_name"],
                    recipient=recipient,
                    subject=validated["subject"],
                    body=validated["body"],
                    is_html=validated["is_html"]
                )
            except smtplib.SMTPAuthenticationError:
                # Authentication failure is account-wide; stop immediately.
                logger.warning("SMTP authentication failed during the sending job.")
                auth_result = {
                    "email": recipient["email"],
                    "status": "failed",
                    "message": "Gmail authentication failed. Check the sender address and 16-character App Password."
                }
                auth_result.update({
                    "group": group_number,
                    "position": position_in_group,
                    "completed": index + 1,
                    "total": total
                })
                results.append(auth_result)
                failed += 1
                not_attempted = total - index - 1
                payload = {
                    "success": False,
                    "total": total,
                    "total_groups": total_groups,
                    "group_size": GROUP_SIZE,
                    "sending_mode": "sequential_one_by_one",
                    "completed": len(results),
                    "accepted": accepted,
                    "failed": failed,
                    "unknown": unknown,
                    "not_attempted": not_attempted,
                    "results": results,
                    "message": "Gmail authentication failed. Check the sender address and App Password."
                }
                if single_endpoint:
                    payload["result"] = auth_result
                return jsonify(payload), 200
            except smtplib.SMTPRecipientsRefused as exc:
                detail = exc.recipients.get(recipient["email"], (None, b""))
                code = detail[0] if detail else "unknown"
                reason = detail[1].decode("utf-8", "replace") if detail and isinstance(detail[1], bytes) else (str(detail[1]) if detail else "Recipient refused")
                result = {
                    "email": recipient["email"],
                    "status": "failed",
                    "message": f"Recipient refused by Gmail SMTP (code {code}): {reason[:180]}"
                }
            except smtplib.SMTPDataError as exc:
                reason = exc.smtp_error.decode("utf-8", "replace") if isinstance(exc.smtp_error, bytes) else str(exc.smtp_error)
                result = {
                    "email": recipient["email"],
                    "status": "failed",
                    "message": f"Gmail rejected the message (SMTP {exc.smtp_code}): {reason[:180]}"
                }
            except smtplib.SMTPResponseException as exc:
                reason = exc.smtp_error.decode("utf-8", "replace") if isinstance(exc.smtp_error, bytes) else str(exc.smtp_error)
                result = {
                    "email": recipient["email"],
                    "status": "failed",
                    "message": f"SMTP rejected the request (code {exc.smtp_code}): {reason[:180]}"
                }
            except (socket.timeout, TimeoutError, OSError, smtplib.SMTPServerDisconnected) as exc:
                logger.warning("SMTP connection issue while sending to %s: %s", recipient["email"], exc)
                result = {
                    "email": recipient["email"],
                    "status": "unknown",
                    "message": "Connection interrupted; final delivery status is unknown. Remaining recipients were not attempted."
                }
            except smtplib.SMTPException:
                logger.exception("SMTP error while sending to %s", recipient["email"])
                result = {
                    "email": recipient["email"],
                    "status": "unknown",
                    "message": "SMTP error; final delivery status may be unknown. Remaining recipients were not attempted."
                }

            result["group"] = group_number
            result["position"] = position_in_group
            result["completed"] = index + 1
            result["total"] = total
            results.append(result)

            if result["status"] == "accepted":
                accepted += 1
            elif result["status"] == "unknown":
                unknown += 1
                not_attempted = total - index - 1
                break
            else:
                failed += 1

            # Do not start the next recipient until this recipient's send
            # attempt has returned. This is strictly sequential, never parallel.
            if index < total - 1:
                time.sleep(SEND_INTERVAL_SECONDS)

        final_payload = {
            "success": failed == 0 and unknown == 0 and not_attempted == 0,
            "total": total,
            "total_groups": total_groups,
            "group_size": GROUP_SIZE,
            "sending_mode": "sequential_one_by_one",
            "accepted": accepted,
            "failed": failed,
            "unknown": unknown,
            "not_attempted": not_attempted,
            "completed": len(results),
            "results": results,
            "message": (
                "Sending process finished. SMTP acceptance does not "
                "confirm Inbox delivery."
            )
        }
        if single_endpoint and results:
            final_payload["result"] = results[0]
        return jsonify(final_payload)

    except smtplib.SMTPAuthenticationError:
        logger.warning("SMTP authentication failed.")
        not_attempted = total - len(results)
        return jsonify({
            "success": False,
            "total": total,
            "completed": len(results),
            "accepted": accepted,
            "failed": failed + 1,
            "unknown": unknown,
            "not_attempted": not_attempted,
            "results": results,
            "message": "Gmail authentication failed. Check the sender address and App Password."
        }), 401

    except Exception:
        logger.exception("Sending job failed.")
        return jsonify({
            "success": False,
            "total": total,
            "completed": len(results),
            "accepted": accepted,
            "failed": failed,
            "unknown": unknown,
            "not_attempted": max(0, total - len(results)),
            "results": results,
            "message": "Sending process stopped due to an unexpected error."
        }), 500

    finally:
        close_smtp(smtp)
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
        return json_error("Endpoint not found.", 404)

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
