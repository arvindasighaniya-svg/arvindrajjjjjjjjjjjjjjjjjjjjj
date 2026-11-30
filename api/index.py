import os
import re
import hmac
import ssl
import smtplib
import secrets
import time
import logging
import unicodedata

from pathlib import Path
from html import unescape
from datetime import timedelta
from email.message import EmailMessage
from email.utils import (
    formataddr,
    parseaddr,
    formatdate,
    make_msgid,
)

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)


# =========================================================
# APP CONFIGURATION
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

IS_VERCEL = (
    os.environ.get("VERCEL", "").lower() == "1"
    or bool(os.environ.get("VERCEL_ENV"))
)

SECRET_KEY = os.environ.get("SESSION_SECRET", "").strip()

if IS_VERCEL and len(SECRET_KEY) < 32:
    raise RuntimeError(
        "SESSION_SECRET must be configured with at least 32 characters."
    )

if not SECRET_KEY:
    SECRET_KEY = secrets.token_hex(32)

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static",
)

app.secret_key = SECRET_KEY

app.config.update(
    SESSION_COOKIE_NAME="email_sender_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_VERCEL,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_PATH="/",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    SESSION_REFRESH_EACH_REQUEST=True,
    MAX_CONTENT_LENGTH=1024 * 1024,
    JSON_SORT_KEYS=False,
)


# =========================================================
# LOGGING
# =========================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# =========================================================
# EMAIL CONFIGURATION
# =========================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000

# Minimum delay between messages in one batch.
# This is for responsible sending, not spam-filter evasion.
SEND_DELAY_SECONDS = 0.30

EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


# =========================================================
# GENERAL HELPERS
# =========================================================

def json_error(message, status=400):
    return jsonify({
        "success": False,
        "error": message,
    }), status


def clean_text(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)

    return value.strip()


def clean_email(value):
    value = clean_text(value)

    if not value:
        return ""

    return value.replace(" ", "").lower()


def valid_email(value):
    if not isinstance(value, str):
        return False

    value = value.strip()

    if len(value) > 254:
        return False

    if not EMAIL_PATTERN.fullmatch(value):
        return False

    parsed_name, parsed_email = parseaddr(value)

    return parsed_email == value and not parsed_name


def safe_header(value, max_length=200):
    value = clean_text(value)

    if "\r" in value or "\n" in value:
        raise ValueError("Invalid header value.")

    if len(value) > max_length:
        raise ValueError("Header value is too long.")

    return value


def recipient_address(value):
    if isinstance(value, str):
        return clean_email(value.replace('"', "").replace("'", ""))

    if isinstance(value, dict):
        return clean_email(str(value.get("email", "")).replace('"', "").replace("'", ""))

    return ""


# =========================================================
# SPINTAX
# =========================================================

SPINTAX_PATTERN = re.compile(r"\{([^{}]+)\}")


def expand_spintax(text):
    if not isinstance(text, str):
        return ""

    def replace_match(match):
        choices = match.group(1).split("|")

        if not choices:
            return ""

        # Only supports simple user-authored alternatives.
        return choices[secrets.randbelow(len(choices))].strip()

    previous = None
    steps = 0

    while previous != text and steps < 50:
        previous = text
        steps += 1
        text = SPINTAX_PATTERN.sub(replace_match, text)

    return text


# =========================================================
# HTML TO TEXT
# =========================================================

def html_to_plain_text(value):
    value = re.sub(
        r"(?i)<br\s*/?>",
        "\n",
        value,
    )

    value = re.sub(
        r"(?i)</(p|div|h[1-6]|li)>",
        "\n",
        value,
    )

    value = re.sub(
        r"<[^>]+>",
        "",
        value,
    )

    value = unescape(value)

    value = re.sub(
        r"\n{3,}",
        "\n\n",
        value,
    )

    return value.strip()


# =========================================================
# PERSONALIZATION
# =========================================================

def personalize_text(text, recipient, sender_name=""):
    email = recipient

    username = email.split("@", 1)[0]

    name = username.replace(".", " ")
    name = name.replace("_", " ")
    name = name.replace("-", " ")
    name = name.title().strip() or username

    replacements = {
        "{{email}}": email,
        "{{username}}": username,
        "{{name}}": name,
        "{{sender_name}}": sender_name,
    }

    for key, value in replacements.items():
        text = text.replace(key, value)

    return text


# =========================================================
# EMAIL CREATION
# =========================================================

def build_email(
    sender_name,
    sender_email,
    recipient,
    subject,
    body,
    html_mode=False,
):
    message = EmailMessage()

    sender_name = safe_header(sender_name, 100)
    sender_email = clean_email(sender_email)
    recipient = clean_email(recipient)

    subject = safe_header(
        expand_spintax(subject),
        MAX_SUBJECT_LENGTH,
    )

    body = expand_spintax(body)

    body = personalize_text(
        body,
        recipient,
        sender_name,
    )

    subject = personalize_text(
        subject,
        recipient,
        sender_name,
    )

    message["From"] = (
        formataddr((sender_name, sender_email))
        if sender_name
        else sender_email
    )

    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Subject"] = subject
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(
        domain=sender_email.split("@", 1)[1]
    )

    if html_mode:
        plain_body = html_to_plain_text(body)

        message.set_content(
            plain_body or "Please view this email in an HTML-compatible email client.",
            charset="utf-8",
        )

        message.add_alternative(
            body,
            subtype="html",
            charset="utf-8",
        )

    else:
        clean_plain = (
            html_to_plain_text(body)
            if "<" in body and ">" in body
            else body
        )
        message.set_content(
            clean_plain,
            charset="utf-8",
        )

    return message


# =========================================================
# SMTP CONNECTION
# =========================================================

def create_smtp_connection(sender_email, app_password):
    if not valid_email(sender_email):
        raise ValueError("Invalid Gmail address.")

    if not app_password:
        raise ValueError("Gmail App Password is required.")

    context = ssl.create_default_context()

    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        timeout=SMTP_TIMEOUT,
        context=context,
    )

    try:
        smtp.login(
            sender_email,
            app_password,
        )
        return smtp
    except Exception:
        try:
            smtp.close()
        except Exception:
            pass
        raise


# =========================================================
# SEND ONE EMAIL
# =========================================================

def send_single_email(
    smtp,
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    html_mode=False,
):
    message = build_email(
        sender_name=sender_name,
        sender_email=sender_email,
        recipient=recipient,
        subject=subject,
        body=body,
        html_mode=html_mode,
    )

    refused = smtp.send_message(
        message,
        from_addr=sender_email,
        to_addrs=[recipient],
    )

    if refused:
        raise smtplib.SMTPRecipientsRefused(refused)

    return True


# =========================================================
# FAILED RESULT
# =========================================================

def failed_result(email, message, status="failed"):
    return {
        "email": email,
        "status": status,
        "message": message,
    }


# =========================================================
# LOGIN REQUIRED
# =========================================================

def is_logged_in():
    return session.get("logged_in") is True


# =========================================================
# HOME
# =========================================================

@app.route("/", methods=["GET"])
def index():
    if not is_logged_in():
        return redirect(url_for("login"))

    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)

    return render_template(
        "index.html",
        csrf_token=session["csrf_token"],
    )


# =========================================================
# LOGIN
# =========================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if is_logged_in():
            return redirect(url_for("index"))

        return render_template("login.html")

    configured_password = os.environ.get(
        "LOGIN_PASSWORD",
        "",
    )

    if not configured_password:
        return render_template(
            "login.html",
            error="LOGIN_PASSWORD is not configured.",
        ), 500

    submitted_password = request.form.get(
        "password",
        "",
    )

    if not hmac.compare_digest(
        submitted_password,
        configured_password,
    ):
        return render_template(
            "login.html",
            error="Incorrect password. Please try again.",
        ), 401

    session.clear()

    session["logged_in"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True

    return redirect(url_for("index"))


# =========================================================
# LOGOUT
# =========================================================

@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()

    return redirect(url_for("login"))


# =========================================================
# SEND BATCH
# =========================================================

@app.route("/send-batch", methods=["POST"])
def send_batch():

    # Login check
    if not is_logged_in():
        return json_error(
            "Your session has expired. Please sign in again.",
            401,
        )

    # CSRF check
    csrf_header = request.headers.get(
        "X-CSRF-Token",
        "",
    )

    csrf_session = session.get(
        "csrf_token",
        "",
    )

    if (
        not csrf_header
        or not csrf_session
        or not hmac.compare_digest(
            csrf_header,
            csrf_session,
        )
    ):
        return json_error(
            "Security token is invalid. Refresh the page and try again.",
            403,
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("Invalid JSON request.")

    # Sender details
    sender_email = clean_email(
        data.get("senderEmail", "")
    )

    sender_name = clean_text(
        data.get("senderName", "")
    )

    app_password = clean_text(
        data.get("appPassword", "")
    ).replace(" ", "")

    subject = clean_text(
        data.get("subject", "")
    )

    body = data.get("body", "")

    html_mode = data.get(
        "htmlMode",
        False,
    )

    consent_confirmed = data.get(
        "consentConfirmed",
        False,
    )

    # Validate sender
    if not valid_email(sender_email):
        return json_error(
            "Please enter a valid Gmail address."
        )

    if len(app_password) < 16:
        return json_error(
            "Please enter a valid Gmail App Password."
        )

    if len(sender_name) > 100:
        return json_error(
            "Sender name is too long."
        )

    if not subject:
        return json_error(
            "Email subject is required."
        )

    if len(subject) > MAX_SUBJECT_LENGTH:
        return json_error(
            "Subject is too long."
        )

    if not isinstance(body, str) or not body.strip():
        return json_error(
            "Email message is required."
        )

    if len(body) > MAX_BODY_LENGTH:
        return json_error(
            "Email message is too long."
        )

    if not isinstance(html_mode, bool):
        return json_error(
            "Invalid email mode."
        )

    # Consent is mandatory.
    if consent_confirmed is not True:
        return json_error(
            "Please confirm that all recipients have explicitly opted in."
        )

    # Recipient list
    recipients = data.get("recipients")

    if not isinstance(recipients, list):
        return json_error(
            "Recipients must be a list."
        )

    if not recipients:
        return json_error(
            "Please add at least one recipient."
        )

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients are allowed per batch."
        )

    # Validate and deduplicate
    valid_recipients = []
    seen = set()
    invalid_recipients = []

    for item in recipients:
        email = recipient_address(item)

        if not email or not valid_email(email):
            invalid_recipients.append(str(item)[:254])
            continue

        if email in seen:
            continue

        seen.add(email)
        valid_recipients.append(email)

    if invalid_recipients:
        return jsonify({
            "success": False,
            "error": "One or more recipient addresses are invalid.",
            "invalid_recipients": invalid_recipients,
        }), 400

    if not valid_recipients:
        return json_error(
            "No valid recipients were provided."
        )

    # Prevent sending to the sender's own address.
    if sender_email in valid_recipients:
        return json_error(
            "The sender address cannot be included as a recipient."
        )

    results = []
    accepted = 0
    failed = 0
    unknown = 0

    smtp = None

    try:
        smtp = create_smtp_connection(
            sender_email,
            app_password,
        )

        for index, recipient in enumerate(valid_recipients):

            try:
                send_single_email(
                    smtp=smtp,
                    sender_email=sender_email,
                    sender_name=sender_name,
                    recipient=recipient,
                    subject=subject,
                    body=body,
                    html_mode=html_mode,
                )

                accepted += 1

                results.append({
                    "email": recipient,
                    "status": "sent",
                    "message": "Accepted by the SMTP server.",
                })

            except smtplib.SMTPRecipientsRefused:
                failed += 1

                results.append(
                    failed_result(
                        recipient,
                        "Recipient was refused by the SMTP server.",
                    )
                )

            except smtplib.SMTPAuthenticationError:
                failed += 1

                results.append(
                    failed_result(
                        recipient,
                        "Gmail authentication failed.",
                    )
                )

                # Authentication errors affect the whole connection.
                break

            except (
                smtplib.SMTPServerDisconnected,
                TimeoutError,
                OSError,
            ) as exc:
                # SMTP may have accepted the message before the
                # connection failed. Do not retry automatically.
                unknown += 1

                results.append(
                    failed_result(
                        recipient,
                        "Delivery outcome is unknown. Check the mailbox before retrying.",
                        status="unknown",
                    )
                )

                logger.warning(
                    "SMTP outcome unknown for recipient: %s (%s)",
                    recipient,
                    type(exc).__name__,
                )

                break

            except smtplib.SMTPException as exc:
                failed += 1

                results.append(
                    failed_result(
                        recipient,
                        "SMTP error: " + str(exc)[:250],
                    )
                )

            except Exception:
                failed += 1

                logger.exception(
                    "Unexpected sending error."
                )

                results.append(
                    failed_result(
                        recipient,
                        "Unexpected error while preparing or sending this email.",
                    )
                )

            # Controlled sending interval.
            if index < len(valid_recipients) - 1:
                time.sleep(SEND_DELAY_SECONDS)

    except smtplib.SMTPAuthenticationError:
        return json_error(
            "Gmail login failed. Check your Gmail address and App Password.",
            401,
        )

    except (TimeoutError, OSError, smtplib.SMTPException) as exc:
        logger.exception("SMTP connection failed.")

        return json_error(
            "Could not connect to Gmail SMTP: " + str(exc)[:200],
            502,
        )

    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass

    total = len(valid_recipients)

    return jsonify({
        "success": failed == 0 and unknown == 0,
        "total": total,
        "accepted": accepted,
        "failed": failed,
        "unknown": unknown,
        "results": results,
    })


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(413)
def request_too_large(error):
    return json_error(
        "Request is too large.",
        413,
    )


@app.errorhandler(404)
def not_found(error):
    return json_error(
        "Requested page was not found.",
        404,
    )


@app.errorhandler(405)
def method_not_allowed(error):
    return json_error(
        "This request method is not allowed.",
        405,
    )


@app.errorhandler(500)
def internal_server_error(error):
    logger.exception("Internal server error.")

    return json_error(
        "An internal server error occurred. Check Vercel logs.",
        500,
    )


# =========================================================
# VERCEL ENTRY POINT
# =========================================================

application = app
