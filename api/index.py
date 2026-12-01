
import os
import re
import hmac
import ssl
import smtplib
import logging
import unicodedata

from pathlib import Path
from html import unescape
from email.message import EmailMessage
from email.utils import formataddr, parseaddr, formatdate

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)


# --------------------------------------------------
# APP CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static",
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
    MAX_CONTENT_LENGTH=1024 * 1024,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


# --------------------------------------------------
# EMAIL CONFIGURATION
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 20

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 998
MAX_BODY_LENGTH = 100000


# --------------------------------------------------
# JSON RESPONSE
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({
        "success": False,
        "error": message,
    }), status


# --------------------------------------------------
# INPUT CLEANING
# --------------------------------------------------

def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)

    value = "".join(
        char for char in value
        if char.isprintable()
        and not unicodedata.category(char).startswith("C")
    )

    return value.strip().replace(" ", "")


def clean_header(value):
    if not isinstance(value, str):
        return ""

    return re.sub(
        r"[\r\n\x00]+",
        " ",
        value,
    ).strip()


def valid_email(value):
    value = clean_email(value)

    if not value or len(value) > 254:
        return False

    _, address = parseaddr(value)

    if address != value or "@" not in address:
        return False

    local, domain = address.rsplit("@", 1)

    if not local or not domain:
        return False

    if len(local) > 64 or len(domain) > 253:
        return False

    if "." not in domain:
        return False

    if domain.startswith(".") or domain.endswith("."):
        return False

    if ".." in address:
        return False

    if any(char.isspace() for char in address):
        return False

    return True


# --------------------------------------------------
# RECIPIENT CLEANING
# --------------------------------------------------

def get_recipient(value):
    if isinstance(value, str):
        return clean_email(value)

    if isinstance(value, dict):
        return clean_email(
            str(value.get("email", ""))
        )

    return ""


# --------------------------------------------------
# HTML TO TEXT
# --------------------------------------------------

def html_to_plain_text(content):
    content = re.sub(
        r"(?i)<br\s*/?>",
        "\n",
        content,
    )

    content = re.sub(
        r"(?i)</(p|div|tr|li|h[1-6])>",
        "\n",
        content,
    )

    content = re.sub(
        r"<[^>]*>",
        "",
        content,
    )

    content = unescape(content)

    content = re.sub(
        r"\n{3,}",
        "\n\n",
        content,
    )

    return content.strip()


# --------------------------------------------------
# EMAIL PERSONALIZATION
# --------------------------------------------------

def personalize_message(body, recipient):
    local_part = recipient.split("@", 1)[0]

    display_name = (
        re.sub(r"[._-]+", " ", local_part)
        .strip()
        .title()
        or local_part
    )

    return (
        body.replace("{{name}}", display_name)
        .replace("{{username}}", local_part)
        .replace("{{email}}", recipient)
    )


# --------------------------------------------------
# EMAIL BUILDER
# --------------------------------------------------

def build_email(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    html_mode,
):
    message = EmailMessage()

    personalized_body = personalize_message(
        body,
        recipient,
    )

    message["Subject"] = clean_header(subject)

    sender_name = clean_header(sender_name)[:100]

    message["From"] = (
        formataddr((sender_name, sender_email))
        if sender_name
        else sender_email
    )

    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)

    if html_mode:
        plain_text = html_to_plain_text(
            personalized_body
        )

        message.set_content(
            plain_text or "Please view this email in an HTML-compatible email client.",
            charset="utf-8",
        )

        message.add_alternative(
            personalized_body,
            subtype="html",
            charset="utf-8",
        )

    else:
        message.set_content(
            personalized_body,
            charset="utf-8",
        )

    return message


# --------------------------------------------------
# SMTP CONNECTION
# --------------------------------------------------

def send_email(
    sender_email,
    app_password,
    sender_name,
    recipient,
    subject,
    body,
    html_mode,
):
    context = ssl.create_default_context()

    smtp = None

    try:
        smtp = smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            context=context,
            timeout=SMTP_TIMEOUT,
        )

        smtp.ehlo()

        smtp.login(
            sender_email,
            app_password,
        )

        message = build_email(
            sender_email=sender_email,
            sender_name=sender_name,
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
            return {
                "success": False,
                "status": "failed",
                "email": recipient,
                "detail": "Gmail refused this recipient.",
            }

        return {
            "success": True,
            "status": "sent",
            "email": recipient,
            "detail": "Accepted by Gmail SMTP. Final delivery is not yet confirmed.",
        }

    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass


# --------------------------------------------------
# SMTP ERROR HANDLING
# --------------------------------------------------

def get_smtp_error(exc):
    code = getattr(exc, "smtp_code", None)

    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "Gmail authentication failed. Check your Gmail address and 16-character Google App Password."

    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "Gmail refused the recipient address."

    if isinstance(exc, smtplib.SMTPDataError):
        return f"Gmail rejected the message. SMTP code: {code}"

    if isinstance(exc, smtplib.SMTPConnectError):
        return "Could not connect to Gmail SMTP."

    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "Gmail SMTP disconnected. Delivery status may be uncertain."

    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "SMTP connection timed out or failed. Delivery status may be uncertain."

    return str(exc)[:200]


# --------------------------------------------------
# LOGIN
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

    supplied_password = request.form.get(
        "password",
        "",
    )

    configured_password = os.environ.get(
        "LOGIN_PASSWORD",
        "",
    )

    if not configured_password:
        return render_template(
            "login.html",
            error="LOGIN_PASSWORD is not configured.",
        ), 500

    if not hmac.compare_digest(
        supplied_password,
        configured_password,
    ):
        return render_template(
            "login.html",
            error="Incorrect workspace password.",
        ), 401

    session.clear()
    session["logged_in"] = True
    session.permanent = True

    return redirect(url_for("home"))


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# SEND ONE EMAIL
# --------------------------------------------------

@app.post("/send-one")
@app.post("/api/send-one")
def send_one():

    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please sign in again.",
            401,
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("A valid JSON request is required.")

    sender_email = clean_email(
        str(data.get("senderEmail") or "").lower()
    )

    app_password = (
        str(data.get("appPassword") or "")
        .strip()
        .replace(" ", "")
    )

    sender_name = clean_header(
        str(data.get("senderName") or "")
    )[:100]

    subject = clean_header(
        str(data.get("subject") or "")
    )

    body = str(data.get("body") or "")

    recipient = get_recipient(
        data.get("recipient", "")
    )

    html_mode = data.get("htmlMode", False) is True

    consent = data.get("consentConfirmed", False) is True

    # ----------------------------------------------
    # VALIDATION
    # ----------------------------------------------

    if (
        not sender_email.endswith("@gmail.com")
        or not valid_email(sender_email)
    ):
        return json_error("Please enter a valid Gmail sender address.")

    if not app_password or len(app_password) != 16:
        return json_error("Enter your valid 16-character Google App Password.")

    if not valid_email(recipient):
        return json_error("Invalid recipient email address.")

    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        return json_error("Please enter a valid email subject.")

    if not body.strip():
        return json_error("Email message body is required.")

    if len(body) > MAX_BODY_LENGTH:
        return json_error("Email message body is too large.")

    if not consent:
        return json_error(
            "Please confirm that the recipient has consented to receive this email."
        )

    # ----------------------------------------------
    # SEND
    # ----------------------------------------------

    try:
        result = send_email(
            sender_email=sender_email,
            app_password=app_password,
            sender_name=sender_name,
            recipient=recipient,
            subject=subject,
            body=body,
            html_mode=html_mode,
        )

        return jsonify(result), 200

    except Exception as exc:
        logger.exception(
            "Email sending failed for recipient"
        )

        return jsonify({
            "success": False,
            "status": "failed",
            "email": recipient,
            "detail": get_smtp_error(exc),
        }), 200


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/api") or request.path.startswith("/send"):
        return json_error("Requested endpoint not found.", 404)

    return json_error("Page not found.", 404)


@app.errorhandler(405)
def method_not_allowed(error):
    return json_error("HTTP method not allowed.", 405)


@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    logger.exception("Internal server error")
    return json_error("An internal server error occurred.", 500)


# --------------------------------------------------
# VERCEL ENTRY POINT
# --------------------------------------------------

application = app
