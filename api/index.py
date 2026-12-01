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
from email.utils import formataddr, parseaddr, formatdate, make_msgid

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
# EMAIL SETTINGS
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 10

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 998
MAX_BODY_LENGTH = 100000

# --------------------------------------------------
# RESPONSE HELPERS
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({
        "success": False,
        "error": message,
    }), status


# --------------------------------------------------
# CLEANING AND VALIDATION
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


def get_recipient(value):
    if isinstance(value, str):
        return clean_email(value)

    if isinstance(value, dict):
        return clean_email(str(value.get("email", "")))

    return ""


# --------------------------------------------------
# MESSAGE HELPERS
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


def personalize_message(body, recipient):
    local_part = recipient.split("@", 1)[0]

    display_name = (
        re.sub(r"[._-]+", " ", local_part).strip().title()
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

    clean_subject = clean_header(subject)
    clean_sender_name = clean_header(sender_name)[:100]

    message["Subject"] = clean_subject

    message["From"] = (
        formataddr((clean_sender_name, sender_email))
        if clean_sender_name
        else sender_email
    )

    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(
        domain=sender_email.rsplit("@", 1)[1]
    )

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
        clean_plain = (
            html_to_plain_text(personalized_body)
            if "<" in personalized_body and ">" in personalized_body
            else personalized_body
        )
        message.set_content(
            clean_plain,
            charset="utf-8",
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
        timeout=SMTP_TIMEOUT,
    )

    try:
        smtp.ehlo()
        smtp.login(sender_email, app_password)
        return smtp

    except Exception:
        close_smtp(smtp)
        raise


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


# --------------------------------------------------
# SMTP ERROR HANDLING
# --------------------------------------------------

def get_smtp_error(exc):
    code = getattr(exc, "smtp_code", None)

    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "Gmail authentication failed. Check your Gmail App Password."

    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "Gmail refused this recipient address."

    if isinstance(exc, smtplib.SMTPDataError):
        return f"Gmail rejected the message. SMTP code: {code}"

    if isinstance(exc, smtplib.SMTPConnectError):
        return "Could not connect to Gmail SMTP."

    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "SMTP disconnected. Delivery status may be uncertain."

    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "SMTP connection failed or timed out. Delivery status may be uncertain."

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

    supplied_password = request.form.get("password", "")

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
# SEQUENTIAL BATCH SENDER
# --------------------------------------------------

@app.post("/send-batch")
@app.post("/api/send-batch")
def send_batch():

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

    html_mode = data.get("htmlMode", False) is True

    consent = data.get("consentConfirmed", False) is True

    raw_recipients = data.get("recipients", [])

    # ----------------------------------------------
    # VALIDATION
    # ----------------------------------------------

    if (
        not sender_email.endswith("@gmail.com")
        or not valid_email(sender_email)
    ):
        return json_error("Please enter a valid Gmail sender address.")

    if len(app_password) != 16:
        return json_error("Enter your valid 16-character Google App Password.")

    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        return json_error("Please enter a valid email subject.")

    if not body.strip() or len(body) > MAX_BODY_LENGTH:
        return json_error("Please enter a valid email message.")

    if not consent:
        return json_error(
            "Please confirm that recipients have consented to receive emails."
        )

    if not isinstance(raw_recipients, list):
        return json_error("Recipients must be a list.")

    # ----------------------------------------------
    # RECIPIENT VALIDATION
    # ----------------------------------------------

    recipients = []
    seen = set()

    for item in raw_recipients:
        address = get_recipient(item)

        if not address:
            continue

        key = address.lower()

        if key not in seen:
            seen.add(key)
            recipients.append(address)

    if not recipients:
        return json_error("No valid recipients were provided.")

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients allowed."
        )

    invalid = [
        address for address in recipients
        if not valid_email(address)
    ]

    if invalid:
        return json_error(
            "Invalid email addresses: "
            + ", ".join(invalid[:5])
        )

    # ----------------------------------------------
    # SEND USING ONE SMTP CONNECTION
    # ----------------------------------------------

    results = []
    smtp = None
    connection_error = None

    try:
        smtp = create_smtp_connection(
            sender_email,
            app_password,
        )

        for recipient in recipients:

            try:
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
                    results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": "Gmail refused this recipient.",
                    })
                else:
                    results.append({
                        "status": "sent",
                        "email": recipient,
                        "detail": "Accepted by Gmail SMTP. Inbox delivery is not confirmed.",
                    })

            except smtplib.SMTPRecipientsRefused as exc:
                results.append({
                    "status": "failed",
                    "email": recipient,
                    "detail": get_smtp_error(exc),
                })

            except smtplib.SMTPDataError as exc:
                results.append({
                    "status": "failed",
                    "email": recipient,
                    "detail": get_smtp_error(exc),
                })

            except Exception as exc:
                logger.exception(
                    "SMTP failed for recipient %s",
                    recipient,
                )

                results.append({
                    "status": "unknown",
                    "email": recipient,
                    "detail": get_smtp_error(exc),
                })

                connection_error = exc
                break

        completed = len(results)

        if completed < len(recipients):
            for recipient in recipients[completed:]:
                results.append({
                    "status": "not_sent",
                    "email": recipient,
                    "detail": "Not attempted because the SMTP connection failed.",
                })

    except Exception as exc:
        logger.exception("SMTP connection or authentication failed")

        connection_error = exc

        error_message = get_smtp_error(exc)

        results = [
            {
                "status": "failed",
                "email": recipient,
                "detail": error_message,
            }
            for recipient in recipients
        ]

    finally:
        close_smtp(smtp)

    # ----------------------------------------------
    # FINAL COUNTS
    # ----------------------------------------------

    accepted = sum(
        item["status"] == "sent"
        for item in results
    )

    failed = sum(
        item["status"] in ("failed", "unknown")
        for item in results
    )

    not_sent = sum(
        item["status"] == "not_sent"
        for item in results
    )

    return jsonify({
        "success": failed == 0 and not_sent == 0,
        "total": len(recipients),
        "accepted": accepted,
        "failed": failed,
        "not_sent": not_sent,
        "connection_error": bool(connection_error),
        "results": results,
    }), 200


# --------------------------------------------------
# COMPATIBILITY ENDPOINT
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

    data["recipients"] = [data.get("recipient", "")]

    with app.test_request_context(
        "/send-batch",
        method="POST",
        json=data,
    ):
        session.update({"logged_in": True})
        return send_batch()


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(404)
def not_found(error):
    return json_error("Requested endpoint not found.", 404)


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
