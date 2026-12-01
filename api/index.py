import os
import re
import hmac
import ssl
import smtplib
import logging
import unicodedata

from concurrent.futures import ThreadPoolExecutor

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
SMTP_TIMEOUT = 20

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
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
        email = value.get("email", "")
        return clean_email(email) if isinstance(email, str) else ""

    return ""


# --------------------------------------------------
# MESSAGE HELPERS
# --------------------------------------------------

def html_to_plain_text(content):
    content = re.sub(
        r"(?is)<(script|style).*?>.*?</\1>",
        "",
        content,
    )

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
    message["Message-ID"] = make_msgid()

    if html_mode:
        plain_text = html_to_plain_text(personalized_body)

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
        try:
            smtp.close()
        except Exception:
            pass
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

    return "Email sending failed. Check the server logs for details."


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

    configured_password = os.environ.get("LOGIN_PASSWORD", "")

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
# BATCH VALIDATION
# --------------------------------------------------

def validate_batch(data):
    if not isinstance(data, dict):
        return None, json_error("A valid JSON request is required.")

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

    body = data.get("body") or ""

    if not isinstance(body, str):
        return None, json_error("Email message must be text.")

    html_mode = data.get("htmlMode", False) is True
    consent = data.get("consentConfirmed", False) is True
    raw_recipients = data.get("recipients", [])

    if (
        not sender_email.endswith("@gmail.com")
        or not valid_email(sender_email)
    ):
        return None, json_error("Please enter a valid Gmail sender address.")

    if len(app_password) != 16:
        return None, json_error("Enter your valid 16-character Google App Password.")

    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        return None, json_error(
            f"Subject must be between 1 and {MAX_SUBJECT_LENGTH} characters."
        )

    if not body.strip() or len(body) > MAX_BODY_LENGTH:
        return None, json_error("Please enter a valid email message.")

    if not consent:
        return None, json_error(
            "Please confirm that recipients have consented to receive emails."
        )

    if not isinstance(raw_recipients, list):
        return None, json_error("Recipients must be a list.")

    if len(raw_recipients) > MAX_RECIPIENTS:
        return None, json_error(
            f"Maximum {MAX_RECIPIENTS} recipients allowed."
        )

    recipients = []
    seen = set()

    for item in raw_recipients:
        address = get_recipient(item)

        if not address:
            continue

        if not valid_email(address):
            return None, json_error(
                f"Invalid email address: {address[:100]}"
            )

        key = address.lower()

        if key not in seen:
            seen.add(key)
            recipients.append(address)

    if not recipients:
        return None, json_error("No valid recipients were provided.")

    if len(recipients) > MAX_RECIPIENTS:
        return None, json_error(
            f"Maximum {MAX_RECIPIENTS} unique recipients allowed."
        )

    return {
        "sender_email": sender_email,
        "app_password": app_password,
        "sender_name": sender_name,
        "subject": subject,
        "body": body,
        "html_mode": html_mode,
        "recipients": recipients,
    }, None


# --------------------------------------------------
# SEQUENTIAL SENDING ENGINE
# --------------------------------------------------

def process_batch(data):
    validated, error_response = validate_batch(data)

    if error_response:
        return error_response

    sender_email = validated["sender_email"]
    app_password = validated["app_password"]
    sender_name = validated["sender_name"]
    subject = validated["subject"]
    body = validated["body"]
    html_mode = validated["html_mode"]
    recipients = validated["recipients"]

    # A small, bounded worker pool reduces sequential waiting without
    # opening one SMTP connection for every recipient.
    worker_count = min(3, len(recipients))
    chunks = [recipients[index::worker_count] for index in range(worker_count)]

    def send_chunk(chunk):
        chunk_results = []
        smtp = None

        try:
            smtp = create_smtp_connection(sender_email, app_password)
        except Exception as exc:
            logger.exception("SMTP connection or authentication failed")
            error_message = get_smtp_error(exc)
            return [
                {
                    "status": "failed",
                    "email": recipient,
                    "detail": error_message,
                }
                for recipient in chunk
            ]

        try:
            for index, recipient in enumerate(chunk):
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
                        chunk_results.append({
                            "status": "failed",
                            "email": recipient,
                            "detail": "Gmail refused this recipient.",
                        })
                    else:
                        chunk_results.append({
                            "status": "sent",
                            "email": recipient,
                            "detail": (
                                "Accepted by Gmail SMTP. "
                                "Inbox delivery is not confirmed."
                            ),
                        })

                except smtplib.SMTPRecipientsRefused as exc:
                    chunk_results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": get_smtp_error(exc),
                    })

                except smtplib.SMTPDataError as exc:
                    chunk_results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": get_smtp_error(exc),
                    })

                except Exception as exc:
                    logger.exception(
                        "Sending failed for recipient %s",
                        recipient,
                    )
                    chunk_results.append({
                        "status": "unknown",
                        "email": recipient,
                        "detail": get_smtp_error(exc),
                    })

                    # A disconnect can leave delivery uncertain. Do not
                    # retry automatically because that could send duplicates.
                    for remaining in chunk[index + 1:]:
                        chunk_results.append({
                            "status": "not_sent",
                            "email": remaining,
                            "detail": (
                                "Not attempted because the SMTP connection "
                                "failed; delivery status of the previous "
                                "message may be uncertain."
                            ),
                        })
                    break
        finally:
            close_smtp(smtp)

        return chunk_results

    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        chunk_results = list(executor.map(send_chunk, chunks))

    all_results = [
        result
        for group in chunk_results
        for result in group
    ]

    # Keep the response in the same order as the submitted recipient list.
    result_by_email = {
        item["email"].lower(): item
        for item in all_results
    }
    results = [
        result_by_email.get(
            recipient.lower(),
            {
                "status": "not_sent",
                "email": recipient,
                "detail": "No result was returned for this recipient.",
            },
        )
        for recipient in recipients
    ]

    accepted = sum(item["status"] == "sent" for item in results)
    failed = sum(
        item["status"] in ("failed", "unknown")
        for item in results
    )
    not_sent = sum(item["status"] == "not_sent" for item in results)

    return jsonify({
        "success": failed == 0 and not_sent == 0,
        "total": len(recipients),
        "accepted": accepted,
        "failed": failed,
        "not_sent": not_sent,
        "connection_error": failed > 0 or not_sent > 0,
        "results": results,
    }), 200

# --------------------------------------------------
# BATCH ENDPOINT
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
    return process_batch(data)


# --------------------------------------------------
# SINGLE RECIPIENT ENDPOINT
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

    data = dict(data)
    data["recipients"] = [data.get("recipient", "")]

    return process_batch(data)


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
