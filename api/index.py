import os
import re
import hmac
import ssl
import smtplib
import random
import hashlib
import logging
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from datetime import timedelta
from html import unescape
from email.message import EmailMessage
from email.utils import formataddr, parseaddr, make_msgid, formatdate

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

SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip()
LOGIN_PASSWORD_SECRET = os.environ.get("LOGIN_PASSWORD", "")

if SESSION_SECRET:
    app.secret_key = SESSION_SECRET
elif LOGIN_PASSWORD_SECRET:
    app.secret_key = hashlib.sha256(
        ("secure-mail-session:" + LOGIN_PASSWORD_SECRET).encode("utf-8")
    ).hexdigest()
else:
    app.secret_key = "local-development-only-change-this-secret"

IS_VERCEL = os.environ.get("VERCEL", "").lower() == "1"

app.config.update(
    SESSION_COOKIE_NAME="secure_mail_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_VERCEL,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_PATH="/",
    SESSION_REFRESH_EACH_REQUEST=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --------------------------------------------------
# GMAIL SMTP SETTINGS
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 10

MAX_RECIPIENTS = 25
MAX_WORKERS = 6
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000


# --------------------------------------------------
# RESPONSE & INPUT HELPERS
# --------------------------------------------------

def json_error(message, status=400, **extra):
    payload = {"success": False, "error": message}
    payload.update(extra)
    return jsonify(payload), status


def clean_text(value, limit=None):
    if not isinstance(value, str):
        value = str(value or "")
    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        ch for ch in value
        if ch.isprintable() and not unicodedata.category(ch).startswith("C")
    )
    value = value.strip()
    return value[:limit] if limit else value


def clean_header(value):
    if not isinstance(value, str):
        value = str(value or "")
    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        ch for ch in value
        if ch.isprintable() and not unicodedata.category(ch).startswith("C")
    )
    return re.sub(r"[\r\n]+", " ", value).strip()


def clean_email(value):
    if not isinstance(value, str):
        return ""
    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        ch for ch in value
        if ch.isprintable() and not unicodedata.category(ch).startswith("C")
    )
    return value.replace("\xa0", "").strip().replace(" ", "")


def valid_email(value):
    value = clean_email(value)
    if not value or len(value) > 254:
        return False

    display_name, address = parseaddr(value)
    if display_name or address != value or "@" not in address:
        return False

    local, domain = address.rsplit("@", 1)
    if (
        not local
        or not domain
        or len(local) > 64
        or len(domain) > 253
        or "." not in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in address
        or any(ch.isspace() for ch in address)
    ):
        return False

    return True


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item.replace('"', "").replace("'", ""))
    if isinstance(item, dict):
        value = item.get("email", "")
        return clean_email(str(value).replace('"', "").replace("'", ""))
    return ""


# --------------------------------------------------
# CONTENT & EMAIL BUILDER
# --------------------------------------------------

def expand_spintax(value):
    if not isinstance(value, str):
        return ""
    pattern = re.compile(r"\{([^{}]+)\}")
    steps = 0
    while pattern.search(value) and steps < 50:
        steps += 1
        value = pattern.sub(
            lambda match: random.choice(match.group(1).split("|")),
            value,
        )
    return value


def html_to_plain_text(html_content):
    text = re.sub(r"(?is)<(script|style).*?>.*?</\1>", "", html_content)
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|div|tr|li|h[1-6])>", "\n", text)
    text = re.sub(r"<[^>]+?>", "", text)
    text = unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def build_email(sender_email, sender_name, recipient, subject, body, html_mode=False):
    local_part = recipient.split("@", 1)[0]
    display_name = re.sub(r"[._-]+", " ", local_part).strip().title() or local_part

    personalized_body = (
        body.replace("{{name}}", display_name)
        .replace("{{username}}", local_part)
        .replace("{{email}}", recipient)
    )
    personalized_body = expand_spintax(personalized_body)
    personalized_subject = expand_spintax(subject)

    safe_sender_name = clean_header(sender_name)[:100]
    safe_subject = clean_header(personalized_subject)[:MAX_SUBJECT_LENGTH]

    message = EmailMessage()
    message["Subject"] = safe_subject
    message["From"] = (
        formataddr((safe_sender_name, sender_email))
        if safe_sender_name
        else sender_email
    )
    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=False)
    sender_domain = sender_email.rsplit("@", 1)[1]
    message["Message-ID"] = make_msgid(domain=sender_domain)

    if html_mode:
        plain_text = html_to_plain_text(personalized_body)
        message.set_content(
            plain_text or "Please view this message in an HTML-compatible email client.",
            charset="utf-8",
        )
        message.add_alternative(personalized_body, subtype="html", charset="utf-8")
    else:
        clean_plain = (
            html_to_plain_text(personalized_body)
            if "<" in personalized_body and ">" in personalized_body
            else personalized_body
        )
        message.set_content(clean_plain, charset="utf-8")

    return message


# --------------------------------------------------
# SMTP CONNECTION & ERROR HELPERS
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
    if smtp is not None:
        try:
            smtp.quit()
        except Exception:
            try:
                smtp.close()
            except Exception:
                pass


def format_smtp_error(exc):
    code = getattr(exc, "smtp_code", None)
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "Gmail authentication failed. Check your Google App Password."
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "Gmail refused this recipient address."
    if isinstance(exc, smtplib.SMTPDataError):
        return f"Gmail rejected the message (SMTP {code})."
    if isinstance(exc, smtplib.SMTPConnectError):
        return "Could not connect to Gmail SMTP."
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "SMTP disconnected unexpectedly."
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "SMTP connection timed out or failed."
    return str(exc)[:180] or "Email sending failed."


@app.after_request
def prevent_private_response_caching(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Vary"] = "Cookie"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# --------------------------------------------------
# LOGIN / SESSION ROUTES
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
        return (
            render_template("login.html", error="LOGIN_PASSWORD is not configured."),
            500,
        )

    if not hmac.compare_digest(supplied_password, configured_password):
        return (
            render_template("login.html", error="Incorrect workspace password."),
            401,
        )

    session.clear()
    session["logged_in"] = True
    session.permanent = True
    session.modified = True
    return redirect(url_for("home"))


@app.get("/session-check")
def session_check():
    if session.get("logged_in") is True:
        return jsonify({"authenticated": True}), 200
    return jsonify({"authenticated": False}), 401


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# VALIDATION & SENDING ENGINE
# --------------------------------------------------

def validate_payload(data, single_mode=False):
    if not isinstance(data, dict):
        return None, json_error("A valid JSON request body is required.")

    sender_email = clean_email(
        str(data.get("senderEmail") or data.get("gmail") or "").lower()
    )
    app_password = (
        str(data.get("appPassword") or data.get("app_password") or "")
        .strip()
        .replace(" ", "")
    )
    sender_name = clean_header(
        str(data.get("senderName") or data.get("sender_name") or "")
    )[:100]
    subject = clean_header(
        str(data.get("subject") or "")
    )[:MAX_SUBJECT_LENGTH]
    body = data.get("body")

    if body is None:
        body = ""
    if not isinstance(body, str):
        return None, json_error("Email message body must be text.")
    if len(body) > MAX_BODY_LENGTH:
        return None, json_error(f"Email body cannot exceed {MAX_BODY_LENGTH} characters.")

    html_mode = data.get("htmlMode", data.get("is_html", False)) is True
    consent = data.get("consentConfirmed", data.get("consent_confirmed", False)) is True

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return None, json_error("Please enter a valid Gmail sender address.")
    if not app_password or len(app_password) != 16:
        return None, json_error("Enter a valid 16-character Google App Password.")
    if not subject:
        return None, json_error("Please enter a valid email subject.")
    if not body.strip():
        return None, json_error("Email message body is required.")
    if not consent:
        return None, json_error(
            "Please confirm that recipients have consented to receive emails."
        )

    if single_mode:
        single_addr = recipient_address(data.get("recipient", ""))
        if not valid_email(single_addr):
            return None, json_error("Invalid recipient email address.")
        recipients = [single_addr]
    else:
        raw_recipients = data.get("recipients", [])
        if not isinstance(raw_recipients, list):
            return None, json_error("Recipients must be provided as a list.")

        recipients = []
        seen = set()
        for item in raw_recipients:
            address = recipient_address(item)
            if not address:
                continue
            if not valid_email(address):
                return None, json_error(f"Invalid email address: {address[:100]}")
            key = address.casefold()
            if key not in seen:
                seen.add(key)
                recipients.append(address)

        if not recipients:
            return None, json_error("Please provide at least one valid recipient.")
        if len(recipients) > MAX_RECIPIENTS:
            return None, json_error(
                f"Maximum {MAX_RECIPIENTS} recipients allowed per batch."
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


def run_send(data, single_mode=False):
    validated, error_response = validate_payload(data, single_mode=single_mode)
    if error_response is not None:
        return error_response

    sender_email = validated["sender_email"]
    app_password = validated["app_password"]
    sender_name = validated["sender_name"]
    subject = validated["subject"]
    body = validated["body"]
    html_mode = validated["html_mode"]
    recipients = validated["recipients"]

    worker_count = min(MAX_WORKERS, len(recipients))
    chunks = [recipients[index::worker_count] for index in range(worker_count)]

    def send_chunk(chunk):
        chunk_results = []
        smtp = None

        try:
            smtp = create_smtp_connection(sender_email, app_password)
        except Exception as exc:
            logger.exception("SMTP connection or authentication failed")
            err_msg = format_smtp_error(exc)
            return [
                {
                    "status": "failed",
                    "email": addr,
                    "detail": err_msg,
                }
                for addr in chunk
            ]

        try:
            for idx, addr in enumerate(chunk):
                try:
                    message = build_email(
                        sender_email=sender_email,
                        sender_name=sender_name,
                        recipient=addr,
                        subject=subject,
                        body=body,
                        html_mode=html_mode,
                    )
                    refused = smtp.send_message(
                        message,
                        from_addr=sender_email,
                        to_addrs=[addr],
                    )
                    if refused:
                        chunk_results.append({
                            "status": "failed",
                            "email": addr,
                            "detail": "Gmail refused this recipient.",
                        })
                    else:
                        chunk_results.append({
                            "status": "sent",
                            "email": addr,
                            "detail": "Accepted by Gmail SMTP.",
                        })
                except smtplib.SMTPAuthenticationError as exc:
                    err_msg = format_smtp_error(exc)
                    chunk_results.append({
                        "status": "failed",
                        "email": addr,
                        "detail": err_msg,
                    })
                    for rem in chunk[idx + 1:]:
                        chunk_results.append({
                            "status": "failed",
                            "email": rem,
                            "detail": "Not attempted because Gmail authentication failed.",
                        })
                    break
                except (smtplib.SMTPRecipientsRefused, smtplib.SMTPDataError) as exc:
                    chunk_results.append({
                        "status": "failed",
                        "email": addr,
                        "detail": format_smtp_error(exc),
                    })
                except Exception as exc:
                    logger.exception("SMTP error for recipient %s", addr)
                    chunk_results.append({
                        "status": "failed",
                        "email": addr,
                        "detail": format_smtp_error(exc),
                    })
                    for rem in chunk[idx + 1:]:
                        chunk_results.append({
                            "status": "failed",
                            "email": rem,
                            "detail": "Not attempted because the SMTP connection failed.",
                        })
                    break
        finally:
            close_smtp(smtp)

        return chunk_results

    raw_results = []
    try:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            for group in executor.map(send_chunk, chunks):
                raw_results.extend(group)
    except Exception as exc:
        logger.exception("Batch executor failed")
        return json_error("Batch sending failed.", 502, detail=str(exc)[:180])

    by_email = {item["email"].casefold(): item for item in raw_results}
    ordered_results = [
        by_email.get(
            addr.casefold(),
            {
                "status": "failed",
                "email": addr,
                "detail": "No result returned for recipient.",
            },
        )
        for addr in recipients
    ]

    sent_count = sum(1 for item in ordered_results if item["status"] == "sent")
    failed_count = sum(1 for item in ordered_results if item["status"] != "sent")

    return jsonify({
        "success": failed_count == 0,
        "total": len(recipients),
        "accepted": sent_count,
        "failed": failed_count,
        "results": ordered_results,
    }), 200


@app.post("/send-batch")
@app.post("/api/send-batch")
def send_batch():
    if session.get("logged_in") is not True:
        return json_error("Your session has expired. Please sign in again.", 401)
    data = request.get_json(silent=True)
    return run_send(data, single_mode=False)


@app.post("/send-one")
@app.post("/api/send-one")
def send_one():
    if session.get("logged_in") is not True:
        return json_error("Your session has expired. Please sign in again.", 401)
    data = request.get_json(silent=True)
    return run_send(data, single_mode=True)


# --------------------------------------------------
# ERROR HANDLERS / VERCEL ENTRY POINT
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
    logger.exception("Unhandled server error")
    return json_error("An internal server error occurred.", 500)


application = app
