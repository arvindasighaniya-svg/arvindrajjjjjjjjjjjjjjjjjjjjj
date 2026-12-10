
import os
import re
import hmac
import ssl
import smtplib
import time
import hashlib
import logging
import secrets
import socket
import unicodedata

from pathlib import Path
from datetime import timedelta
from html import unescape
from html.parser import HTMLParser
from email.message import EmailMessage
from email.utils import formataddr, parseaddr, make_msgid, formatdate
from threading import Lock

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)


# ==================================================
# APPLICATION CONFIGURATION
# ==================================================

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static",
)

SESSION_SECRET = os.environ.get("SESSION_SECRET", "").strip()
LOGIN_PASSWORD = os.environ.get("LOGIN_PASSWORD", "")

if not SESSION_SECRET:
    if os.environ.get("VERCEL") == "1":
        raise RuntimeError("SESSION_SECRET must be configured in Vercel.")

    SESSION_SECRET = hashlib.sha256(
        ("local-session:" + (LOGIN_PASSWORD or "local-development")).encode("utf-8")
    ).hexdigest()

app.secret_key = SESSION_SECRET

app.config.update(
    SESSION_COOKIE_NAME="secure_mail_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("VERCEL") == "1",
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_PATH="/",
    SESSION_REFRESH_EACH_REQUEST=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1024 * 1024,
)


# ==================================================
# EMAIL CONFIGURATION
# ==================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100_000

# Exactly 2 seconds between consecutive recipient attempts.
SEND_INTERVAL_SECONDS = 2.0

# Prevent overlapping sends within the same running app process.
SEND_LOCK = Lock()


# ==================================================
# COMMON HELPERS
# ==================================================

def json_error(message, status=400):
    return jsonify({"error": message}), status


def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        char for char in value
        if char.isprintable()
        and not unicodedata.category(char).startswith("C")
    )
    return value.replace("\xa0", "").strip().replace(" ", "")


def valid_email(value):
    value = clean_email(value)

    if not value or len(value) > 254:
        return False

    _, address = parseaddr(value)

    if address != value or address.count("@") != 1:
        return False

    local, domain = address.rsplit("@", 1)

    if (
        not local
        or len(local) > 64
        or not domain
        or "." not in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in address
    ):
        return False

    return True


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item.strip().strip("\"'"))

    if isinstance(item, dict):
        value = item.get("email", "")
        return clean_email(str(value).strip().strip("\"'"))

    return ""


def safe_header(value, limit=None):
    value = re.sub(r"[\r\n]+", " ", str(value or "")).strip()

    if limit:
        value = value[:limit]

    return value


class _PlainTextExtractor(HTMLParser):
    """Convert common HTML structure into readable plain text."""

    BLOCK_TAGS = {
        "address", "article", "blockquote", "div", "footer",
        "h1", "h2", "h3", "h4", "h5", "h6", "li",
        "p", "section", "table", "tr",
    }

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "br":
            self.parts.append("\n")
        elif tag.lower() in self.BLOCK_TAGS:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag.lower() in self.BLOCK_TAGS:
            self.parts.append("\n")

    def handle_data(self, data):
        self.parts.append(data)

    def get_text(self):
        text = "".join(self.parts)
        text = unescape(text)
        text = re.sub(r"[ \t]+\n", "\n", text)
        text = re.sub(r"\n[ \t]+", "\n", text)
        text = re.sub(r"\n{3,}", "\n\n", text)
        return text.strip()


def html_to_plain_text(html_content):
    parser = _PlainTextExtractor()

    try:
        parser.feed(html_content)
        parser.close()
        return parser.get_text()

    except Exception:
        text = re.sub(r"(?i)<br\s*/?>", "\n", html_content)
        text = re.sub(r"(?i)</(p|div|tr|li|h[1-6])>", "\n", text)
        text = re.sub(r"<[^>]+?>", "", text)
        return unescape(text).strip()


# ==================================================
# EMAIL BUILDER
# ==================================================

def build_email(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    html_mode=False,
):
    local_part = recipient.split("@", 1)[0]

    display_name = (
        re.sub(r"[._-]+", " ", local_part).strip().title()
        or local_part
    )

    personalized_body = (
        body.replace("{{name}}", display_name)
        .replace("{{username}}", local_part)
        .replace("{{email}}", recipient)
    )

    clean_sender_name = safe_header(sender_name, 100)
    clean_subject = safe_header(subject, MAX_SUBJECT_LENGTH)

    message = EmailMessage()
    message["Subject"] = clean_subject

    message["From"] = (
        formataddr((clean_sender_name, sender_email))
        if clean_sender_name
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
        message.set_content(personalized_body, charset="utf-8")

    return message


# ==================================================
# SMTP CONNECTION
# ==================================================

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


# ==================================================
# SINGLE EMAIL SENDER
# ==================================================

def send_single_email(
    smtp,
    sender_email,
    sender_name,
    subject,
    body,
    html_mode,
    recipient,
):
    message = build_email(
        sender_email=sender_email,
        sender_name=sender_name,
        recipient=recipient,
        subject=subject,
        body=body,
        html_mode=html_mode,
    )

    # Exactly one recipient in this SMTP operation.
    refused = smtp.send_message(
        message,
        from_addr=sender_email,
        to_addrs=[recipient],
    )

    if refused:
        refusal = refused.get(recipient, {})
        code = refusal.get("code", "unknown")

        return {
            "status": "failed",
            "email": recipient,
            "detail": f"Gmail refused this recipient (SMTP code {code}).",
        }

    return {
        "status": "accepted",
        "email": recipient,
        "detail": "Accepted by Gmail SMTP. Inbox delivery is not confirmed.",
    }


def result_item(status, email, detail):
    return {
        "status": status,
        "email": email,
        "detail": detail,
    }


# ==================================================
# SECURITY HEADERS
# ==================================================

@app.after_request
def security_headers(response):
    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, max-age=0"
    )
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Vary"] = "Cookie"

    return response


# ==================================================
# LOGIN
# ==================================================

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

    if not LOGIN_PASSWORD:
        return render_template(
            "login.html",
            error="LOGIN_PASSWORD is not configured.",
        ), 500

    if not hmac.compare_digest(supplied_password, LOGIN_PASSWORD):
        return render_template(
            "login.html",
            error="Incorrect workspace password.",
        ), 401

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


# ==================================================
# BATCH VALIDATION
# ==================================================

def validate_batch(data):
    if not isinstance(data, dict):
        return None, "A valid JSON request body is required."

    sender_email = clean_email(
        str(data.get("senderEmail") or data.get("gmail") or "").lower()
    )

    app_password = "".join(
        str(data.get("appPassword") or data.get("app_password") or "").split()
    )

    sender_name = safe_header(
        data.get("senderName") or data.get("sender_name") or "",
        100,
    )

    subject = safe_header(data.get("subject") or "")
    body = str(data.get("body") or "")

    html_mode = data.get("htmlMode", data.get("is_html", False)) is True

    consent = data.get(
        "consentConfirmed",
        data.get("consent_confirmed", False),
    ) is True

    raw_recipients = data.get("recipients", [])

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return None, "Please enter a valid Gmail sender address."

    if not app_password:
        return None, "Google App Password is required."

    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        return None, (
            f"Subject must be between 1 and {MAX_SUBJECT_LENGTH} characters."
        )

    if not body.strip() or len(body) > MAX_BODY_LENGTH:
        return None, "Message body is empty or too large."

    if not consent:
        return None, (
            "Confirm that every recipient explicitly agreed "
            "to receive your email."
        )

    if not isinstance(raw_recipients, list):
        return None, "Recipients must be provided as a list."

    recipients = []
    seen = set()

    for item in raw_recipients:
        address = recipient_address(item)

        if not address:
            continue

        if not valid_email(address):
            return None, f"Invalid email address: {address[:120]}"

        key = address.casefold()

        if key not in seen:
            seen.add(key)
            recipients.append(address)

    if not recipients:
        return None, "Please provide at least one valid recipient."

    if len(recipients) > MAX_RECIPIENTS:
        return None, f"A maximum of {MAX_RECIPIENTS} recipients is allowed."

    return {
        "sender_email": sender_email,
        "app_password": app_password,
        "sender_name": sender_name,
        "subject": subject,
        "body": body,
        "html_mode": html_mode,
        "recipients": recipients,
    }, None


# ==================================================
# SEQUENTIAL SENDER
# ==================================================

@app.post("/send-batch")
def send_batch():
    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please sign in again.",
            401,
        )

    data = request.get_json(silent=True)
    batch, error = validate_batch(data)

    if error:
        return json_error(error)

    sender_email = batch["sender_email"]
    app_password = batch["app_password"]
    sender_name = batch["sender_name"]
    subject = batch["subject"]
    body = batch["body"]
    html_mode = batch["html_mode"]
    recipients = batch["recipients"]

    results = []
    smtp = None

    # Keep the entire SMTP sending process inside the lock.
    # This prevents overlapping requests in this app process.
    with SEND_LOCK:

        try:
            smtp = create_smtp_connection(
                sender_email,
                app_password,
            )

        except smtplib.SMTPAuthenticationError:
            return json_error(
                "Gmail authentication failed. Check the Gmail address and App Password.",
                502,
            )

        except (
            TimeoutError,
            socket.timeout,
            ConnectionError,
            OSError,
            smtplib.SMTPException,
        ):
            logger.exception("Gmail SMTP connection failed")

            return json_error(
                "Could not connect to Gmail SMTP. Check your connection and try later.",
                502,
            )

        try:
            for index, recipient in enumerate(recipients):

                try:
                    # Send only to the current recipient.
                    result = send_single_email(
                        smtp,
                        sender_email,
                        sender_name,
                        subject,
                        body,
                        html_mode,
                        recipient,
                    )

                    results.append(result)

                except smtplib.SMTPAuthenticationError:
                    results.append(result_item(
                        "failed",
                        recipient,
                        "Gmail authentication was rejected.",
                    ))

                    for remaining in recipients[index + 1:]:
                        results.append(result_item(
                            "not_attempted",
                            remaining,
                            "Stopped because Gmail authentication failed.",
                        ))

                    break

                except smtplib.SMTPDataError as exc:
                    code = getattr(exc, "smtp_code", 0)

                    results.append(result_item(
                        "failed",
                        recipient,
                        f"Gmail rejected the message (SMTP code {code}).",
                    ))

                    # Stop after a temporary SMTP rejection.
                    if 400 <= code < 500:
                        for remaining in recipients[index + 1:]:
                            results.append(result_item(
                                "not_attempted",
                                remaining,
                                "Paused after a temporary Gmail rejection.",
                            ))

                        break

                except smtplib.SMTPRecipientsRefused:
                    results.append(result_item(
                        "failed",
                        recipient,
                        "Gmail refused this recipient.",
                    ))

                except (
                    smtplib.SMTPServerDisconnected,
                    TimeoutError,
                    socket.timeout,
                    ConnectionError,
                    OSError,
                ):
                    results.append(result_item(
                        "unknown",
                        recipient,
                        "Connection interrupted; delivery status is unknown. Check before retrying.",
                    ))

                    for remaining in recipients[index + 1:]:
                        results.append(result_item(
                            "not_attempted",
                            remaining,
                            "Not attempted because the SMTP connection was interrupted.",
                        ))

                    break

                except smtplib.SMTPException:
                    results.append(result_item(
                        "failed",
                        recipient,
                        "SMTP could not accept this message.",
                    ))

                # Wait exactly 2 seconds before starting the next email.
                if index < len(recipients) - 1:
                    time.sleep(SEND_INTERVAL_SECONDS)

        finally:
            close_smtp(smtp)

    accepted = sum(
        item["status"] == "accepted"
        for item in results
    )

    failed = sum(
        item["status"] == "failed"
        for item in results
    )

    unknown = sum(
        item["status"] == "unknown"
        for item in results
    )

    not_attempted = sum(
        item["status"] == "not_attempted"
        for item in results
    )

    return jsonify({
        "success": (
            failed == 0
            and unknown == 0
            and not_attempted == 0
            and accepted == len(recipients)
        ),
        "total": len(recipients),
        "accepted": accepted,
        "sent": accepted,
        "failed": failed,
        "unknown": unknown,
        "not_attempted": not_attempted,
        "results": results,
        "message": "SMTP accepted messages are not proof of Inbox delivery.",
    }), 200


# ==================================================
# ERROR HANDLERS
# ==================================================

@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    logger.exception("Unhandled application error")
    return json_error("An internal application error occurred.", 500)


# Vercel entry point
application = app
