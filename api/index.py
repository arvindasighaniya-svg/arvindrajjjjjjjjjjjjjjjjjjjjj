import os
import re
import hmac
import ssl
import smtplib
import time
import random
import hashlib
import logging
import unicodedata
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
    if LOGIN_PASSWORD:
        SESSION_SECRET = hashlib.sha256(
            ("local-session:" + LOGIN_PASSWORD).encode("utf-8")
        ).hexdigest()
    else:
        SESSION_SECRET = "local-development-only-change-this-secret"

app.secret_key = SESSION_SECRET
app.config.update(
    SESSION_COOKIE_NAME="secure_mail_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=(os.environ.get("VERCEL") == "1"),
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_PATH="/",
    SESSION_REFRESH_EACH_REQUEST=True,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=1024 * 1024,
)

# --------------------------------------------------
# EMAIL CONFIGURATION
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 25

# Conservative one-second pause between messages for opted-in recipients.
# Gmail may apply additional limits; this does not guarantee Inbox placement.
SEND_INTERVAL = 1.0

# Accept up to 25 explicitly opted-in recipients in one request.
# Messages are sent sequentially over one authenticated SMTP connection.
# Gmail may throttle sending; no fixed delivery speed or Inbox placement is guaranteed.
MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100_000

# Optional comma/semicolon/newline-separated suppression list.
# Put unsubscribed addresses, hard bounces, and complaints here.
SUPPRESSED_EMAILS = {
    item.strip().casefold()
    for item in re.split(r"[,;\n]+", os.environ.get("SUPPRESSED_EMAILS", ""))
    if item.strip()
}

# One authenticated SMTP connection is reused for the whole request.
# Messages are sent one at a time. A send interrupted after DATA is not retried
# automatically because Gmail may already have accepted it (avoids duplicates).


# --------------------------------------------------
# COMMON HELPERS
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({"error": message}), status


def clean_email(value):
    if not isinstance(value, str):
        return ""
    value = unicodedata.normalize("NFKC", value)
    value = "".join(
        char for char in value
        if char.isprintable() and not unicodedata.category(char).startswith("C")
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
        not local or len(local) > 64 or not domain or "." not in domain
        or domain.startswith(".") or domain.endswith(".")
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
    return value[:limit] if limit else value


# --------------------------------------------------
# SPINTAX AND HTML HELPERS (kept for existing UI)
# --------------------------------------------------

def expand_spintax(value):
    pattern = re.compile(r"\{([^{}]+)\}")
    while pattern.search(value):
        value = pattern.sub(
            lambda match: random.choice(match.group(1).split("|")), value
        )
    return value


def html_to_plain_text(html_content):
    text = re.sub(r"(?i)<br\s*/?>", "\n", html_content)
    text = re.sub(r"(?i)</(p|div|tr|li|h[1-6])>", "\n", text)
    text = re.sub(r"<[^>]+?>", "", text)
    text = unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


# --------------------------------------------------
# EMAIL BUILDER
# --------------------------------------------------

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

    message = EmailMessage()
    sender_name = safe_header(sender_name, 100)
    personalized_subject = safe_header(personalized_subject, MAX_SUBJECT_LENGTH)

    message["Subject"] = personalized_subject
    message["From"] = (
        formataddr((sender_name, sender_email)) if sender_name else sender_email
    )
    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)
    sender_domain = sender_email.rsplit("@", 1)[1]
    message["Message-ID"] = make_msgid(domain=sender_domain)

    # Add one-click unsubscribe metadata only when the owner configures a real
    # HTTPS unsubscribe endpoint. The endpoint itself must be implemented by
    # the mailing-list application/provider.
    unsubscribe_url = os.environ.get("UNSUBSCRIBE_URL", "").strip()
    if unsubscribe_url.startswith("https://"):
        message["List-Unsubscribe"] = f"<{unsubscribe_url}>"
        message["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"

    if html_mode:
        plain_text = html_to_plain_text(personalized_body)
        message.set_content(
            plain_text or "Please view this email in an HTML-compatible email client.",
            charset="utf-8",
        )
        message.add_alternative(personalized_body, subtype="html", charset="utf-8")
    else:
        message.set_content(personalized_body, charset="utf-8")
    return message


# --------------------------------------------------
# SMTP
# --------------------------------------------------

def create_smtp_connection(sender_email, app_password):
    context = ssl.create_default_context()
    smtp = smtplib.SMTP_SSL(
        SMTP_HOST, SMTP_PORT, context=context, timeout=SMTP_TIMEOUT
    )
    try:
        smtp.login(sender_email, app_password)
        return smtp
    except Exception:
        try:
            smtp.close()
        except Exception:
            pass
        raise


def send_single_email(smtp, sender_email, sender_name, subject, body, html_mode, recipient):
    message = build_email(
        sender_email, sender_name, recipient, subject, body, html_mode
    )
    refused = smtp.send_message(message)
    if refused:
        raise smtplib.SMTPRecipientsRefused(refused)
    return {
        "status": "accepted",
        "email": recipient,
        "detail": "Accepted by Gmail SMTP; Inbox delivery is not confirmed.",
    }


@app.after_request
def security_headers(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Vary"] = "Cookie"
    return response


# --------------------------------------------------
# LOGIN / SESSION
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

    configured_password = os.environ.get("LOGIN_PASSWORD", "")
    supplied_password = request.form.get("password", "")
    if not configured_password:
        return render_template(
            "login.html", error="LOGIN_PASSWORD is not configured."
        ), 500
    if not hmac.compare_digest(supplied_password, configured_password):
        return render_template(
            "login.html", error="Incorrect workspace password."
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


# --------------------------------------------------
# BATCH SENDER
# --------------------------------------------------

@app.post("/send-batch")
def send_batch():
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
    sender_name = safe_header(data.get("senderName") or data.get("sender_name") or "", 100)
    subject = safe_header(data.get("subject") or "")
    body = str(data.get("body") or "")
    html_mode = data.get("htmlMode", data.get("is_html", False)) is True
    consent = data.get("consentConfirmed", data.get("consent_confirmed", False)) is True
    raw_recipients = data.get("recipients", [])

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return json_error("Please enter a valid Gmail sender address.")
    if not app_password:
        return json_error("Google App Password is required.")
    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        return json_error(f"Subject must be between 1 and {MAX_SUBJECT_LENGTH} characters.")
    if not body.strip() or len(body) > MAX_BODY_LENGTH:
        return json_error("Message body is empty or exceeds the allowed size.")
    if not consent:
        return json_error(
            "Please confirm that every recipient has explicitly opted in to receive your email."
        )
    if not isinstance(raw_recipients, list):
        return json_error("Recipients must be provided as a list.")

    recipients = []
    seen = set()
    for item in raw_recipients:
        address = recipient_address(item)
        if not address:
            continue
        if not valid_email(address):
            return json_error(f"Invalid email address: {address[:120]}")
        key = address.casefold()
        if key not in seen:
            seen.add(key)
            recipients.append(address)

    if not recipients:
        return json_error("Please provide at least one valid recipient.")
    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"A maximum of {MAX_RECIPIENTS} recipients is allowed per request.",
            413,
        )

    # Never send to addresses that have unsubscribed, hard-bounced, or complained.
    # This list is configured by the account owner in the SUPPRESSED_EMAILS
    # environment variable and should be kept up to date.
    send_recipients = []
    results = []
    for recipient in recipients:
        if recipient.casefold() in SUPPRESSED_EMAILS:
            results.append({
                "status": "not_attempted",
                "email": recipient,
                "detail": "Skipped because this address is on the suppression list.",
            })
        else:
            send_recipients.append(recipient)

    smtp = None
    try:
        if send_recipients:
            smtp = create_smtp_connection(sender_email, app_password)

        for index, recipient in enumerate(send_recipients):
            # Apply pacing between every attempted message, including after
            # a refused address. This is a conservative pause, not a guarantee.
            if index:
                time.sleep(SEND_INTERVAL)
            try:
                result = send_single_email(
                    smtp, sender_email, sender_name, subject, body, html_mode, recipient
                )
                results.append(result)
            except smtplib.SMTPAuthenticationError:
                results.append({
                    "status": "failed", "email": recipient,
                    "detail": "Gmail authentication failed. Check the Google App Password.",
                })
                # Authentication failure affects the connection; remaining sends cannot proceed.
                for remaining in send_recipients[index + 1:]:
                    results.append({
                        "status": "failed", "email": remaining,
                        "detail": "Not attempted because Gmail authentication failed.",
                    })
                break
            except smtplib.SMTPRecipientsRefused:
                results.append({
                    "status": "failed", "email": recipient,
                    "detail": "Gmail refused this recipient address.",
                })
            except smtplib.SMTPDataError as exc:
                code = getattr(exc, "smtp_code", 0)
                detail = f"Gmail SMTP rejected the message (code {code})."
                results.append({"status": "failed", "email": recipient, "detail": detail})
                if 400 <= code < 500:
                    # Stop rather than repeatedly retrying a throttled sender.
                    for remaining in send_recipients[index + 1:]:
                        results.append({
                            "status": "not_attempted", "email": remaining,
                            "detail": "Sending paused after a temporary Gmail SMTP rejection.",
                        })
                    break
            except (smtplib.SMTPServerDisconnected, TimeoutError, ConnectionError, OSError):
                results.append({
                    "status": "unknown", "email": recipient,
                    "detail": "Connection interrupted; delivery status is unknown. Check before retrying.",
                })
                for remaining in send_recipients[index + 1:]:
                    results.append({
                        "status": "not_attempted", "email": remaining,
                        "detail": "Not attempted because the SMTP connection was interrupted.",
                    })
                break
            except smtplib.SMTPException:
                results.append({
                    "status": "failed", "email": recipient,
                    "detail": "SMTP could not accept this message.",
                })
    except smtplib.SMTPAuthenticationError:
        return json_error(
            "Gmail authentication failed. Enable 2-Step Verification and use a valid Google App Password.",
            502,
        )
    except (TimeoutError, ConnectionError, OSError, smtplib.SMTPException):
        logger.exception("SMTP connection failed")
        return json_error("Could not connect to Gmail SMTP. Check credentials and try again later.", 502)
    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass

    accepted = sum(item["status"] == "accepted" for item in results)
    failed = sum(item["status"] == "failed" for item in results)
    unknown = sum(item["status"] == "unknown" for item in results)
    not_attempted = sum(item["status"] == "not_attempted" for item in results)

    return jsonify({
        "success": failed == 0 and unknown == 0 and not_attempted == 0,
        "total": len(recipients),
        "accepted": accepted,
        "failed": failed,
        "unknown": unknown,
        "not_attempted": not_attempted,
        "suppressed": sum(
            item["status"] == "not_attempted"
            and "suppression list" in item.get("detail", "")
            for item in results
        ),
        "results": results,
        "message": "Accepted means Gmail SMTP accepted the message; it does not confirm Inbox placement.",
    }), 200


# --------------------------------------------------
# ERROR HANDLERS / VERCEL ENTRY POINT
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    logger.exception("Unhandled application error")
    return json_error("An internal server error occurred.", 500)


application = app
