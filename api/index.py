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
    # Stable fallback for deployments where SESSION_SECRET has not yet
    # been added. Setting a separate random SESSION_SECRET is recommended.
    app.secret_key = hashlib.sha256(
        ("bulk-email-session:" + LOGIN_PASSWORD_SECRET).encode("utf-8")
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
SMTP_TIMEOUT = 25
MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000
MAX_RETRIES = 2
RETRY_DELAY_SECONDS = 2

# Deliberately send sequentially through one SMTP connection. This is
# gentler on Gmail than opening several parallel connections at once.


# --------------------------------------------------
# RESPONSE / INPUT HELPERS
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({"error": message}), status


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
# CONTENT HELPERS
# --------------------------------------------------

def expand_spintax(value):
    pattern = re.compile(r"\{([^{}]+)\}")
    while pattern.search(value):
        value = pattern.sub(
            lambda match: random.choice(match.group(1).split("|")),
            value,
        )
    return value


def html_to_plain_text(html_content):
    text = re.sub(r"(?i)<br\s*/?>", "\n", html_content)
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

    message = EmailMessage()
    safe_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()[:100]
    safe_subject = re.sub(r"[\r\n]+", " ", personalized_subject).strip()

    message["Subject"] = safe_subject
    message["From"] = (
        formataddr((safe_sender_name, sender_email))
        if safe_sender_name else sender_email
    )
    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)
    sender_domain = sender_email.rsplit("@", 1)[1]
    message["Message-ID"] = make_msgid(domain=sender_domain)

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
# SMTP HELPERS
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
    if smtp is not None:
        try:
            smtp.quit()
        except Exception:
            try:
                smtp.close()
            except Exception:
                pass


def send_one(smtp, sender_email, sender_name, subject, body, html_mode, recipient):
    message = build_email(
        sender_email=sender_email,
        sender_name=sender_name,
        recipient=recipient,
        subject=subject,
        body=body,
        html_mode=html_mode,
    )
    refused = smtp.send_message(message)
    if refused:
        raise smtplib.SMTPRecipientsRefused(refused)
    return {
        "status": "accepted",
        "email": recipient,
        "detail": "Accepted by Gmail SMTP; inbox delivery is not confirmed.",
    }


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
# BATCH SENDING ROUTE
# --------------------------------------------------

@app.post("/send-batch")
def send_batch():
    if session.get("logged_in") is not True:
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
    sender_name = clean_text(data.get("senderName") or data.get("sender_name") or "", 100)
    subject = clean_text(data.get("subject") or "", MAX_SUBJECT_LENGTH)
    body = data.get("body") or ""

    if not isinstance(body, str):
        return json_error("Email message body must be text.")
    if len(body) > MAX_BODY_LENGTH:
        return json_error(f"Email body cannot exceed {MAX_BODY_LENGTH} characters.")

    html_mode = data.get("htmlMode", data.get("is_html", False)) is True
    consent = data.get("consentConfirmed", data.get("consent_confirmed", False)) is True
    raw_recipients = data.get("recipients", [])

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return json_error("Please enter a valid Gmail sender address.")
    if not app_password:
        return json_error("Google App Password is required.")
    if not subject:
        return json_error("Please enter an email subject.")
    if not body.strip():
        return json_error("Email message body is required.")
    if not consent:
        return json_error(
            "Please confirm that every recipient has opted in to receive your email."
        )
    if not isinstance(raw_recipients, list):
        return json_error("Recipients must be provided as a list.")

    recipients = []
    seen = set()
    for item in raw_recipients:
        address = recipient_address(item)
        if not address:
            continue
        key = address.casefold()
        if key not in seen:
            seen.add(key)
            recipients.append(address)

    if not recipients:
        return json_error("Please provide at least one valid recipient.")
    if len(recipients) > MAX_RECIPIENTS:
        return json_error(f"Maximum {MAX_RECIPIENTS} recipients allowed per batch.")

    invalid = [address for address in recipients if not valid_email(address)]
    if invalid:
        return json_error("Invalid email addresses: " + ", ".join(invalid[:5]))

    results = []
    smtp = None

    try:
        smtp = create_smtp_connection(sender_email, app_password)

        for recipient in recipients:
            attempt = 0
            while True:
                attempt += 1
                try:
                    result = send_one(
                        smtp=smtp,
                        sender_email=sender_email,
                        sender_name=sender_name,
                        subject=subject,
                        body=body,
                        html_mode=html_mode,
                        recipient=recipient,
                    )
                    results.append(result)
                    break

                except smtplib.SMTPAuthenticationError:
                    results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": "Gmail authentication failed. Check the Google App Password and account settings.",
                    })
                    # Authentication failure applies to the account; don't keep trying.
                    for remaining in recipients[len(results):]:
                        results.append({
                            "status": "failed",
                            "email": remaining,
                            "detail": "Not attempted because Gmail authentication failed.",
                        })
                    return _batch_response(results, recipients)

                except smtplib.SMTPRecipientsRefused:
                    results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": "Gmail refused this recipient. Verify the address and recipient status.",
                    })
                    break

                except smtplib.SMTPDataError as exc:
                    code = getattr(exc, "smtp_code", 0)
                    detail = f"Gmail SMTP rejected the message ({code}). {str(exc)[:140]}"
                    # A 4xx DATA response means this message was rejected, so a
                    # limited retry is safe. Permanent 5xx errors are not retried.
                    if 400 <= code < 500 and attempt < MAX_RETRIES:
                        close_smtp(smtp)
                        smtp = None
                        time.sleep(RETRY_DELAY_SECONDS)
                        try:
                            smtp = create_smtp_connection(sender_email, app_password)
                            continue
                        except smtplib.SMTPAuthenticationError:
                            detail = "Gmail authentication failed while reconnecting."
                        except Exception as reconnect_error:
                            detail = f"Could not reconnect to Gmail: {str(reconnect_error)[:120]}"
                    results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": detail,
                    })
                    break

                except (smtplib.SMTPServerDisconnected, ConnectionError, TimeoutError, OSError) as exc:
                    # If the connection drops during DATA, Gmail may already have
                    # accepted the message. Never auto-retry an ambiguous send,
                    # because that could deliver a duplicate.
                    results.append({
                        "status": "unknown",
                        "email": recipient,
                        "detail": "Connection interrupted; delivery status is unknown. Check the mailbox before retrying.",
                    })
                    for remaining in recipients[len(results):]:
                        results.append({
                            "status": "failed",
                            "email": remaining,
                            "detail": "Not attempted because the SMTP connection was interrupted.",
                        })
                    break

                except smtplib.SMTPException as exc:
                    results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": f"SMTP error: {str(exc)[:180]}",
                    })
                    break

                except Exception:
                    logger.exception("Unexpected error while sending to recipient")
                    results.append({
                        "status": "failed",
                        "email": recipient,
                        "detail": "Unexpected sending error. Check server logs for details.",
                    })
                    break

    except smtplib.SMTPAuthenticationError:
        results = [{
            "status": "failed",
            "email": address,
            "detail": "Gmail authentication failed. Use a valid Google App Password.",
        } for address in recipients]
    except (smtplib.SMTPException, OSError, TimeoutError) as exc:
        logger.warning("Gmail SMTP connection failed: %s", str(exc)[:200])
        results = [{
            "status": "failed",
            "email": address,
            "detail": "Could not connect to Gmail SMTP. Check credentials, network access, and Gmail settings.",
        } for address in recipients]
    finally:
        close_smtp(smtp)

    return _batch_response(results, recipients)


def _batch_response(results, recipients):
    order = {email: index for index, email in enumerate(recipients)}
    results.sort(key=lambda item: order.get(item.get("email"), len(recipients)))

    accepted = sum(1 for item in results if item["status"] == "accepted")
    failed = sum(1 for item in results if item["status"] == "failed")
    unknown = sum(1 for item in results if item["status"] == "unknown")

    return jsonify({
        "success": failed == 0 and unknown == 0,
        "total": len(recipients),
        "accepted": accepted,
        "failed": failed,
        "unknown": unknown,
        "results": results,
        "message": "Accepted means Gmail SMTP accepted the message; it does not confirm Inbox delivery.",
    }), 200


# --------------------------------------------------
# ERROR HANDLERS / VERCEL ENTRY POINT
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    logger.exception("Unhandled server error")
    return json_error("An internal server error occurred.", 500)


application = app
