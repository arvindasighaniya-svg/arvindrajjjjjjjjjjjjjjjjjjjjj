
import os
import re
import hmac
import ssl
import smtplib
import secrets
import unicodedata
from pathlib import Path
from html import unescape
from datetime import timedelta
from email.message import EmailMessage
from email.utils import (
    formataddr,
    parseaddr,
    make_msgid,
    formatdate
)

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for
)


# ==================================================
# APP CONFIGURATION
# ==================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

IS_VERCEL = os.environ.get("VERCEL", "").lower() == "1"

SECRET_KEY = os.environ.get("SESSION_SECRET")

if IS_VERCEL and not SECRET_KEY:
    raise RuntimeError(
        "SESSION_SECRET environment variable is required."
    )

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static"
)

app.secret_key = SECRET_KEY or secrets.token_hex(32)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=IS_VERCEL,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=1024 * 1024,
    JSON_SORT_KEYS=False
)


# ==================================================
# SMTP CONFIGURATION
# ==================================================

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465

SMTP_TIMEOUT = 25

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000

# The frontend sends batches of 8.
# The backend accepts up to 25 per request.
# Emails are sent sequentially to avoid SMTP
# connection contention and uncontrolled parallelism.


# ==================================================
# RESPONSE HELPERS
# ==================================================

def json_error(message, status=400):
    return jsonify({
        "success": False,
        "error": message
    }), status


# ==================================================
# INPUT CLEANING
# ==================================================

def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)

    if any(
        unicodedata.category(ch).startswith("C")
        for ch in value
    ):
        return ""

    return value.strip()


def valid_email(value):
    value = clean_email(value)

    if not value or len(value) > 254:
        return False

    _, address = parseaddr(value)

    if address != value:
        return False

    if address.count("@") != 1:
        return False

    local, domain = address.rsplit("@", 1)

    if not local or not domain:
        return False

    if len(local) > 64:
        return False

    if local.startswith(".") or local.endswith("."):
        return False

    if ".." in local or ".." in domain:
        return False

    if "." not in domain:
        return False

    if domain.startswith(".") or domain.endswith("."):
        return False

    email_pattern = re.compile(
        r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
    )

    return bool(email_pattern.fullmatch(address))


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item)

    if isinstance(item, dict):
        return clean_email(item.get("email", ""))

    return ""


def safe_header(value, maximum=200):
    if not isinstance(value, str):
        return ""

    if "\r" in value or "\n" in value:
        return ""

    return value.strip()[:maximum]


# ==================================================
# SPINTAX
# ==================================================

def expand_spintax(value):
    pattern = re.compile(r"\{([^{}]+)\}")

    def replace_match(match):
        options = [
            option.strip()
            for option in match.group(1).split("|")
            if option.strip()
        ]

        if not options:
            return ""

        return secrets.choice(options)

    # Limit expansion passes to prevent excessive work.
    for _ in range(20):
        if not pattern.search(value):
            break

        value = pattern.sub(replace_match, value)

    return value


# ==================================================
# HTML TO PLAIN TEXT
# ==================================================

def html_to_plain_text(html_content):
    text = re.sub(
        r"(?i)<\s*br\s*/?\s*>",
        "\n",
        html_content
    )

    text = re.sub(
        r"(?i)</\s*(p|div|tr|li|h[1-6])\s*>",
        "\n",
        text
    )

    text = re.sub(
        r"<[^>]*>",
        "",
        text
    )

    text = unescape(text)

    text = re.sub(
        r"\n[ \t]*\n[ \t]*\n+",
        "\n\n",
        text
    )

    return text.strip()


# ==================================================
# EMAIL BUILDER
# ==================================================

def build_email(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    html_mode=False
):
    local_part = recipient.split("@", 1)[0]

    display_name = re.sub(
        r"[._-]+",
        " ",
        local_part
    ).strip().title() or local_part

    personalized_body = (
        body.replace("{{name}}", display_name)
        .replace("{{username}}", local_part)
        .replace("{{email}}", recipient)
    )

    personalized_body = expand_spintax(
        personalized_body
    )

    personalized_subject = expand_spintax(subject)

    clean_sender_name = safe_header(
        sender_name,
        100
    )

    clean_subject = safe_header(
        personalized_subject,
        MAX_SUBJECT_LENGTH
    )

    if not clean_subject:
        raise ValueError("Email subject is invalid.")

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

    sender_domain = sender_email.rsplit("@", 1)[1]

    message["Message-ID"] = make_msgid(
        domain=sender_domain
    )

    if html_mode:
        plain_text = html_to_plain_text(
            personalized_body
        )

        message.set_content(
            plain_text or "Please view this email in an HTML-compatible email client.",
            charset="utf-8"
        )

        message.add_alternative(
            personalized_body,
            subtype="html",
            charset="utf-8"
        )

    else:
        message.set_content(
            personalized_body,
            charset="utf-8"
        )

    return message


# ==================================================
# SMTP CONNECTION
# ==================================================

def create_smtp_connection(
    sender_email,
    app_password
):
    context = ssl.create_default_context()

    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=context,
        timeout=SMTP_TIMEOUT
    )

    try:
        smtp.login(
            sender_email,
            app_password
        )

        return smtp

    except Exception:
        try:
            smtp.close()
        except Exception:
            pass

        raise


# ==================================================
# SEND ONE EMAIL
# ==================================================

def send_single_email(
    smtp,
    sender_email,
    sender_name,
    subject,
    body,
    html_mode,
    recipient
):
    message = build_email(
        sender_email=sender_email,
        sender_name=sender_name,
        recipient=recipient,
        subject=subject,
        body=body,
        html_mode=html_mode
    )

    refused = smtp.send_message(message)

    if refused:
        return {
            "status": "failed",
            "email": recipient,
            "detail": "Gmail refused this recipient."
        }

    return {
        "status": "sent",
        "email": recipient,
        "detail": "Accepted by Gmail SMTP. Inbox delivery is not guaranteed."
    }


# ==================================================
# RESULT HELPERS
# ==================================================

def failed_result(recipient, detail, status="failed"):
    return {
        "status": status,
        "email": recipient,
        "detail": str(detail)[:250]
    }


# ==================================================
# LOGIN PAGE
# ==================================================

@app.get("/")
def home():
    if not session.get("logged_in"):
        return redirect(url_for("login"))

    csrf_token = session.get("csrf_token")

    if not csrf_token:
        csrf_token = secrets.token_urlsafe(32)
        session["csrf_token"] = csrf_token

    return render_template(
        "index.html",
        csrf_token=csrf_token
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":

        if session.get("logged_in"):
            return redirect(url_for("home"))

        return render_template("login.html")

    supplied_password = request.form.get(
        "password",
        ""
    )

    configured_password = os.environ.get(
        "LOGIN_PASSWORD",
        ""
    )

    if not configured_password:
        return render_template(
            "login.html",
            error="LOGIN_PASSWORD is not configured."
        ), 500

    if not hmac.compare_digest(
        supplied_password,
        configured_password
    ):
        return render_template(
            "login.html",
            error="Incorrect workspace password."
        ), 401

    session.clear()

    session["logged_in"] = True
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True

    return redirect(url_for("home"))


# ==================================================
# LOGOUT
# ==================================================

@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()

    return redirect(url_for("login"))


# ==================================================
# BATCH EMAIL SENDER
# ==================================================

@app.post("/send-batch")
def send_batch():

    # ----------------------------------------------
    # SESSION VALIDATION
    # ----------------------------------------------

    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please sign in again.",
            401
        )

    # ----------------------------------------------
    # CSRF VALIDATION
    # ----------------------------------------------

    supplied_token = request.headers.get(
        "X-CSRF-Token",
        ""
    )

    stored_token = session.get(
        "csrf_token",
        ""
    )

    if (
        not supplied_token
        or not stored_token
        or not hmac.compare_digest(
            supplied_token,
            stored_token
        )
    ):
        return json_error(
            "Security token is invalid. Refresh the page and try again.",
            403
        )

    # ----------------------------------------------
    # JSON VALIDATION
    # ----------------------------------------------

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error(
            "A valid JSON request body is required."
        )

    # ----------------------------------------------
    # SENDER INFORMATION
    # ----------------------------------------------

    sender_email = clean_email(
        str(
            data.get("senderEmail")
            or data.get("gmail")
            or ""
        ).lower()
    )

    app_password = str(
        data.get("appPassword")
        or data.get("app_password")
        or ""
    ).strip().replace(" ", "")

    sender_name = safe_header(
        str(
            data.get("senderName")
            or data.get("sender_name")
            or ""
        ),
        100
    )

    subject = safe_header(
        str(data.get("subject") or ""),
        MAX_SUBJECT_LENGTH
    )

    body = data.get("body", "")

    html_mode = (
        data.get(
            "htmlMode",
            data.get("is_html", False)
        ) is True
    )

    consent = (
        data.get(
            "consentConfirmed",
            data.get("consent_confirmed", False)
        ) is True
    )

    raw_recipients = data.get(
        "recipients",
        []
    )

    # ----------------------------------------------
    # SENDER VALIDATION
    # ----------------------------------------------

    if (
        not valid_email(sender_email)
        or not sender_email.endswith("@gmail.com")
    ):
        return json_error(
            "Please enter a valid Gmail sender address."
        )

    if not app_password:
        return json_error(
            "Google App Password is required."
        )

    if len(app_password) < 16:
        return json_error(
            "Please enter your complete Google App Password."
        )

    if not subject:
        return json_error(
            "Email subject is required."
        )

    if len(str(data.get("subject") or "")) > MAX_SUBJECT_LENGTH:
        return json_error(
            "Email subject is too long."
        )

    if not isinstance(body, str) or not body.strip():
        return json_error(
            "Email message body is required."
        )

    if len(body) > MAX_BODY_LENGTH:
        return json_error(
            "Email message is too long."
        )

    # ----------------------------------------------
    # RECIPIENT CONSENT
    # ----------------------------------------------

    if not consent:
        return json_error(
            "Please confirm that recipients have consented to receive your email."
        )

    if not isinstance(raw_recipients, list):
        return json_error(
            "Recipients must be provided as a list."
        )

    # ----------------------------------------------
    # RECIPIENT NORMALIZATION
    # ----------------------------------------------

    recipients = []
    seen = set()

    for item in raw_recipients:

        address = recipient_address(item)

        if not address:
            continue

        key = address.lower()

        if key not in seen:
            seen.add(key)
            recipients.append(address)

    if not recipients:
        return json_error(
            "Please provide at least one valid recipient."
        )

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients allowed per batch."
        )

    invalid = [
        address
        for address in recipients
        if not valid_email(address)
    ]

    if invalid:
        return json_error(
            "Invalid email addresses: "
            + ", ".join(invalid[:5])
        )

    # ----------------------------------------------
    # SEND EMAILS
    # ----------------------------------------------

    results = []
    smtp = None
    connection_failed = False

    try:

        # One authenticated connection per batch.
        smtp = create_smtp_connection(
            sender_email,
            app_password
        )

        for index, recipient in enumerate(recipients):

            # Stop sending if SMTP connection is lost.
            if connection_failed:
                results.append(
                    failed_result(
                        recipient,
                        "Not attempted because the SMTP connection was lost."
                    )
                )
                continue

            try:

                result = send_single_email(
                    smtp=smtp,
                    sender_email=sender_email,
                    sender_name=sender_name,
                    subject=subject,
                    body=body,
                    html_mode=html_mode,
                    recipient=recipient
                )

                results.append(result)

            except smtplib.SMTPAuthenticationError:

                results.append(
                    failed_result(
                        recipient,
                        "Gmail authentication failed. Check your Google App Password."
                    )
                )

                connection_failed = True

            except smtplib.SMTPRecipientsRefused:

                results.append(
                    failed_result(
                        recipient,
                        "Gmail refused this recipient address."
                    )
                )

            except smtplib.SMTPDataError as exc:

                code = getattr(
                    exc,
                    "smtp_code",
                    0
                )

                results.append(
                    failed_result(
                        recipient,
                        f"Gmail rejected the message. SMTP code: {code}."
                    )
                )

                # A 4xx or 5xx response may leave the
                # connection usable, but do not retry
                # this message automatically.
                if code == 421:
                    connection_failed = True

            except (
                smtplib.SMTPServerDisconnected,
                ConnectionError,
                TimeoutError,
                OSError
            ) as exc:

                # A connection failure during message
                # transmission can have an uncertain
                # delivery outcome. Do not resend it
                # automatically because that could
                # create duplicate emails.

                results.append(
                    failed_result(
                        recipient,
                        "SMTP connection interrupted. Delivery outcome is uncertain.",
                        status="unknown"
                    )
                )

                connection_failed = True

            except smtplib.SMTPException as exc:

                results.append(
                    failed_result(
                        recipient,
                        f"SMTP error: {str(exc)[:180]}"
                    )
                )

            except Exception as exc:

                results.append(
                    failed_result(
                        recipient,
                        f"Email processing error: {str(exc)[:180]}"
                    )
                )

    except smtplib.SMTPAuthenticationError:

        results = [
            failed_result(
                recipient,
                "Gmail authentication failed. Check your Google App Password."
            )
            for recipient in recipients
        ]

    except (
        smtplib.SMTPConnectError,
        smtplib.SMTPServerDisconnected,
        ConnectionError,
        TimeoutError,
        OSError
    ) as exc:

        results = [
            failed_result(
                recipient,
                f"SMTP connection failed: {str(exc)[:180]}"
            )
            for recipient in recipients
        ]

    except Exception as exc:

        results = [
            failed_result(
                recipient,
                f"Email service error: {str(exc)[:180]}"
            )
            for recipient in recipients
        ]

    finally:

        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass

    # ----------------------------------------------
    # RESULT ORDER
    # ----------------------------------------------

    result_order = {
        email: index
        for index, email in enumerate(recipients)
    }

    results.sort(
        key=lambda item: result_order.get(
            item.get("email"),
            len(recipients)
        )
    )

    # ----------------------------------------------
    # STATISTICS
    # ----------------------------------------------

    sent_count = sum(
        1
        for item in results
        if item["status"] == "sent"
    )

    failed_count = sum(
        1
        for item in results
        if item["status"] == "failed"
    )

    unknown_count = sum(
        1
        for item in results
        if item["status"] == "unknown"
    )

    return jsonify({
        "success": (
            failed_count == 0
            and unknown_count == 0
            and sent_count == len(recipients)
        ),
        "total": len(recipients),
        "accepted": sent_count,
        "failed": failed_count,
        "unknown": unknown_count,
        "results": results
    }), 200


# ==================================================
# ERROR HANDLERS
# ==================================================

@app.errorhandler(413)
def request_too_large(error):
    return json_error(
        "Request is too large.",
        413
    )


@app.errorhandler(404)
def not_found(error):
    return json_error(
        "Requested page was not found.",
        404
    )


@app.errorhandler(405)
def method_not_allowed(error):
    return json_error(
        "This request method is not allowed.",
        405
    )


@app.errorhandler(500)
def internal_error(error):
    return json_error(
        "An internal server error occurred.",
        500
    )


# ==================================================
# VERCEL ENTRY POINT
# ==================================================

application = app
