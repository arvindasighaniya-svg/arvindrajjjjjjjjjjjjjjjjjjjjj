
import os
import re
import hmac
import ssl
import smtplib
import time
import random
import unicodedata
import logging

from concurrent.futures import ThreadPoolExecutor, as_completed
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
SMTP_TIMEOUT = 12

MAX_RECIPIENTS = 25
MAX_WORKERS = 3
MAX_RETRIES = 2

RETRY_DELAY = 0.20
MAX_SUBJECT_LENGTH = 998
MAX_BODY_LENGTH = 100000


# --------------------------------------------------
# RESPONSE HELPERS
# --------------------------------------------------

def json_error(message, status=400, **extra):
    payload = {
        "success": False,
        "error": message,
    }
    payload.update(extra)
    return jsonify(payload), status


# --------------------------------------------------
# EMAIL VALIDATION
# --------------------------------------------------

def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)

    value = "".join(
        ch for ch in value
        if ch.isprintable()
        and not unicodedata.category(ch).startswith("C")
    )

    return value.replace("\xa0", "").strip().replace(" ", "")


def valid_email(value):
    value = clean_email(value)

    if not value or len(value) > 254:
        return False

    _, address = parseaddr(value)

    if address != value or "@" not in address:
        return False

    local, domain = address.rsplit("@", 1)

    if not local or not domain or len(local) > 64:
        return False

    if len(domain) > 253:
        return False

    if "." not in domain:
        return False

    if domain.startswith(".") or domain.endswith("."):
        return False

    if ".." in address:
        return False

    if any(ch.isspace() for ch in address):
        return False

    return True


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(
            item.replace('"', "").replace("'", "")
        )

    if isinstance(item, dict):
        return clean_email(
            str(item.get("email", ""))
            .replace('"', "")
            .replace("'", "")
        )

    return ""


# --------------------------------------------------
# TEXT HELPERS
# --------------------------------------------------

def expand_spintax(text):
    pattern = re.compile(r"\{([^{}]+)\}")

    steps = 0

    while pattern.search(text) and steps < 50:
        steps += 1

        text = pattern.sub(
            lambda match: random.choice(
                match.group(1).split("|")
            ),
            text,
        )

    return text


def html_to_plain_text(html_content):
    text = re.sub(
        r"(?i)<br\s*/?>",
        "\n",
        html_content,
    )

    text = re.sub(
        r"(?i)</(p|div|tr|li|h[1-6])>",
        "\n",
        text,
    )

    text = re.sub(
        r"<[^>]+?>",
        "",
        text,
    )

    text = unescape(text)

    text = re.sub(
        r"\n{3,}",
        "\n\n",
        text,
    )

    return text.strip()


def clean_header(value):
    if not isinstance(value, str):
        return ""

    return re.sub(
        r"[\r\n\x00]+",
        " ",
        value,
    ).strip()


# --------------------------------------------------
# EMAIL BUILDER
# --------------------------------------------------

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

    personalized_body = expand_spintax(
        personalized_body
    )

    personalized_subject = expand_spintax(
        subject
    )

    message = EmailMessage()

    clean_sender_name = clean_header(sender_name)[:100]
    clean_subject = clean_header(personalized_subject)

    message["Subject"] = clean_subject

    message["From"] = (
        formataddr(
            (clean_sender_name, sender_email)
        )
        if clean_sender_name
        else sender_email
    )

    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)

    # Let Python generate a valid unique Message-ID.
    # Do not manually imitate Gmail's Message-ID domain.

    if html_mode:
        plain_text = html_to_plain_text(
            personalized_body
        )

        message.set_content(
            plain_text
            or "Please view this message in an HTML-compatible email client.",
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
            if "<" in personalized_body
            and ">" in personalized_body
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

def create_smtp_connection(
    sender_email,
    app_password,
):
    context = ssl.create_default_context()

    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=context,
        timeout=SMTP_TIMEOUT,
    )

    try:
        smtp.ehlo()
        smtp.login(
            sender_email,
            app_password,
        )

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


# --------------------------------------------------
# SMTP ERROR HELPERS
# --------------------------------------------------

def get_smtp_error(exc):
    code = getattr(exc, "smtp_code", None)

    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return (
            "Gmail authentication failed. "
            "Check your Gmail address and Google App Password."
        )

    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "Gmail refused this recipient address."

    if isinstance(exc, smtplib.SMTPDataError):
        if code == 421:
            return "Gmail temporarily unavailable. Try again later."

        if code == 450 or code == 451 or code == 452:
            return "Temporary Gmail delivery or rate-limit error."

        return f"Gmail rejected the message. SMTP code: {code}"

    if isinstance(exc, smtplib.SMTPConnectError):
        return "Could not connect to Gmail SMTP."

    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return "Gmail SMTP connection was disconnected."

    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "SMTP connection timed out or failed."

    return str(exc)[:200]


def is_temporary_error(exc):
    code = getattr(exc, "smtp_code", None)

    if code is not None:
        return 400 <= code < 500

    return isinstance(
        exc,
        (
            smtplib.SMTPServerDisconnected,
            TimeoutError,
            ConnectionError,
            OSError,
        ),
    )


# --------------------------------------------------
# SINGLE EMAIL SENDING
# --------------------------------------------------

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

    refused = smtp.send_message(
        message,
        from_addr=sender_email,
        to_addrs=[recipient],
    )

    if refused:
        return {
            "status": "failed",
            "email": recipient,
            "detail": "Gmail refused this recipient.",
        }

    return {
        "status": "sent",
        "email": recipient,
        "detail": "Accepted by Gmail SMTP.",
    }


# --------------------------------------------------
# LOGIN / LOGOUT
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
        return (
            render_template(
                "login.html",
                error="LOGIN_PASSWORD is not configured.",
            ),
            500,
        )

    if not hmac.compare_digest(
        supplied_password,
        configured_password,
    ):
        return (
            render_template(
                "login.html",
                error="Incorrect workspace password.",
            ),
            401,
        )

    session.clear()
    session["logged_in"] = True
    session.permanent = True

    return redirect(url_for("home"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()

    return redirect(url_for("login"))


# --------------------------------------------------
# BATCH EMAIL SENDER
# --------------------------------------------------

@app.post("/send-batch")
@app.post("/api/send-batch")
def send_batch():

    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please refresh and sign in again.",
            401,
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error(
            "A valid JSON request body is required."
        )

    sender_email = clean_email(
        str(
            data.get("senderEmail")
            or data.get("gmail")
            or ""
        ).lower()
    )

    app_password = (
        str(
            data.get("appPassword")
            or data.get("app_password")
            or ""
        )
        .strip()
        .replace(" ", "")
    )

    sender_name = clean_header(
        str(
            data.get("senderName")
            or data.get("sender_name")
            or ""
        )
    )[:100]

    subject = clean_header(
        str(data.get("subject") or "")
    )

    body = str(
        data.get("body") or ""
    )

    html_mode = (
        data.get(
            "htmlMode",
            data.get("is_html", False),
        ) is True
    )

    consent = (
        data.get(
            "consentConfirmed",
            data.get("consent_confirmed", False),
        ) is True
    )

    raw_recipients = data.get(
        "recipients",
        [],
    )

    # ----------------------------------------------
    # INPUT VALIDATION
    # ----------------------------------------------

    if (
        not sender_email.endswith("@gmail.com")
        or not valid_email(sender_email)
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
            "Please enter a valid 16-character Google App Password."
        )

    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        return json_error(
            "Please enter a valid email subject."
        )

    if not body.strip():
        return json_error(
            "Email message body is required."
        )

    if len(body) > MAX_BODY_LENGTH:
        return json_error(
            "Email message body is too large."
        )

    if not consent:
        return json_error(
            "Please confirm that all recipients have consented to receive your email."
        )

    if not isinstance(raw_recipients, list):
        return json_error(
            "Recipients must be provided as a list."
        )

    # ----------------------------------------------
    # RECIPIENT VALIDATION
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
    # WORKER SETTINGS
    # ----------------------------------------------

    worker_count = min(
        MAX_WORKERS,
        len(recipients),
    )

    recipient_groups = [
        recipients[index::worker_count]
        for index in range(worker_count)
    ]

    # ----------------------------------------------
    # SEND RECIPIENT GROUP
    # ----------------------------------------------

    def send_recipient_group(group):

        group_results = []
        smtp = None

        try:
            smtp = create_smtp_connection(
                sender_email,
                app_password,
            )

            for recipient in group:

                attempts = 0
                sent = False
                last_error = "Unknown SMTP error"

                while attempts < MAX_RETRIES and not sent:

                    attempts += 1

                    try:
                        if smtp is None:
                            smtp = create_smtp_connection(
                                sender_email,
                                app_password,
                            )

                        result = send_single_email(
                            smtp=smtp,
                            sender_email=sender_email,
                            sender_name=sender_name,
                            subject=subject,
                            body=body,
                            html_mode=html_mode,
                            recipient=recipient,
                        )

                        if result["status"] == "sent":

                            group_results.append(result)
                            sent = True

                        else:

                            last_error = result["detail"]
                            break

                    except smtplib.SMTPAuthenticationError as exc:

                        last_error = get_smtp_error(exc)

                        close_smtp(smtp)
                        smtp = None

                        # Authentication errors should not be retried.
                        break

                    except smtplib.SMTPRecipientsRefused as exc:

                        last_error = get_smtp_error(exc)
                        break

                    except Exception as exc:

                        last_error = get_smtp_error(exc)

                        temporary = is_temporary_error(exc)

                        close_smtp(smtp)
                        smtp = None

                        if (
                            temporary
                            and attempts < MAX_RETRIES
                        ):
                            time.sleep(
                                RETRY_DELAY * attempts
                            )
                        else:
                            break

                if not sent:

                    group_results.append(
                        {
                            "status": "failed",
                            "email": recipient,
                            "detail": last_error,
                        }
                    )

        except smtplib.SMTPAuthenticationError as exc:

            error_message = get_smtp_error(exc)

            group_results.extend(
                {
                    "status": "failed",
                    "email": recipient,
                    "detail": error_message,
                }
                for recipient in group
            )

        except Exception as exc:

            error_message = get_smtp_error(exc)

            logger.exception(
                "SMTP group connection failed"
            )

            group_results.extend(
                {
                    "status": "failed",
                    "email": recipient,
                    "detail": error_message,
                }
                for recipient in group
            )

        finally:
            close_smtp(smtp)

        return group_results

    # ----------------------------------------------
    # EXECUTE BATCH
    # ----------------------------------------------

    results = []

    try:

        with ThreadPoolExecutor(
            max_workers=worker_count
        ) as executor:

            futures = [
                executor.submit(
                    send_recipient_group,
                    group,
                )
                for group in recipient_groups
            ]

            for future in as_completed(futures):

                try:
                    results.extend(
                        future.result()
                    )

                except Exception as exc:

                    logger.exception(
                        "Email worker execution failed"
                    )

                    results.append(
                        {
                            "status": "failed",
                            "email": "",
                            "detail": (
                                "Worker execution failed: "
                                + str(exc)[:180]
                            ),
                        }
                    )

    except Exception as exc:

        logger.exception(
            "Batch processing failed"
        )

        return (
            jsonify(
                {
                    "success": False,
                    "error": "Batch processing failed.",
                    "detail": str(exc)[:200],
                    "results": results,
                }
            ),
            502,
        )

    # ----------------------------------------------
    # PRESERVE RECIPIENT ORDER
    # ----------------------------------------------

    result_order = {
        email: index
        for index, email in enumerate(recipients)
    }

    results.sort(
        key=lambda item: result_order.get(
            item.get("email"),
            len(recipients),
        )
    )

    # ----------------------------------------------
    # FINAL COUNTS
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

    return (
        jsonify(
            {
                "success": failed_count == 0,
                "total": len(recipients),
                "accepted": sent_count,
                "failed": failed_count,
                "results": results,
            }
        ),
        200,
    )


# --------------------------------------------------
# ERROR HANDLERS / VERCEL ENTRY POINT
# --------------------------------------------------

@app.errorhandler(404)
def not_found(error):

    if (
        request.path.startswith("/send")
        or request.path.startswith("/api")
    ):
        return json_error(
            "Requested endpoint not found.",
            404,
        )

    return json_error(
        "Page not found.",
        404,
    )


@app.errorhandler(405)
def method_not_allowed(error):

    return json_error(
        "HTTP method not allowed.",
        405,
    )


@app.errorhandler(413)
def request_too_large(error):

    return json_error(
        "Request is too large.",
        413,
    )


@app.errorhandler(500)
def internal_error(error):

    logger.exception(
        "Internal server error"
    )

    return json_error(
        "An internal server error occurred.",
        500,
    )


application = app
