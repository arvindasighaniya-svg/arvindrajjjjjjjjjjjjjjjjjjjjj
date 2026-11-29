
import os
import re
import hmac
import ssl
import smtplib
import logging
import unicodedata
import time

from pathlib import Path
from html import unescape
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from email.headerregistry import Address

from flask import (
    Flask, jsonify, redirect, render_template,
    request, session, url_for
)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static"
)

SECRET_KEY = os.environ.get("SESSION_SECRET")

if not SECRET_KEY:
    if os.environ.get("VERCEL") == "1":
        raise RuntimeError("SESSION_SECRET must be configured.")
    SECRET_KEY = "local-development-only-change-this"

app.secret_key = SECRET_KEY

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("VERCEL", "").lower() == "1",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=3600,
    MAX_CONTENT_LENGTH=1024 * 1024
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mail_sender")


# --------------------------------------------------
# SMTP CONFIGURATION
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 15

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 998
MAX_BODY_LENGTH = 500000


# --------------------------------------------------
# GENERAL HELPERS
# --------------------------------------------------

def json_error(message, status=400, **extra):
    response = {
        "success": False,
        "error": message
    }
    response.update(extra)
    return jsonify(response), status


def clean_text(value, limit=None):
    if not isinstance(value, str):
        value = str(value or "")

    value = unicodedata.normalize("NFKC", value)

    value = "".join(
        char for char in value
        if char.isprintable()
        and not unicodedata.category(char).startswith("C")
    )

    value = value.strip()

    if limit:
        value = value[:limit]

    return value


def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)
    value = value.strip()
    value = value.replace("\xa0", "")
    value = value.replace(" ", "")

    return value


def valid_email(value):
    value = clean_email(value)

    if not value or len(value) > 254:
        return False

    if value.count("@") != 1:
        return False

    local, domain = value.rsplit("@", 1)

    if not local or not domain:
        return False

    if len(local) > 64:
        return False

    if local.startswith(".") or local.endswith("."):
        return False

    if ".." in value:
        return False

    if "." not in domain:
        return False

    if domain.startswith(".") or domain.endswith("."):
        return False

    if not re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+",
        local
    ):
        return False

    if not re.fullmatch(
        r"[A-Za-z0-9.-]+",
        domain
    ):
        return False

    return True


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item)

    if isinstance(item, dict):
        return clean_email(item.get("email", ""))

    return ""


def get_approved_recipients():
    configured = os.environ.get("ALLOWED_RECIPIENTS", "")

    return {
        clean_email(item).casefold()
        for item in configured.split(",")
        if valid_email(clean_email(item))
    }


def html_to_plain_text(content):
    content = re.sub(
        r"(?i)<br\s*/?>",
        "\n",
        content
    )

    content = re.sub(
        r"(?i)</(p|div|tr|li|h[1-6])>",
        "\n",
        content
    )

    content = re.sub(
        r"<[^>]*>",
        "",
        content
    )

    content = unescape(content)

    content = re.sub(
        r"\n{3,}",
        "\n\n",
        content
    )

    return content.strip()


# --------------------------------------------------
# EMAIL CREATION
# --------------------------------------------------

def build_email(
    sender_email,
    sender_name,
    recipient,
    subject,
    body,
    html_mode=False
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

    safe_subject = re.sub(
        r"[\r\n]+",
        " ",
        subject
    ).strip()

    safe_sender_name = re.sub(
        r"[\r\n]+",
        " ",
        sender_name
    ).strip()[:100]

    message = EmailMessage()

    message["Subject"] = safe_subject

    if safe_sender_name:
        message["From"] = formataddr(
            (safe_sender_name, sender_email)
        )
    else:
        message["From"] = sender_email

    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=True)

    message["Message-ID"] = make_msgid(
        domain=sender_email.split("@")[-1]
    )

    if html_mode:
        plain_body = html_to_plain_text(
            personalized_body
        )

        message.set_content(
            plain_body or "Please view this email in an HTML-compatible email client.",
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


# --------------------------------------------------
# SMTP CONNECTION
# --------------------------------------------------

def create_smtp_connection(sender_email, app_password):

    context = ssl.create_default_context()

    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=context,
        timeout=SMTP_TIMEOUT
    )

    try:
        smtp.ehlo()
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
    session.permanent = True

    return redirect(url_for("home"))


@app.route("/logout", methods=["GET", "POST"])
def logout():

    session.clear()

    return redirect(url_for("login"))


# --------------------------------------------------
# BATCH EMAIL SENDING
# --------------------------------------------------

@app.post("/send-batch")
def send_batch():

    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please sign in again.",
            401
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error(
            "A valid JSON request body is required."
        )

    # Sender details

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

    sender_name = clean_text(
        data.get("senderName")
        or data.get("sender_name")
        or "",
        100
    )

    subject = clean_text(
        data.get("subject") or "",
        MAX_SUBJECT_LENGTH
    )

    body = data.get("body") or ""

    if not isinstance(body, str):
        return json_error("Email body must be text.")

    html_mode = (
        data.get("htmlMode", data.get("is_html", False))
        is True
    )

    consent = (
        data.get(
            "consentConfirmed",
            data.get("consent_confirmed", False)
        )
        is True
    )

    raw_recipients = data.get("recipients", [])

    # Validate sender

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

    if not subject:
        return json_error(
            "Please enter an email subject."
        )

    if not body.strip():
        return json_error(
            "Email message body is required."
        )

    if len(body) > MAX_BODY_LENGTH:
        return json_error(
            "Email message is too large."
        )

    if not consent:
        return json_error(
            "Please confirm recipient consent."
        )

    if not isinstance(raw_recipients, list):
        return json_error(
            "Recipients must be provided as a list."
        )

    # Check approved recipient list

    approved = get_approved_recipients()

    if not approved:
        return json_error(
            "No approved recipients configured. Add opted-in addresses to ALLOWED_RECIPIENTS in Vercel environment variables.",
            400
        )

    # Clean and deduplicate recipients

    recipients = []
    seen = set()

    for item in raw_recipients:

        address = recipient_address(item)

        if not address:
            continue

        key = address.casefold()

        if key in seen:
            continue

        seen.add(key)
        recipients.append(address)

    if not recipients:
        return json_error(
            "Please provide at least one recipient."
        )

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients allowed."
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

    unapproved = [
        address
        for address in recipients
        if address.casefold() not in approved
    ]

    if unapproved:
        return json_error(
            "Some recipients are not on the approved opt-in list.",
            403,
            unapproved=unapproved[:10]
        )

    # One SMTP connection and sequential delivery.
    # Avoids unnecessary concurrent Gmail connections.

    results = []
    smtp = None

    try:

        smtp = create_smtp_connection(
            sender_email,
            app_password
        )

        for index, recipient in enumerate(recipients):

            try:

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

                    results.append({
                        "email": recipient,
                        "status": "failed",
                        "detail": "Recipient refused by Gmail SMTP."
                    })

                else:

                    results.append({
                        "email": recipient,
                        "status": "sent",
                        "detail": "Accepted by Gmail SMTP."
                    })

            except smtplib.SMTPAuthenticationError:

                results.append({
                    "email": recipient,
                    "status": "failed",
                    "detail": "Gmail authentication failed. Check your App Password."
                })

                # Do not continue with invalid credentials.
                for remaining in recipients[index + 1:]:
                    results.append({
                        "email": remaining,
                        "status": "failed",
                        "detail": "Sending stopped after authentication failure."
                    })

                break

            except smtplib.SMTPRecipientsRefused:

                results.append({
                    "email": recipient,
                    "status": "failed",
                    "detail": "Gmail refused this recipient."
                })

            except smtplib.SMTPDataError as exc:

                results.append({
                    "email": recipient,
                    "status": "failed",
                    "detail": "Gmail rejected the email data: "
                    + clean_text(str(exc), 150)
                })

            except smtplib.SMTPServerDisconnected:

                results.append({
                    "email": recipient,
                    "status": "failed",
                    "detail": "SMTP connection disconnected. Delivery may be uncertain."
                })

                # Do not retry automatically because the server
                # may already have accepted the email.

                for remaining in recipients[index + 1:]:
                    results.append({
                        "email": remaining,
                        "status": "failed",
                        "detail": "Not attempted because SMTP disconnected."
                    })

                break

            except (TimeoutError, ConnectionError, OSError) as exc:

                results.append({
                    "email": recipient,
                    "status": "failed",
                    "detail": "Network or timeout error: "
                    + clean_text(str(exc), 150)
                })

                for remaining in recipients[index + 1:]:
                    results.append({
                        "email": remaining,
                        "status": "failed",
                        "detail": "Not attempted because of connection failure."
                    })

                break

            except smtplib.SMTPException as exc:

                results.append({
                    "email": recipient,
                    "status": "failed",
                    "detail": clean_text(str(exc), 180)
                    or "SMTP error."
                })

            except Exception:

                logger.exception(
                    "Unexpected error while processing recipient"
                )

                results.append({
                    "email": recipient,
                    "status": "failed",
                    "detail": "Unexpected email processing error."
                })

    except smtplib.SMTPAuthenticationError:

        logger.warning("Gmail SMTP authentication failed.")

        return json_error(
            "Gmail authentication failed. Verify your Gmail address and App Password.",
            401
        )

    except (TimeoutError, ConnectionError, OSError) as exc:

        logger.exception("SMTP connection error")

        return json_error(
            "Unable to connect to Gmail SMTP.",
            502,
            detail=clean_text(str(exc), 180)
        )

    except smtplib.SMTPException as exc:

        logger.exception("SMTP error")

        return json_error(
            "Gmail SMTP error.",
            502,
            detail=clean_text(str(exc), 180)
        )

    except Exception:

        logger.exception("Unexpected batch error")

        return json_error(
            "Unexpected batch processing error.",
            500
        )

    finally:

        close_smtp(smtp)

    # Restore original recipient order

    order = {
        email.casefold(): index
        for index, email in enumerate(recipients)
    }

    results.sort(
        key=lambda item: order.get(
            item["email"].casefold(),
            len(recipients)
        )
    )

    sent_count = sum(
        1 for item in results
        if item["status"] == "sent"
    )

    failed_count = sum(
        1 for item in results
        if item["status"] == "failed"
    )

    return jsonify({
        "success": failed_count == 0,
        "total": len(recipients),
        "accepted": sent_count,
        "failed": failed_count,
        "results": results
    }), 200


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):

    return json_error(
        "Request is too large.",
        413
    )


@app.errorhandler(404)
def not_found(error):

    if request.path.startswith("/send"):
        return json_error(
            "Requested API endpoint was not found.",
            404
        )

    return "Page not found.", 404


@app.errorhandler(500)
def internal_error(error):

    logger.exception("Unhandled server error")

    return json_error(
        "An internal server error occurred.",
        500
    )


# --------------------------------------------------
# VERCEL ENTRY POINT
# --------------------------------------------------

application = app
