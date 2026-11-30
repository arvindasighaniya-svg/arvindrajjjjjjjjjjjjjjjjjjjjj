
import os
import re
import hmac
import ssl
import smtplib
import unicodedata
from pathlib import Path
from html import unescape
from email.message import EmailMessage
from email.utils import formataddr, parseaddr, make_msgid, formatdate

from flask import (
    Flask, jsonify, redirect, render_template,
    request, session, url_for
)

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static"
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
    MAX_CONTENT_LENGTH=1024 * 1024
)

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
MAX_RECIPIENTS = 24
SMTP_TIMEOUT = 30


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({
        "success": False,
        "error": message
    }), status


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

    if len(local) > 64:
        return False

    if "." not in domain:
        return False

    if domain.startswith(".") or domain.endswith("."):
        return False

    if ".." in address:
        return False

    return True


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item)

    if isinstance(item, dict):
        return clean_email(str(item.get("email", "")))

    return ""


def get_allowed_recipients():
    raw = os.environ.get("ALLOWED_RECIPIENTS", "")

    return {
        clean_email(address).lower()
        for address in raw.split(",")
        if clean_email(address) and valid_email(clean_email(address))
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

    content = re.sub(r"<[^>]+>", "", content)
    content = unescape(content)
    content = re.sub(r"\n{3,}", "\n\n", content)

    return content.strip()


def personalize(content, recipient):
    local_part = recipient.split("@", 1)[0]

    name = re.sub(
        r"[._-]+",
        " ",
        local_part
    ).strip().title() or local_part

    return (
        content.replace("{{name}}", name)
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
    html_mode=False
):
    personalized_subject = personalize(subject, recipient)
    personalized_body = personalize(body, recipient)

    subject = re.sub(
        r"[\r\n]+",
        " ",
        personalized_subject
    ).strip()

    sender_name = re.sub(
        r"[\r\n]+",
        " ",
        sender_name
    ).strip()[:100]

    message = EmailMessage()

    message["Subject"] = subject
    message["From"] = (
        formataddr((sender_name, sender_email))
        if sender_name else sender_email
    )
    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(
        domain=sender_email.split("@", 1)[1]
    )

    if html_mode:
        plain_text = html_to_plain_text(personalized_body)

        message.set_content(
            plain_text or "Please view this message in an HTML-compatible email client.",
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
# SMTP
# --------------------------------------------------

def create_smtp_connection(sender_email, app_password):
    context = ssl.create_default_context()

    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=context,
        timeout=SMTP_TIMEOUT
    )

    smtp.login(sender_email, app_password)

    return smtp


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

    smtp.send_message(message)

    return {
        "status": "accepted",
        "email": recipient,
        "detail": "Accepted by Gmail SMTP."
    }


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


# --------------------------------------------------
# LOGOUT
# --------------------------------------------------

@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# SEND BATCH
# --------------------------------------------------

@app.post("/send-batch")
@app.post("/api/send-batch")
def send_batch():

    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please sign in again.",
            401
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("A valid JSON request body is required.")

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

    sender_name = str(
        data.get("senderName")
        or data.get("sender_name")
        or ""
    ).strip()[:100]

    subject = str(data.get("subject") or "").strip()
    body = str(data.get("body") or "")

    html_mode = (
        data.get("htmlMode", data.get("is_html", False))
        is True
    )

    consent = (
        data.get("consentConfirmed", data.get("consent_confirmed", False))
        is True
    )

    raw_recipients = data.get("recipients", [])

    # Sender validation
    if (
        not sender_email.endswith("@gmail.com")
        or not valid_email(sender_email)
    ):
        return json_error("Please enter a valid Gmail sender address.")

    if not app_password:
        return json_error("Google App Password is required.")

    # Message validation
    if not subject or len(subject) > 998:
        return json_error("Please enter a valid email subject.")

    if not body.strip():
        return json_error("Email message body is required.")

    if not consent:
        return json_error(
            "Confirm that recipients have explicitly opted in."
        )

    # Recipient validation
    if not isinstance(raw_recipients, list):
        return json_error("Recipients must be provided as a list.")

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
        return json_error("Please provide valid recipients.")

    if len(recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients per batch."
        )

    invalid = [
        address for address in recipients
        if not valid_email(address)
    ]

    if invalid:
        return json_error(
            "Invalid email address: "
            + ", ".join(invalid[:5])
        )

    # Server-side consent allowlist
    allowed = get_allowed_recipients()

    if not allowed:
        return json_error(
            "ALLOWED_RECIPIENTS is not configured. "
            "Add explicitly opted-in email addresses."
        , 403)

    unauthorized = [
        address for address in recipients
        if address.lower() not in allowed
    ]

    if unauthorized:
        return json_error(
            "Some recipients are not in the approved recipient list.",
            403
        )

    # --------------------------------------------------
    # SMTP CONNECTION
    # --------------------------------------------------

    smtp = None
    results = []

    try:
        smtp = create_smtp_connection(
            sender_email,
            app_password
        )

        for recipient in recipients:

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
                results.append({
                    "status": "failed",
                    "email": recipient,
                    "detail": "Gmail authentication failed. Verify App Password."
                })

                # Authentication failure: stop this batch
                break

            except smtplib.SMTPRecipientsRefused:
                results.append({
                    "status": "failed",
                    "email": recipient,
                    "detail": "Gmail rejected this recipient."
                })

            except smtplib.SMTPDataError as exc:
                results.append({
                    "status": "failed",
                    "email": recipient,
                    "detail": f"SMTP message error: {str(exc)[:180]}"
                })

            except smtplib.SMTPServerDisconnected:
                results.append({
                    "status": "uncertain",
                    "email": recipient,
                    "detail": (
                        "SMTP connection closed. Delivery status may be "
                        "uncertain; this recipient was not retried."
                    )
                })

                # Stop rather than risk duplicate delivery
                break

            except (TimeoutError, ConnectionError, OSError) as exc:
                results.append({
                    "status": "uncertain",
                    "email": recipient,
                    "detail": (
                        "Connection error. Delivery status may be uncertain: "
                        + str(exc)[:150]
                    )
                })

                break

            except Exception as exc:
                results.append({
                    "status": "failed",
                    "email": recipient,
                    "detail": str(exc)[:180]
                })

    except smtplib.SMTPAuthenticationError:
        return json_error(
            "Gmail authentication failed. Verify your App Password.",
            401
        )

    except (TimeoutError, ConnectionError, OSError) as exc:
        return jsonify({
            "success": False,
            "error": "SMTP connection failed.",
            "detail": str(exc)[:200],
            "results": results
        }), 502

    except smtplib.SMTPException as exc:
        return jsonify({
            "success": False,
            "error": "SMTP error occurred.",
            "detail": str(exc)[:200],
            "results": results
        }), 502

    finally:
        close_smtp(smtp)

    accepted = sum(
        1 for item in results
        if item["status"] == "accepted"
    )

    failed = sum(
        1 for item in results
        if item["status"] == "failed"
    )

    uncertain = sum(
        1 for item in results
        if item["status"] == "uncertain"
    )

    return jsonify({
        "success": failed == 0 and uncertain == 0,
        "total": len(recipients),
        "accepted": accepted,
        "failed": failed,
        "uncertain": uncertain,
        "results": results
    }), 200


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(404)
def not_found(error):
    if request.path.startswith("/send") or request.path.startswith("/api"):
        return json_error("Endpoint not found.", 404)

    return render_template("login.html"), 404


@app.errorhandler(405)
def method_not_allowed(error):
    return json_error("Method not allowed.", 405)


@app.errorhandler(413)
def request_too_large(error):
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    return json_error("An internal server error occurred.", 500)


# --------------------------------------------------
# VERCEL ENTRY POINT
# --------------------------------------------------

application = app
