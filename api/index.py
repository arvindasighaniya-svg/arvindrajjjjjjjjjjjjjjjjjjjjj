
import os
import re
import hmac
import ssl
import smtplib
import random
import time
import unicodedata

from pathlib import Path
from datetime import timedelta
from html import unescape
from html.parser import HTMLParser
from email.message import EmailMessage
from email.utils import formataddr, parseaddr, make_msgid, formatdate

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for
)


# --------------------------------------------------
# APP CONFIGURATION
# --------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(PROJECT_ROOT / "templates"),
    static_folder=str(PROJECT_ROOT / "static"),
    static_url_path="/static"
)

SECRET_KEY = os.environ.get("SESSION_SECRET", "").strip()

if not SECRET_KEY and os.environ.get("VERCEL") == "1":
    raise RuntimeError("SESSION_SECRET must be configured.")

app.secret_key = SECRET_KEY or "local-development-only-change-this"

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=os.environ.get("VERCEL") == "1",
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
    MAX_CONTENT_LENGTH=1024 * 1024
)


# --------------------------------------------------
# SMTP SETTINGS
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 20

MAX_RECIPIENTS = 25
MAX_SUBJECT_LENGTH = 200
MAX_BODY_LENGTH = 100000

# Applies to /send-batch.
BATCH_DELAY_SECONDS = 0.20


# --------------------------------------------------
# RESPONSE HELPERS
# --------------------------------------------------

def json_error(message, status=400):
    return jsonify({"error": message}), status


def failed_result(recipient, detail):
    return {
        "status": "failed",
        "email": recipient,
        "detail": detail
    }


# --------------------------------------------------
# EMAIL VALIDATION
# --------------------------------------------------

def clean_email(value):
    if not isinstance(value, str):
        return ""

    value = unicodedata.normalize("NFKC", value)
    value = value.strip().replace("\xa0", "")

    return value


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

    if (
        "." not in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in address
    ):
        return False

    return True


def recipient_address(item):
    if isinstance(item, str):
        return clean_email(item)

    if isinstance(item, dict):
        return clean_email(item.get("email", ""))

    return ""


# --------------------------------------------------
# SPINTAX
# --------------------------------------------------

def expand_spintax(text):
    pattern = re.compile(r"\{([^{}]+)\}")

    while pattern.search(text):
        text = pattern.sub(
            lambda match: random.choice(
                match.group(1).split("|")
            ),
            text
        )

    return text


# --------------------------------------------------
# HTML TO TEXT
# --------------------------------------------------

class PlainTextParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.parts = []
        self.skip_content = False

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style"):
            self.skip_content = True

        if tag.lower() in (
            "br", "p", "div", "li", "tr",
            "h1", "h2", "h3", "h4", "h5", "h6"
        ):
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style"):
            self.skip_content = False

        if tag.lower() in (
            "p", "div", "li", "tr",
            "h1", "h2", "h3", "h4", "h5", "h6"
        ):
            self.parts.append("\n")

    def handle_data(self, data):
        if not self.skip_content:
            self.parts.append(data)


def html_to_plain_text(html_content):
    parser = PlainTextParser()
    parser.feed(html_content)

    result = unescape("".join(parser.parts))
    result = re.sub(r"\n{3,}", "\n\n", result)

    return result.strip()


# --------------------------------------------------
# EMAIL BUILDING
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

    personalized_body = expand_spintax(personalized_body)
    personalized_subject = expand_spintax(subject)

    clean_sender_name = re.sub(
        r"[\r\n]+", " ", sender_name
    ).strip()[:100]

    clean_subject = re.sub(
        r"[\r\n]+", " ", personalized_subject
    ).strip()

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

    # Use a generated Message-ID, not a fabricated sender domain.
    message["Message-ID"] = make_msgid()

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
# SMTP DELIVERY
# --------------------------------------------------

def deliver_one_email(
    sender_email,
    app_password,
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

    context = ssl.create_default_context()

    smtp = None

    try:
        smtp = smtplib.SMTP_SSL(
            SMTP_HOST,
            SMTP_PORT,
            context=context,
            timeout=SMTP_TIMEOUT
        )

        smtp.login(sender_email, app_password)

        smtp.send_message(
            message,
            from_addr=sender_email,
            to_addrs=[recipient]
        )

        return {
            "status": "sent",
            "email": recipient,
            "detail": "Accepted by Gmail SMTP"
        }

    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass


# --------------------------------------------------
# REQUEST VALIDATION
# --------------------------------------------------

def get_email_data(data):
    sender_email = clean_email(
        str(data.get("senderEmail") or data.get("gmail") or "")
    ).lower()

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
        data.get("htmlMode", data.get("is_html", False)) is True
    )

    consent = (
        data.get("consentConfirmed",
                 data.get("consent_confirmed", False)) is True
    )

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return None, "Please enter a valid Gmail sender address."

    if not app_password or len(app_password) != 16:
        return None, "Enter your valid 16-character Google App Password."

    if not subject or len(subject) > MAX_SUBJECT_LENGTH:
        return None, "Please enter a valid email subject."

    if not body.strip() or len(body) > MAX_BODY_LENGTH:
        return None, "Please enter a valid email message."

    if not consent:
        return None, "Recipient consent confirmation is required."

    return {
        "sender_email": sender_email,
        "app_password": app_password,
        "sender_name": sender_name,
        "subject": subject,
        "body": body,
        "html_mode": html_mode
    }, None


# --------------------------------------------------
# LOGIN & DASHBOARD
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


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# SEND ONE EMAIL
# --------------------------------------------------

@app.post("/send-single")
def send_single():

    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please sign in again.",
            401
        )

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return json_error("A valid JSON request is required.")

    email_data, error = get_email_data(data)

    if error:
        return json_error(error)

    recipient = recipient_address(
        data.get("recipient", "")
    )

    if not valid_email(recipient):
        return json_error("Invalid recipient email address.")

    try:
        result = deliver_one_email(
            sender_email=email_data["sender_email"],
            app_password=email_data["app_password"],
            sender_name=email_data["sender_name"],
            subject=email_data["subject"],
            body=email_data["body"],
            html_mode=email_data["html_mode"],
            recipient=recipient
        )

        return jsonify({"result": result}), 200

    except smtplib.SMTPAuthenticationError:
        return jsonify({
            "result": failed_result(
                recipient,
                "Gmail authentication failed. Check your App Password."
            )
        }), 200

    except smtplib.SMTPRecipientsRefused:
        return jsonify({
            "result": failed_result(
                recipient,
                "Gmail refused this recipient."
            )
        }), 200

    except smtplib.SMTPException:
        return jsonify({
            "result": failed_result(
                recipient,
                "SMTP delivery failed. Check Gmail settings and try later."
            )
        }), 200

    except (OSError, TimeoutError):
        return jsonify({
            "result": failed_result(
                recipient,
                "SMTP connection timed out or failed."
            )
        }), 200

    except Exception:
        app.logger.exception("Unexpected email delivery error")

        return jsonify({
            "result": failed_result(
                recipient,
                "Unexpected server error."
            )
        }), 200


# --------------------------------------------------
# SEQUENTIAL BATCH ENDPOINT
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
        return json_error("A valid JSON request is required.")

    email_data, error = get_email_data(data)

    if error:
        return json_error(error)

    raw_recipients = data.get("recipients", [])

    if not isinstance(raw_recipients, list) or not raw_recipients:
        return json_error("Please provide recipients.")

    if len(raw_recipients) > MAX_RECIPIENTS:
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients allowed."
        )

    recipients = list(dict.fromkeys(
        recipient_address(item)
        for item in raw_recipients
    ))

    results = []

    for index, recipient in enumerate(recipients):

        if not valid_email(recipient):
            results.append(
                failed_result(recipient, "Invalid email address.")
            )

        else:
            try:
                result = deliver_one_email(
                    sender_email=email_data["sender_email"],
                    app_password=email_data["app_password"],
                    sender_name=email_data["sender_name"],
                    subject=email_data["subject"],
                    body=email_data["body"],
                    html_mode=email_data["html_mode"],
                    recipient=recipient
                )

                results.append(result)

            except smtplib.SMTPAuthenticationError:
                results.append(
                    failed_result(
                        recipient,
                        "Gmail authentication failed."
                    )
                )

                # Stop the batch if Gmail credentials are rejected.
                break

            except Exception:
                app.logger.exception("Batch email delivery error")

                results.append(
                    failed_result(
                        recipient,
                        "SMTP delivery failed."
                    )
                )

        if index < len(recipients) - 1:
            time.sleep(BATCH_DELAY_SECONDS)

    sent_count = sum(
        1 for item in results if item["status"] == "sent"
    )

    failed_count = sum(
        1 for item in results if item["status"] == "failed"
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
    return json_error("Request is too large.", 413)


@app.errorhandler(500)
def internal_error(error):
    return json_error(
        "An internal server error occurred.",
        500
    )


# --------------------------------------------------
# VERCEL ENTRY POINT
# --------------------------------------------------

application = app
