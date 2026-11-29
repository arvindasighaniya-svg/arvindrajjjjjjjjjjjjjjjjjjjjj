import hmac
import logging
import os
import re
import smtplib
import ssl
import unicodedata
from concurrent.futures import ThreadPoolExecutor, as_completed
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid, parseaddr
from html import unescape
from pathlib import Path
from typing import Any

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
logger = logging.getLogger("mail_sender")

# --------------------------------------------------
# EMAIL SETTINGS
# --------------------------------------------------

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 465
SMTP_TIMEOUT = 10

MAX_RECIPIENTS = 25
MAX_WORKERS = 8


# --------------------------------------------------
# HELPERS
# --------------------------------------------------

def json_error(message: str, status: int = 400, **extra: Any):
    payload: dict[str, Any] = {"success": False, "error": message}
    payload.update(extra)
    return jsonify(payload), status


def clean_text(value: Any, limit: int | None = None) -> str:
    raw = value if isinstance(value, str) else str(value or "")
    normalized = unicodedata.normalize("NFKC", raw)
    printable = "".join(
        ch
        for ch in normalized
        if ch.isprintable() and not unicodedata.category(ch).startswith("C")
    )
    trimmed = printable.strip()
    return trimmed[:limit] if limit is not None else trimmed


def clean_email(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    normalized = unicodedata.normalize("NFKC", value)
    printable = "".join(
        ch
        for ch in normalized
        if ch.isprintable() and not unicodedata.category(ch).startswith("C")
    )
    return printable.replace("\xa0", "").strip().replace(" ", "")


def valid_email(value: str) -> bool:
    cleaned = clean_email(value)
    if not cleaned or len(cleaned) > 254:
        return False

    display, address = parseaddr(cleaned)
    if display or address != cleaned or "@" not in address:
        return False

    local, domain = address.rsplit("@", 1)
    if not local or not domain or len(local) > 64:
        return False
    if domain.startswith(".") or domain.endswith(".") or ".." in address:
        return False
    if "." not in domain:
        return False
    return True


def recipient_address(item: Any) -> str:
    if isinstance(item, str):
        return clean_email(item.replace('"', "").replace("'", ""))
    if isinstance(item, dict):
        return clean_email(
            str(item.get("email", "")).replace('"', "").replace("'", "")
        )
    return ""


def html_to_plain_text(html_content: str) -> str:
    text = re.sub(r"(?i)<br\s*/?>", "\n", html_content)
    text = re.sub(r"(?i)</(p|div|tr|li|h[1-6])>", "\n", text)
    text = re.sub(r"<[^>]+?>", "", text)
    text = unescape(text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def build_email(
    sender_email: str,
    sender_name: str,
    recipient: str,
    subject: str,
    body: str,
    html_mode: bool = False,
) -> EmailMessage:
    local_part = recipient.split("@", 1)[0]
    display_name = re.sub(r"[._-]+", " ", local_part).strip().title() or local_part

    personalized_body = (
        body.replace("{{name}}", display_name)
        .replace("{{username}}", local_part)
        .replace("{{email}}", recipient)
    )

    message = EmailMessage()
    safe_sender_name = re.sub(r"[\r\n]+", " ", sender_name).strip()[:100]
    safe_subject = re.sub(r"[\r\n]+", " ", subject).strip()

    message["Subject"] = safe_subject
    message["From"] = (
        formataddr((safe_sender_name, sender_email))
        if safe_sender_name
        else sender_email
    )
    message["To"] = recipient
    message["Reply-To"] = sender_email
    message["Date"] = formatdate(localtime=False)
    message["Message-ID"] = make_msgid(domain=sender_email.rsplit("@", 1)[1])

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


def create_smtp_connection(sender_email: str, app_password: str) -> smtplib.SMTP_SSL:
    context = ssl.create_default_context()
    smtp = smtplib.SMTP_SSL(
        SMTP_HOST,
        SMTP_PORT,
        context=context,
        timeout=SMTP_TIMEOUT,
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


def close_smtp(smtp: smtplib.SMTP_SSL | None) -> None:
    if smtp is not None:
        try:
            smtp.quit()
        except Exception:
            try:
                smtp.close()
            except Exception:
                pass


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
    return redirect(url_for("home"))


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------
# BATCH EMAIL SENDER
# --------------------------------------------------

@app.post("/send-batch")
def send_batch():
    if not session.get("logged_in"):
        return json_error(
            "Your session has expired. Please sign in again.",
            401,
        )

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return json_error("A valid JSON request body is required.")

    sender_email = clean_email(
        str(data.get("senderEmail") or data.get("gmail") or "").lower()
    )
    app_password = (
        str(data.get("appPassword") or data.get("app_password") or "")
        .strip()
        .replace(" ", "")
    )
    sender_name = clean_text(
        data.get("senderName") or data.get("sender_name") or "",
        100,
    )
    subject = clean_text(data.get("subject") or "", 998)
    body = str(data.get("body") or "")

    html_mode = data.get("htmlMode", data.get("is_html", False)) is True
    consent = (
        data.get("consentConfirmed", data.get("consent_confirmed", False)) is True
    )
    raw_recipients = data.get("recipients", [])

    if not sender_email.endswith("@gmail.com") or not valid_email(sender_email):
        return json_error("Please enter a valid Gmail sender address.")
    if not app_password:
        return json_error("Google App Password is required.")
    if not subject:
        return json_error("Please enter a valid email subject.")
    if not body.strip():
        return json_error("Email message body is required.")
    if not consent:
        return json_error(
            "Please confirm that all recipients have consented to receive your email."
        )
    if not isinstance(raw_recipients, list):
        return json_error("Recipients must be provided as a list.")

    recipients: list[str] = []
    seen: set[str] = set()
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
        return json_error(
            f"Maximum {MAX_RECIPIENTS} recipients allowed per batch."
        )

    invalid = [address for address in recipients if not valid_email(address)]
    if invalid:
        return json_error("Invalid email addresses: " + ", ".join(invalid[:5]))

    worker_count = min(MAX_WORKERS, len(recipients))
    recipient_groups = [
        recipients[index::worker_count] for index in range(worker_count)
    ]

    def send_recipient_group(group: list[str]) -> list[dict[str, str]]:
        group_results: list[dict[str, str]] = []
        smtp: smtplib.SMTP_SSL | None = None

        try:
            smtp = create_smtp_connection(sender_email, app_password)

            for recipient in group:
                try:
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
                        group_results.append(
                            {
                                "status": "failed",
                                "email": recipient,
                                "detail": "Gmail refused this recipient address.",
                            }
                        )
                    else:
                        group_results.append(
                            {
                                "status": "sent",
                                "email": recipient,
                                "detail": "Accepted by Gmail SMTP",
                            }
                        )

                except smtplib.SMTPAuthenticationError:
                    group_results.append(
                        {
                            "status": "failed",
                            "email": recipient,
                            "detail": "Gmail authentication failed. Check your Google App Password.",
                        }
                    )
                    close_smtp(smtp)
                    smtp = None
                    break

                except smtplib.SMTPRecipientsRefused:
                    group_results.append(
                        {
                            "status": "failed",
                            "email": recipient,
                            "detail": "Gmail refused this recipient address.",
                        }
                    )

                except (
                    smtplib.SMTPServerDisconnected,
                    ConnectionError,
                    TimeoutError,
                    OSError,
                ):
                    group_results.append(
                        {
                            "status": "failed",
                            "email": recipient,
                            "detail": "Connection interrupted during sending.",
                        }
                    )
                    close_smtp(smtp)
                    smtp = None
                    break

                except smtplib.SMTPException as exc:
                    group_results.append(
                        {
                            "status": "failed",
                            "email": recipient,
                            "detail": clean_text(str(exc), 180) or "SMTP error.",
