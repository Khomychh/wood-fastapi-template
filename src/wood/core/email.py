from email.message import EmailMessage
from typing import Protocol

import aiosmtplib
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from wood.core.config import settings

# Шаблони листів лежать у src/wood/templates/email
_templates = Environment(
    loader=PackageLoader("wood", "templates/email"),
    autoescape=select_autoescape(),
    undefined=StrictUndefined,
)


def render_email(name: str, **context: object) -> str:
    """Рендерить текст листа з шаблону <name>.txt"""
    return _templates.get_template(f"{name}.txt").render(**context)


class EmailSender(Protocol):
    async def send(self, to: str, subject: str, body: str) -> None: ...


class SmtpEmailSender:
    async def send(self, to: str, subject: str, body: str) -> None:
        message = EmailMessage()
        message["From"] = settings.EMAIL_FROM
        message["To"] = to
        message["Subject"] = subject
        message.set_content(body)

        password = settings.SMTP_PASSWORD
        await aiosmtplib.send(
            message,
            hostname=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            username=settings.SMTP_USERNAME,
            password=password.get_secret_value() if password else None,
            use_tls=settings.SMTP_USE_TLS,
            start_tls=settings.SMTP_START_TLS,
            timeout=10,
        )


def get_email_sender() -> EmailSender:
    return SmtpEmailSender()
