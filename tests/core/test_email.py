from email.message import EmailMessage

import aiosmtplib
import pytest
from jinja2 import UndefinedError
from pydantic import SecretStr

from wood.core.config import settings
from wood.core.email import SmtpEmailSender, render_email


async def test_smtp_sender_builds_message(monkeypatch):
    calls = []

    async def fake_send(message: EmailMessage, **kwargs) -> None:
        calls.append((message, kwargs))

    monkeypatch.setattr(aiosmtplib, "send", fake_send)

    email_to = "user@example.com"
    subject = "Subject"
    body = "Text"
    await SmtpEmailSender().send(email_to, subject, body)

    [(message, _)] = calls
    assert message["From"] == settings.EMAIL_FROM
    assert message["To"] == email_to
    assert message["Subject"] == subject
    assert message.get_content().strip() == body


async def test_smtp_sender_passes_smtp_settings(monkeypatch):
    calls = []

    async def fake_send(message: EmailMessage, **kwargs) -> None:
        calls.append((message, kwargs))

    monkeypatch.setattr(aiosmtplib, "send", fake_send)
    # Не типові значення, інакше захардкоджений "localhost" теж пройшов би тест
    monkeypatch.setattr(settings, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(settings, "SMTP_PORT", 587)
    monkeypatch.setattr(settings, "SMTP_USERNAME", "user")
    monkeypatch.setattr(settings, "SMTP_PASSWORD", SecretStr("secret"))
    monkeypatch.setattr(settings, "SMTP_START_TLS", True)

    await SmtpEmailSender().send("user@example.com", "Subject", "Text")

    [(_, kwargs)] = calls
    assert kwargs == {
        "hostname": "smtp.example.com",
        "port": 587,
        "username": "user",
        "password": "secret",
        "use_tls": False,
        "start_tls": True,
        "timeout": 10,
    }


def test_render_email_requires_all_variables():
    with pytest.raises(UndefinedError):
        render_email("verify_email", link="https://example.com")
