import json
import logging
import sys
from datetime import UTC, datetime

import pytest

from wood.core.config import settings
from wood.core.logging import JsonFormatter, setup_logging

CHANGED_LOGGERS = ("", "uvicorn", "uvicorn.access", "sqlalchemy.engine")


@pytest.fixture(autouse=True)
def restore_logging():
    """setup_logging змінює глобальні логери, після тесту повертаємо їх як було"""
    saved = []
    for name in CHANGED_LOGGERS:
        logger = logging.getLogger(name)
        saved.append((logger, logger.handlers[:], logger.level, logger.propagate))
    yield
    for logger, handlers, level, propagate in saved:
        logger.handlers = handlers
        logger.setLevel(level)
        logger.propagate = propagate


def make_record(**fields) -> logging.LogRecord:
    return logging.makeLogRecord({"msg": "Login failed"} | fields)


def format_json(record: logging.LogRecord) -> dict:
    return json.loads(JsonFormatter().format(record))


def test_json_formatter_outputs_fields():
    record = make_record(
        name="wood.auth",
        levelname="ERROR",
        msg="User %s registered",
        args=(7,),
        user_id=7,
    )
    data = format_json(record)
    assert data["level"] == "ERROR"
    assert data["logger"] == "wood.auth"
    assert data["message"] == "User 7 registered"
    assert data["user_id"] == 7
    assert datetime.fromisoformat(data["time"]).tzinfo is not None


def test_json_formatter_includes_exception():
    try:
        raise ValueError("boom")
    except ValueError:
        record = make_record(exc_info=sys.exc_info())
    assert "ValueError: boom" in format_json(record)["exc_info"]


def test_json_formatter_serializes_any_value():
    moment = datetime(2026, 1, 1, tzinfo=UTC)
    assert format_json(make_record(at=moment))["at"] == str(moment)


def test_setup_logging_json(monkeypatch):
    monkeypatch.setattr(settings, "LOG_JSON", True)
    # Не WARNING: це рівень root за замовчуванням, тест пройшов би і без setLevel
    monkeypatch.setattr(settings, "LOG_LEVEL", "ERROR")
    # Як після налаштування uvicorn: свій обробник і без передачі в root
    for name in ("uvicorn", "uvicorn.access"):
        logging.getLogger(name).handlers = [logging.NullHandler()]
        logging.getLogger(name).propagate = False

    setup_logging()

    root = logging.getLogger()
    [handler] = root.handlers
    assert isinstance(handler.formatter, JsonFormatter)
    assert root.level == logging.ERROR
    for name in ("uvicorn", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(name)
        assert uvicorn_logger.handlers == []
        assert uvicorn_logger.propagate is True


@pytest.mark.parametrize(
    ("debug", "sql_logged"),
    [pytest.param(True, True, id="debug"), pytest.param(False, False, id="prod")],
)
def test_setup_logging_sql_only_in_debug(monkeypatch, debug, sql_logged):
    monkeypatch.setattr(settings, "DEBUG", debug)
    monkeypatch.setattr(settings, "LOG_LEVEL", "INFO")
    # Як за замовчуванням у SQLAlchemy, а не як лишив попередній тест
    logging.getLogger("sqlalchemy.engine").setLevel(logging.NOTSET)

    setup_logging()

    sql_logger = logging.getLogger("sqlalchemy.engine")
    assert sql_logger.isEnabledFor(logging.INFO) is sql_logged
