"""Tests for SchemaLogger behaviour mimicking logging.Logger."""

import inspect
import logging
from io import StringIO
from pathlib import Path

import pytest

from logging_objects_with_schema import SchemaLogger
from tests.helpers import _write_schema


def test_schema_logger_is_logging_logger_instance(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger should be an instance of logging.Logger."""

    monkeypatch.chdir(tmp_path)
    _write_schema(tmp_path, {"ServicePayload": {}})

    logger = SchemaLogger("test-logger")

    assert isinstance(logger, logging.Logger)
    assert logger.name == "test-logger"


def test_schema_logger_supports_args_formatting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger should support stdlib-style msg % args formatting."""

    monkeypatch.chdir(tmp_path)
    _write_schema(tmp_path, {"ServicePayload": {}})

    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))

    logger = SchemaLogger("test-logger")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    logger.info("user %s logged in", "alice")

    output = stream.getvalue().strip()
    assert output == "user alice logged in"


def test_schema_logger_reports_correct_caller_location(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger should report caller location from user code."""

    monkeypatch.chdir(tmp_path)
    _write_schema(tmp_path, {"ServicePayload": {}})

    stream = StringIO()
    # Include caller information in the log output to verify stacklevel handling.
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(pathname)s:%(lineno)d %(message)s"))

    logger = SchemaLogger("test-logger")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    # Log from this test function; caller info should point here.
    logger.info("hello from test")

    output = stream.getvalue().strip()
    assert "hello from test" in output
    # The reported pathname should point to this test module, not schema_logger.py.
    assert output.split(":", 1)[0].endswith("test_logging_compatibility.py")


def test_schema_logger_log_call_shape_matches_stdlib() -> None:
    """The _log override must stay compatible with the stdlib call shape.

    SchemaLogger calls logging.Logger._log with level, msg and args
    positionally and the remaining arguments by keyword. Binding that exact
    shape against the running interpreter catches incompatible stdlib changes
    in the supported Python version matrix without turning a hypothetical
    incompatibility into an application startup failure.
    """
    inspect.signature(logging.Logger._log).bind(
        object(),  # self
        logging.INFO,
        "",
        (),
        exc_info=None,
        extra=None,
        stack_info=False,
        stacklevel=1,
    )


def test_schema_logger_works_with_setloggerclass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger should work when set as LoggerClass via logging.setLoggerClass."""

    monkeypatch.chdir(tmp_path)
    _write_schema(tmp_path, {"ServicePayload": {}})

    logging.setLoggerClass(SchemaLogger)
    try:
        logger = logging.getLogger("test-via-setloggerclass")
        assert isinstance(logger, SchemaLogger)
        assert isinstance(logger, logging.Logger)
    finally:
        # Restore default logger class
        logging.setLoggerClass(logging.Logger)


def test_schema_logger_accepts_extra_fields_without_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger should accept extra fields without raising exceptions.

    This test verifies compatibility: SchemaLogger behaves like logging.Logger
    and doesn't raise exceptions when extra fields are provided.
    """

    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))

    logger = SchemaLogger("test-logger")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    logger.info("msg", extra={"request_id": "abc-123"})

    output = stream.getvalue()
    assert "msg" in output


def test_schema_logger_validation_errors_respect_logger_filters(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Validation error records should pass through logger filters."""

    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s:%(message)s"))

    logger = SchemaLogger("test-filtered-validation-errors")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.addFilter(lambda record: not record.getMessage().startswith("{"))

    logger.info("msg", extra={"request_id": 42})

    output = stream.getvalue()
    assert "INFO:msg" in output
    assert "validation_errors" not in output
