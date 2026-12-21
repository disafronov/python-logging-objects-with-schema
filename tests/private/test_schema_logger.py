"""Tests for schema_logger module private functions."""

from __future__ import annotations

import inspect
import json
import logging
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from logging_objects_with_schema.errors import _SchemaProblem
from logging_objects_with_schema.schema_logger import (
    SchemaLogger,
    _assert_supported_log_signature,
    _is_compatible_log_signature,
    _log_schema_problems_and_exit,
)
from tests.helpers import _write_schema


def test_log_schema_problems_and_exit_writes_to_stderr() -> None:
    """_log_schema_problems_and_exit should write formatted message to stderr."""
    problems = [
        _SchemaProblem("Problem 1"),
        _SchemaProblem("Problem 2"),
    ]

    stderr_capture = StringIO()

    with patch("sys.stderr", stderr_capture), patch("os._exit") as mock_exit:
        _log_schema_problems_and_exit(problems)

    output = stderr_capture.getvalue()
    assert "Schema has problems:" in output
    assert "Problem 1" in output
    assert "Problem 2" in output
    assert output.endswith("\n")
    mock_exit.assert_called_once_with(1)


def test_log_schema_problems_and_exit_calls_os_exit() -> None:
    """_log_schema_problems_and_exit should call os._exit(1)."""
    problems = [_SchemaProblem("Test problem")]

    with patch("os._exit") as mock_exit, patch("sys.stderr"):
        _log_schema_problems_and_exit(problems)

    mock_exit.assert_called_once_with(1)


def test_log_schema_problems_and_exit_with_single_problem() -> None:
    """_log_schema_problems_and_exit should format single problem correctly."""
    problems = [_SchemaProblem("Single problem message")]

    stderr_capture = StringIO()

    with patch("sys.stderr", stderr_capture), patch("os._exit"):
        _log_schema_problems_and_exit(problems)

    output = stderr_capture.getvalue()
    assert "Schema has problems:" in output
    assert "Single problem message" in output
    assert output.endswith("\n")


def test_log_schema_problems_and_exit_with_multiple_problems() -> None:
    """_log_schema_problems_and_exit should format multiple problems correctly."""
    problems = [
        _SchemaProblem("First problem"),
        _SchemaProblem("Second problem"),
        _SchemaProblem("Third problem"),
    ]

    stderr_capture = StringIO()

    with patch("sys.stderr", stderr_capture), patch("os._exit"):
        _log_schema_problems_and_exit(problems)

    output = stderr_capture.getvalue()
    assert "Schema has problems:" in output
    assert "First problem" in output
    assert "Second problem" in output
    assert "Third problem" in output
    assert ";" in output  # Problems should be separated by semicolon


def test_log_schema_problems_and_exit_with_empty_list() -> None:
    """_log_schema_problems_and_exit should handle empty problems list."""
    problems: list[_SchemaProblem] = []

    stderr_capture = StringIO()

    with patch("sys.stderr", stderr_capture), patch("os._exit") as mock_exit:
        _log_schema_problems_and_exit(problems)

    output = stderr_capture.getvalue()
    assert "Schema has problems:" in output
    mock_exit.assert_called_once_with(1)


def test_log_schema_problems_and_exit_flushes_stderr() -> None:
    """_log_schema_problems_and_exit should flush stderr after writing."""
    problems = [_SchemaProblem("Test problem")]

    mock_stderr = MagicMock()

    with patch("sys.stderr", mock_stderr), patch("os._exit"):
        _log_schema_problems_and_exit(problems)

    # Verify flush was called
    mock_stderr.flush.assert_called_once()
    # Verify write was called
    mock_stderr.write.assert_called_once()


# Tests for the logging.Logger._log signature guard


def test_is_compatible_log_signature_accepts_stdlib_signature() -> None:
    """The stdlib Logger._log signature should be compatible on supported versions."""
    assert _is_compatible_log_signature(inspect.signature(logging.Logger._log))


def test_is_compatible_log_signature_accepts_new_defaulted_parameter() -> None:
    """A new optional stdlib parameter should not be treated as a breaking change."""

    def _log(
        self,
        level,
        msg,
        args,
        exc_info=None,
        extra=None,
        stack_info=False,
        stacklevel=1,
        future_option=None,
    ):
        pass

    assert _is_compatible_log_signature(inspect.signature(_log))


def test_is_compatible_log_signature_rejects_missing_stacklevel() -> None:
    """A missing stacklevel parameter is an incompatible change."""

    def _log(self, level, msg, args, exc_info=None, extra=None, stack_info=False):
        pass

    assert not _is_compatible_log_signature(inspect.signature(_log))


def test_is_compatible_log_signature_rejects_renamed_extra() -> None:
    """A renamed extra parameter is an incompatible change."""

    def _log(
        self,
        level,
        msg,
        args,
        exc_info=None,
        extra_fields=None,
        stack_info=False,
        stacklevel=1,
    ):
        pass

    assert not _is_compatible_log_signature(inspect.signature(_log))


def test_assert_supported_log_signature_accepts_stdlib_signature() -> None:
    """The guard should accept the running interpreter's Logger._log signature."""
    _assert_supported_log_signature(inspect.signature(logging.Logger._log))


def test_assert_supported_log_signature_raises_for_incompatible_signature() -> None:
    """The guard should fail loudly with the offending signature in the message."""

    def _log(self, level, msg):
        pass

    with pytest.raises(RuntimeError, match="unsupported signature"):
        _assert_supported_log_signature(inspect.signature(_log))


# Tests for SchemaLogger.__init__


def test_schema_logger_init_with_none_forbidden_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger.__init__ should work with forbidden_keys=None."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger", forbidden_keys=None)

    assert isinstance(logger, SchemaLogger)
    assert isinstance(logger, logging.Logger)
    assert logger.name == "test_logger"
    assert hasattr(logger, "_schema")
    assert not logger._schema.is_empty


def test_schema_logger_init_with_empty_set_forbidden_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger.__init__ should work with forbidden_keys=set()."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger", forbidden_keys=set())

    assert isinstance(logger, SchemaLogger)
    assert isinstance(logger, logging.Logger)
    assert logger.name == "test_logger"
    assert hasattr(logger, "_schema")
    assert not logger._schema.is_empty


def test_schema_logger_init_with_non_empty_forbidden_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger.__init__ should work with non-empty forbidden_keys."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger", forbidden_keys={"custom_key"})

    assert isinstance(logger, SchemaLogger)
    assert isinstance(logger, logging.Logger)
    assert logger.name == "test_logger"
    assert hasattr(logger, "_schema")
    assert not logger._schema.is_empty


def test_schema_logger_init_sets_schema_correctly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger.__init__ should set self._schema correctly."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
                "UserID": {"type": "int", "source": "user_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")

    assert hasattr(logger, "_schema")
    assert not logger._schema.is_empty
    assert len(logger._schema.leaves) == 2
    sources = {leaf.source for leaf in logger._schema.leaves}
    assert sources == {"request_id", "user_id"}


def test_schema_logger_init_calls_super_init(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger.__init__ should call super().__init__ with correct parameters."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger", level=logging.INFO)

    assert isinstance(logger, logging.Logger)
    assert logger.name == "test_logger"
    assert logger.level == logging.INFO


# Tests for SchemaLogger._log


def test_schema_logger_log_with_none_extra(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should handle None extra parameter."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    logger._log(logging.INFO, "test message", (), extra=None)

    output = stream.getvalue()
    assert "test message" in output


def test_schema_logger_log_with_empty_extra(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should handle empty extra dict."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    logger._log(logging.INFO, "test message", (), extra={})

    output = stream.getvalue()
    assert "test message" in output


def test_schema_logger_log_with_valid_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should log valid data without problems."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    logger._log(logging.INFO, "test message", (), extra={"request_id": "abc-123"})

    output = stream.getvalue()
    assert "test message" in output
    # Should not contain validation errors
    assert "validation_errors" not in output


def test_schema_logger_log_with_invalid_data_logs_error_after(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should log validation errors as ERROR after main message."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    logger._log(logging.INFO, "test message", (), extra={"request_id": 123})

    output = stream.getvalue()
    lines = output.strip().split("\n")
    # First line should be the main message
    assert "test message" in lines[0]
    # Second line should be the validation error
    assert "ERROR" in lines[1] if len(lines) > 1 else False
    assert "validation_errors" in output


def test_schema_logger_log_increments_stacklevel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should increment stacklevel correctly."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(filename)s:%(lineno)d"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    def test_function() -> None:
        logger._log(logging.INFO, "test", (), stacklevel=1)

    test_function()
    # The output should point to test_function, not to _log
    output = stream.getvalue()
    assert "test_schema_logger.py" in output


def test_schema_logger_log_handles_json_dumps_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should handle json.dumps exception gracefully."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    # Mock json.dumps to raise an exception only on first call
    import json

    original_dumps = json.dumps
    call_count = 0

    def mock_dumps(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        # Raise exception only on first call (when trying to serialize
        # validation_errors). Allow second call (fallback error serialization)
        # to succeed.
        if call_count == 1 and "validation_errors" in str(args):
            raise TypeError("Serialization failed")
        return original_dumps(*args, **kwargs)

    with patch("json.dumps", mock_dumps):
        logger._log(logging.INFO, "test", (), extra={"request_id": 123})

    output = stream.getvalue()
    # Should handle the exception and log a fallback error
    assert "test" in output
    assert "validation_errors" in output


def test_schema_logger_log_handles_validation_error_handler_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should handle validation error handler exceptions."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))

    # Create a handler that raises an exception
    class FailingHandler(logging.StreamHandler):
        def emit(self, record):
            if "validation_errors" in record.getMessage():
                raise RuntimeError("Handler failed")
            super().emit(record)

    failing_handler = FailingHandler(stream)
    logger.addHandler(failing_handler)
    logger.setLevel(logging.INFO)

    stderr_capture = StringIO()
    with patch("sys.stderr", stderr_capture):
        logger._log(logging.INFO, "test", (), extra={"request_id": 123})

    output = stream.getvalue()
    stderr_output = stderr_capture.getvalue()
    # Main message should be logged
    assert "test" in output
    # Error about handler failure should be written to stderr
    assert "Error in logging handler" in stderr_output


def test_schema_logger_log_uses_findcaller_for_python_311_plus(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should use findCaller for Python 3.11+."""
    import sys

    if sys.version_info < (3, 11):
        pytest.skip("Test only for Python 3.11+")

    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    with patch.object(logger, "findCaller") as mock_findcaller:
        mock_findcaller.return_value = ("test.py", 42, "test_func", None)
        logger._log(logging.INFO, "test", (), extra={"request_id": 123})

        # findCaller should be called for validation error logging
        assert mock_findcaller.called


def test_schema_logger_log_makerecord_called_with_correct_params(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should call makeRecord with correct parameters."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    with patch.object(logger, "makeRecord") as mock_makerecord:
        mock_makerecord.return_value = logging.LogRecord(
            name="test_logger",
            level=logging.ERROR,
            pathname="test.py",
            lineno=42,
            msg="test error",
            args=(),
            exc_info=None,
        )

        logger._log(logging.INFO, "test", (), extra={"request_id": 123})

        # makeRecord should be called for validation error
        assert mock_makerecord.called
        call_args = mock_makerecord.call_args
        assert call_args[0][0] == "test_logger"  # name
        assert call_args[0][1] == logging.ERROR  # level
        assert call_args[0][4] == "test error" or "validation_errors" in str(
            call_args[0][4]
        )  # msg


def test_schema_logger_log_validation_errors_logged_after_main_message(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SchemaLogger._log should log validation errors after main message."""
    monkeypatch.chdir(tmp_path)
    _write_schema(
        tmp_path,
        {
            "ServicePayload": {
                "RequestID": {"type": "str", "source": "request_id"},
            },
        },
    )

    logger = SchemaLogger("test_logger")
    messages = []

    class MessageCaptureHandler(logging.Handler):
        def emit(self, record):
            messages.append((record.levelno, record.getMessage()))

    handler = MessageCaptureHandler()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)

    logger._log(logging.INFO, "main message", (), extra={"request_id": 123})

    # First message should be the main INFO message
    assert len(messages) >= 1
    assert messages[0][0] == logging.INFO
    assert "main message" in messages[0][1]

    # Second message should be the validation ERROR
    if len(messages) > 1:
        assert messages[1][0] == logging.ERROR
        assert "validation_errors" in messages[1][1]


@pytest.mark.parametrize("failure", ["raises", "non_string"])
@pytest.mark.parametrize("case", ["wrong_type", "unknown", "empty_schema", "list"])
def test_invalid_extra_with_broken_repr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    case: str,
) -> None:
    """Broken user repr must not prevent emission or aggregated diagnostics."""

    class BrokenRepr:
        def __repr__(self):
            if failure == "raises":
                raise RuntimeError("repr failed")
            return 42

    monkeypatch.chdir(tmp_path)
    schema = {
        "ServicePayload": {
            "RequestID": {"type": "str", "source": "request_id"},
            "UserID": {"type": "int", "source": "user_id"},
            "Tags": {"type": "list", "source": "tags", "item_type": "str"},
        }
    }
    _write_schema(tmp_path, {} if case == "empty_schema" else schema)
    value = BrokenRepr()
    field = {
        "wrong_type": "user_id",
        "unknown": "unknown",
        "empty_schema": "unknown",
        "list": "tags",
    }[case]
    extra = {field: [value] if case == "list" else value}
    if case != "empty_schema":
        extra.update(
            request_id="abc-123", user_id=None if case != "wrong_type" else value
        )

    logger = SchemaLogger("broken_repr", logging.INFO)
    records = []

    class CaptureHandler(logging.Handler):
        def emit(self, record):
            records.append(record)

    logger.addHandler(CaptureHandler())
    logger.info("main message", extra=extra)

    assert [record.levelno for record in records] == [logging.INFO, logging.ERROR]
    assert records[0].getMessage() == "main message"
    if case == "empty_schema":
        assert not hasattr(records[0], "ServicePayload")
    else:
        assert records[0].ServicePayload == {"RequestID": "abc-123"}
    errors = json.loads(records[1].getMessage())["validation_errors"]
    problem = next(error for error in errors if error["field"] == repr(field))
    assert problem["value"] == "<unrepresentable value>"
    assert all(isinstance(value, str) for error in errors for value in error.values())
    assert len(errors) == (2 if case in {"unknown", "list"} else 1)
