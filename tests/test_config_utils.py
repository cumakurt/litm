"""Configuration and file-boundary validation tests."""

import io
import logging
from pathlib import Path

import pytest

from color_utils import Fore, configure_colors
from config import Config
from utils import _SanitizingFormatter, validate_audit_log_file


def test_environment_supports_all_cli_output_formats(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OUTPUT_FORMAT", "html")

    assert Config.from_env().output_format == "html"


def test_invalid_boolean_uses_documented_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARN_ON_ANOMALIES", "sometimes")

    assert Config.from_env().warn_on_anomalies is True


def test_directory_is_not_accepted_as_audit_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not a regular file"):
        validate_audit_log_file(tmp_path)


def test_color_palette_can_be_restored_after_non_tty_use() -> None:
    configure_colors(False)
    assert Fore.RED == ""

    configure_colors(True)

    assert Fore.RED.startswith("\x1b[")


def test_logging_formatter_sanitizes_untrusted_controls() -> None:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(_SanitizingFormatter("%(message)s"))
    logger = logging.getLogger("litm-test-sanitizer")
    logger.handlers = [handler]
    logger.propagate = False
    logger.warning("attacker%s", "\x1b[2J\u202e")

    rendered = stream.getvalue()
    assert "\x1b" not in rendered
    assert "\u202e" not in rendered
    assert r"\x1b[2J\u202e" in rendered
