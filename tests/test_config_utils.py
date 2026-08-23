"""Configuration and file-boundary validation tests."""

import io
import logging
from pathlib import Path

import pytest

from color_utils import Fore, configure_colors
from config import Config
from utils import _SanitizingFormatter, discover_audit_log_path, validate_audit_log_file


def test_environment_supports_all_cli_output_formats(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OUTPUT_FORMAT", "html")

    assert Config.from_env().output_format == "html"


def test_invalid_boolean_uses_documented_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WARN_ON_ANOMALIES", "sometimes")

    assert Config.from_env().warn_on_anomalies is True


def test_directory_is_not_accepted_as_audit_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not a regular file"):
        validate_audit_log_file(tmp_path)


def test_syslog_auth_file_is_not_accepted_as_linux_audit_input(tmp_path: Path) -> None:
    auth_log = tmp_path / "auth.log"
    auth_log.write_text(
        "Aug 23 19:25:00 host sshd[10]: Accepted publickey for analyst\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="syslog format"):
        validate_audit_log_file(auth_log)


def test_audit_log_is_discovered_from_auditd_configuration(tmp_path: Path) -> None:
    audit_log = tmp_path / "custom-audit.log"
    audit_log.write_text(
        "type=EOE msg=audit(1700000000.000:1):\n",
        encoding="utf-8",
    )
    auditd_config = tmp_path / "auditd.conf"
    auditd_config.write_text(f"log_file = {audit_log}\n", encoding="utf-8")

    discovered = discover_audit_log_path(tmp_path / "missing.log", auditd_config)

    assert discovered == audit_log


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
