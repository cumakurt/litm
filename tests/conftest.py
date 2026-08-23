"""Shared deterministic fixtures for the LITM test suite."""

from datetime import datetime, timezone
from pathlib import Path

import pytest

from models import AuditEvent, EventType

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixture_dir() -> Path:
    """Return the synthetic audit fixture directory."""

    return FIXTURES


@pytest.fixture
def basic_event() -> AuditEvent:
    """Return a low-risk event with stable provenance."""

    return AuditEvent(
        timestamp=datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc),
        auid=1000,
        uid=1000,
        euid=1000,
        user="analyst",
        exe="/usr/bin/echo",
        command="echo hello",
        argv=["echo", "hello"],
        pid=100,
        ppid=99,
        session=7,
        event_type=EventType.EXEC,
        audit_serial=10,
        audit_message_id="1700000000.000:10",
        source_file="synthetic.log",
        source_line=1,
        record_types=["SYSCALL", "EXECVE"],
    )
