"""Context-aware command classification tests."""

from datetime import datetime, timezone

import pytest

from models import AuditEvent, EventType, RiskLevel


def event_for(
    argv: list[str], *, exe: str | None = None, paths: list[str] | None = None
) -> AuditEvent:
    """Build a deterministic execution event for classification tests."""

    return AuditEvent(
        timestamp=datetime(2024, 1, 1, tzinfo=timezone.utc),
        auid=1000,
        uid=1000,
        euid=1000,
        user="analyst",
        exe=exe or f"/usr/bin/{argv[0]}",
        command=" ".join(argv),
        argv=argv,
        paths=paths or [],
        event_type=EventType.EXEC,
    )


@pytest.mark.parametrize("name", ["nc", "ssh", "curl", "wget", "ftp"])
def test_network_executable_true_positive(name: str) -> None:
    assert event_for([name, "example.test"]).is_network_activity


@pytest.mark.parametrize("name", ["sync", "sshd_config", "curling", "wget-helper", "ncurses"])
def test_network_substring_false_positive(name: str) -> None:
    assert not event_for([name]).is_network_activity


def test_root_recursive_deletion_is_high_risk() -> None:
    event = event_for(["rm", "-rf", "/"])

    assert event.is_destructive
    assert event.risk_level == RiskLevel.HIGH
    assert "filesystem root" in event.detection_reasons[0]


def test_temporary_recursive_deletion_has_lower_severity() -> None:
    event = event_for(["rm", "-rf", "/tmp/example"])

    assert event.is_destructive
    assert event.risk_level == RiskLevel.MEDIUM


def test_non_recursive_rm_is_not_automatically_destructive() -> None:
    event = event_for(["rm", "/tmp/example"])

    assert not event.is_destructive
    assert event.risk_level == RiskLevel.LOW


def test_chmod_context_changes_severity() -> None:
    regular = event_for(["chmod", "777", "test.txt"])
    root_recursive = event_for(["chmod", "-R", "777", "/"])

    assert regular.risk_level == RiskLevel.MEDIUM
    assert root_recursive.risk_level == RiskLevel.HIGH


def test_privilege_semantics_distinguish_transition_from_elevation() -> None:
    service_transition = AuditEvent(
        timestamp=datetime(2024, 1, 1, tzinfo=timezone.utc),
        auid=0,
        uid=100,
        euid=100,
        argv=["service-worker"],
        command="service-worker",
        event_type=EventType.EXEC,
    )
    elevated = AuditEvent(
        timestamp=datetime(2024, 1, 1, tzinfo=timezone.utc),
        auid=1000,
        uid=1000,
        euid=0,
        argv=["sudo", "id"],
        command="sudo id",
        exe="/usr/bin/sudo",
        event_type=EventType.SUDO,
    )

    assert service_transition.identity_transition
    assert not service_transition.is_privilege_escalation
    assert elevated.is_privilege_escalation
    assert elevated.risk_level == RiskLevel.MEDIUM


def test_auth_daemon_uid_is_not_execution_elevation() -> None:
    login = AuditEvent(
        timestamp=datetime(2024, 1, 1, tzinfo=timezone.utc),
        auid=1000,
        uid=0,
        user="analyst",
        event_type=EventType.LOGIN,
    )

    assert not login.identity_transition
    assert not login.is_privilege_escalation
    assert login.risk_level == RiskLevel.LOW


def test_critical_path_matching_respects_boundaries() -> None:
    true_positive = event_for(["cat", "/etc/shadow"], paths=["/etc/shadow"])
    false_positive = event_for(["cat", "/tmp/etc/shadow.backup"], paths=["/tmp/etc/shadow.backup"])

    assert true_positive.is_critical_file_access
    assert not false_positive.is_critical_file_access
