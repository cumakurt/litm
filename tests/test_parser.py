"""Linux Audit parser correctness and provenance tests."""

from pathlib import Path

from models import EventType
from parser import AuditLogParser


def test_correlates_syscall_execve_cwd_and_multiple_paths(fixture_dir: Path) -> None:
    parser = AuditLogParser(warn_on_anomalies=False)

    events = parser.parse_file(fixture_dir / "basic_exec.log")

    assert len(events) == 1
    event = events[0]
    assert event.argv == ["cat", "file with spaces.txt"]
    assert event.command == "cat 'file with spaces.txt'"
    assert event.cwd == "/home/analyst"
    assert event.paths == ["/usr/bin/cat", "/home/analyst/file with spaces.txt"]
    assert event.ppid == 400
    assert event.session == 7
    assert event.audit_serial == 100
    assert event.source_line == 1
    assert event.record_types == ["SYSCALL", "EXECVE", "CWD", "PATH", "EOE"]


def test_maps_uid_and_auid_independently_for_auth_records(fixture_dir: Path) -> None:
    parser = AuditLogParser(warn_on_anomalies=False)

    events = parser.parse_file(fixture_dir / "auth.log")

    assert [event.event_type for event in events] == [EventType.LOGIN, EventType.LOGOUT]
    assert events[0].auid == 1000
    assert events[0].uid == 0
    assert events[0].user == "analyst"
    assert events[0].src_ip == "192.0.2.25"


def test_decodes_hex_execve_arguments_and_preserves_partial_events(fixture_dir: Path) -> None:
    parser = AuditLogParser(warn_on_anomalies=False)

    events = parser.parse_file(fixture_dir / "incomplete.log")

    assert len(events) == 2
    assert events[0].command == "/usr/bin/true"
    assert events[1].argv == ["echo", "hello world"]
    assert parser.missing_correlations == 2
    assert all("tamper" not in diagnostic.lower() for diagnostic in parser.anomalies)
    assert any("incomplete execution event" in diagnostic for diagnostic in parser.anomalies)


def test_parses_ipv6_sockaddr(fixture_dir: Path) -> None:
    parser = AuditLogParser(warn_on_anomalies=False)

    event = parser.parse_file(fixture_dir / "network.log")[0]

    assert event.event_type == EventType.NETWORK
    assert event.dst_ip == "2001:db8::10"
    assert event.dst_port == 22
    assert event.is_network_activity


def test_malformed_and_unknown_records_are_distinguished(fixture_dir: Path) -> None:
    parser = AuditLogParser(warn_on_anomalies=False)

    events = parser.parse_file(fixture_dir / "malformed.log")

    assert events == []
    assert parser.malformed_records == 3
    assert parser.unsupported_records == 0


def test_reusing_parser_does_not_leak_file_state(fixture_dir: Path) -> None:
    parser = AuditLogParser(warn_on_anomalies=False)

    first = parser.parse_file(fixture_dir / "rotated_a.log")
    second = parser.parse_file(fixture_dir / "rotated_b.log")

    assert [event.command for event in first] == ["echo first"]
    assert [event.command for event in second] == ["echo second"]
    assert second[0].source_file and second[0].source_file.endswith("rotated_b.log")


def test_duplicate_record_is_ignored(tmp_path: Path) -> None:
    record = (
        "type=SYSCALL msg=audit(1700000000.000:1): syscall=59 pid=1 "
        'uid=0 auid=0 exe="/usr/bin/true"\n'
    )
    audit_log = tmp_path / "duplicate.log"
    audit_log.write_text(record + record, encoding="utf-8")
    parser = AuditLogParser(warn_on_anomalies=False)

    events = parser.parse_file(audit_log)

    assert len(events) == 1
    assert parser.duplicate_records == 1


def test_unset_auid_is_normalized_to_none(tmp_path: Path) -> None:
    audit_log = tmp_path / "unset.log"
    audit_log.write_text(
        "type=SYSCALL msg=audit(1700000000.000:1): syscall=59 pid=1 "
        'uid=0 euid=0 auid=4294967295 exe="/usr/bin/true"\n',
        encoding="utf-8",
    )

    event = AuditLogParser(warn_on_anomalies=False).parse_file(audit_log)[0]

    assert event.auid is None
    assert not event.is_privilege_escalation


def test_out_of_order_execve_and_syscall_are_correlated(tmp_path: Path) -> None:
    audit_log = tmp_path / "out-of-order.log"
    audit_log.write_text(
        'type=EXECVE msg=audit(1700000000.000:1): argc=1 a0="id"\n'
        "type=SYSCALL msg=audit(1700000000.000:1): syscall=59 pid=2 ppid=1 "
        'uid=1000 euid=1000 auid=1000 exe="/usr/bin/id"\n'
        "type=EOE msg=audit(1700000000.000:1):\n",
        encoding="utf-8",
    )

    event = AuditLogParser(warn_on_anomalies=False).parse_file(audit_log)[0]

    assert event.command == "id"
    assert event.record_types == ["EXECVE", "SYSCALL", "EOE"]


def test_unknown_valid_record_is_counted_as_unsupported(tmp_path: Path) -> None:
    audit_log = tmp_path / "unknown.log"
    audit_log.write_text(
        "type=FUTURE_RECORD msg=audit(1700000000.000:1): value=one\n"
        "type=EOE msg=audit(1700000000.000:1):\n",
        encoding="utf-8",
    )
    parser = AuditLogParser(warn_on_anomalies=False)

    assert parser.parse_file(audit_log) == []
    assert parser.unsupported_records == 1
    assert parser.malformed_records == 0


def test_continuation_line_fields_remain_available(tmp_path: Path) -> None:
    audit_log = tmp_path / "continued.log"
    audit_log.write_text(
        "type=SYSCALL msg=audit(1700000000.000:1): syscall=59 pid=2 ppid=1 "
        "uid=1000 euid=1000 auid=1000\n"
        ' exe="/usr/bin/id" tty=pts0\n'
        'type=EXECVE msg=audit(1700000000.000:1): argc=1 a0="id"\n'
        "type=EOE msg=audit(1700000000.000:1):\n",
        encoding="utf-8",
    )

    event = AuditLogParser(warn_on_anomalies=False).parse_file(audit_log)[0]

    assert event.exe == "/usr/bin/id"
    assert event.tty == "pts0"


def test_malformed_unicode_is_visible_as_replacement_character(tmp_path: Path) -> None:
    audit_log = tmp_path / "unicode.log"
    audit_log.write_bytes(
        b'type=EXECVE msg=audit(1700000000.000:1): argc=1 a0="bad\xffvalue"\n'
        b"type=EOE msg=audit(1700000000.000:1):\n"
    )

    event = AuditLogParser(warn_on_anomalies=False).parse_file(audit_log)[0]

    assert event.argv == ["bad\ufffdvalue"]


def test_oversized_record_is_explicitly_skipped(tmp_path: Path) -> None:
    audit_log = tmp_path / "oversized.log"
    audit_log.write_text(
        "type=EXECVE msg=audit(1700000000.000:1): a0=" + "x" * 1100 + "\n",
        encoding="utf-8",
    )
    parser = AuditLogParser(warn_on_anomalies=False, max_line_length=1024)

    assert parser.parse_file(audit_log) == []
    assert parser.malformed_records == 1
    assert "was skipped" in parser.anomalies[0]


def test_declared_argument_count_cannot_force_repeated_record_scans(tmp_path: Path) -> None:
    audit_log = tmp_path / "sparse-arguments.log"
    audit_log.write_text(
        'type=EXECVE msg=audit(1700000000.000:1): argc=4096 a0="echo" a4095="tail"\n'
        "type=EOE msg=audit(1700000000.000:1):\n",
        encoding="utf-8",
    )

    event = AuditLogParser(warn_on_anomalies=False).parse_file(audit_log)[0]

    assert event.argv == ["echo", "tail"]
