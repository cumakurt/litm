"""Streaming parser and correlation for Linux Audit records."""

from __future__ import annotations

import ipaddress
import logging
import re
import shlex
import socket
import sys
from collections import OrderedDict, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from exceptions import AuditLogFileError, AuditLogParseError
from models import AuditEvent, EventType, executable_basename


@dataclass
class _RawRecord:
    record_type: str
    text: str
    line_number: int


@dataclass
class _EventRecords:
    timestamp_text: str
    serial: int
    source_file: str
    first_line: int
    records: dict[str, list[_RawRecord]] = field(default_factory=lambda: defaultdict(list))


class AuditLogParser:
    """Parse bounded groups of records correlated by the Linux Audit message ID."""

    MSG_PATTERN = re.compile(r"msg=audit\(([0-9]+(?:\.[0-9]+)?):(\d+)\)")
    FIELDS_PATTERN = re.compile(r'(?<![A-Za-z0-9_])([A-Za-z0-9_]+)=("(?:[^"\\]|\\.)*"|[^\s]+)')
    TYPE_PATTERN = re.compile(r"^type=([A-Z0-9_]+)\b")
    MAX_ARGUMENTS = 4096
    MAX_DIRECT_ARGUMENT_SCANS = 64

    def __init__(
        self,
        warn_on_anomalies: bool = True,
        logger: logging.Logger | None = None,
        max_pending_events: int = 4096,
        max_line_length: int = 1_048_576,
    ) -> None:
        """Initialize a reusable parser with bounded correlation state."""

        if max_pending_events < 1:
            raise ValueError("max_pending_events must be positive")
        if max_line_length < 1024:
            raise ValueError("max_line_length must be at least 1024 bytes")
        self.warn_on_anomalies = warn_on_anomalies
        self.logger = logger or logging.getLogger(__name__)
        self.max_pending_events = max_pending_events
        self.max_line_length = max_line_length
        self.anomalies: list[str] = []
        self.missing_correlations = 0
        self.incomplete_records = 0
        self.malformed_records = 0
        self.unsupported_records = 0
        self.duplicate_records = 0

    def parse_file(self, filepath: str | Path) -> list[AuditEvent]:
        """Parse one file without retaining state from previous invocations."""

        self._reset_diagnostics()
        source_path = Path(filepath)
        pending: OrderedDict[str, _EventRecords] = OrderedDict()
        events: list[AuditEvent] = []
        current_record: _RawRecord | None = None

        try:
            with source_path.open("r", encoding="utf-8", errors="replace") as stream:
                for line_number, raw_line in enumerate(stream, 1):
                    line = raw_line.rstrip("\n")
                    if len(line) > self.max_line_length:
                        self._record_anomaly(
                            f"{source_path}:{line_number}: record exceeds the configured "
                            f"{self.max_line_length}-character limit and was skipped",
                            warning=True,
                        )
                        self.malformed_records += 1
                        current_record = None
                        continue

                    if line.startswith("type="):
                        current_record = self._ingest_record_line(
                            line,
                            line_number,
                            str(source_path),
                            pending,
                            events,
                        )
                    elif current_record is not None:
                        current_record.text = f"{current_record.text}\n{line}"
                    elif line.strip():
                        self.malformed_records += 1
                        self._record_anomaly(
                            f"{source_path}:{line_number}: orphan continuation line was skipped"
                        )
        except (FileNotFoundError, PermissionError, IsADirectoryError) as exc:
            raise AuditLogFileError(f"Failed to read audit log file: {exc}") from exc
        except OSError as exc:
            raise AuditLogParseError(f"Failed while reading audit log file: {exc}") from exc

        for records in pending.values():
            event = self._normalize_event(records)
            if event is not None:
                events.append(event)

        if self.warn_on_anomalies and self.anomalies:
            self.logger.warning("%d parser diagnostics recorded", len(self.anomalies))
        return events

    def _reset_diagnostics(self) -> None:
        self.anomalies.clear()
        self.missing_correlations = 0
        self.incomplete_records = 0
        self.malformed_records = 0
        self.unsupported_records = 0
        self.duplicate_records = 0

    def _ingest_record_line(
        self,
        line: str,
        line_number: int,
        source_file: str,
        pending: OrderedDict[str, _EventRecords],
        events: list[AuditEvent],
    ) -> _RawRecord | None:
        type_match = self.TYPE_PATTERN.match(line)
        message_match = self.MSG_PATTERN.search(line)
        if type_match is None or message_match is None:
            self.malformed_records += 1
            self._record_anomaly(
                f"{source_file}:{line_number}: record has no valid type or audit message ID"
            )
            return None

        record_type = sys.intern(type_match.group(1))
        timestamp_text, serial_text = message_match.groups()
        message_id = f"{timestamp_text}:{serial_text}"
        event_records = pending.get(message_id)
        if event_records is None:
            event_records = _EventRecords(
                timestamp_text=timestamp_text,
                serial=int(serial_text),
                source_file=source_file,
                first_line=line_number,
            )
            pending[message_id] = event_records
        else:
            pending.move_to_end(message_id)

        existing = event_records.records[record_type]
        if any(record.text == line for record in existing):
            self.duplicate_records += 1
            self._record_anomaly(
                f"{source_file}:{line_number}: duplicate {record_type} record ignored for {message_id}"
            )
            return None

        record = _RawRecord(record_type, line, line_number)
        existing.append(record)

        if record_type == "EOE":
            event = self._normalize_event(event_records)
            if event is not None:
                events.append(event)
            pending.pop(message_id, None)
            return record

        while len(pending) > self.max_pending_events:
            _, oldest = pending.popitem(last=False)
            event = self._normalize_event(oldest)
            if event is not None:
                events.append(event)
        return record

    def _record_anomaly(self, message: str, warning: bool = False) -> None:
        self.anomalies.append(message)
        if self.warn_on_anomalies:
            if warning:
                self.logger.warning(message)
            else:
                self.logger.debug(message)

    @staticmethod
    @lru_cache(maxsize=128)
    def _field_pattern(field_name: str) -> re.Pattern[str]:
        return re.compile(
            rf"(?<![A-Za-z0-9_]){re.escape(field_name)}=(\"(?:[^\"\\]|\\.)*\"|[^\s]+)"
        )

    def _extract_field(
        self,
        record: str,
        field_name: str,
        *,
        decode_hex: bool = False,
    ) -> str | None:
        match = self._field_pattern(field_name).search(record)
        if match is None:
            return None
        raw_value = match.group(1)
        quoted = raw_value.startswith('"') and raw_value.endswith('"')
        value = raw_value[1:-1] if quoted else raw_value
        if quoted:
            value = value.replace(r"\"", '"').replace(r"\\", "\\")
        if decode_hex and not quoted and self._looks_hex_encoded(value):
            try:
                return bytes.fromhex(value).decode("utf-8", errors="replace")
            except ValueError:
                return value
        return value

    @classmethod
    def _extract_fields(cls, record: str) -> tuple[dict[str, str], set[str]]:
        """Extract all fields once for records consumed by normalization hot paths."""

        fields: dict[str, str] = {}
        quoted_fields: set[str] = set()
        for match in cls.FIELDS_PATTERN.finditer(record):
            name, raw_value = match.groups()
            quoted = raw_value.startswith('"') and raw_value.endswith('"')
            value = raw_value[1:-1] if quoted else raw_value
            if quoted:
                value = value.replace(r"\"", '"').replace(r"\\", "\\")
                quoted_fields.add(name)
            fields[name] = value
        return fields, quoted_fields

    def _decoded_field(
        self,
        fields: dict[str, str],
        quoted_fields: set[str],
        field_name: str,
    ) -> str | None:
        value = fields.get(field_name)
        if value is not None and field_name not in quoted_fields and self._looks_hex_encoded(value):
            try:
                return bytes.fromhex(value).decode("utf-8", errors="replace")
            except ValueError:
                return value
        return value

    @staticmethod
    def _looks_hex_encoded(value: str) -> bool:
        return (
            len(value) >= 2 and len(value) % 2 == 0 and bool(re.fullmatch(r"[0-9A-Fa-f]+", value))
        )

    def _extract_timestamp(self, timestamp_text: str) -> datetime | None:
        try:
            return datetime.fromtimestamp(float(timestamp_text), tz=timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None

    def _parse_int_field(self, record: str, field_name: str) -> int | None:
        value = self._extract_field(record, field_name)
        return self._parse_int_value(value)

    @staticmethod
    def _parse_int_value(value: str | None) -> int | None:
        if value is None or value in ("", "unset", "-1", "4294967295"):
            return None
        try:
            parsed = int(value, 10)
        except ValueError:
            return None
        return parsed if parsed >= 0 else None

    def _normalize_event(self, records: _EventRecords) -> AuditEvent | None:
        syscall_record = self._first_text(records, "SYSCALL")
        execve_record = self._first_text(records, "EXECVE")
        proctitle_record = self._first_text(records, "PROCTITLE")
        cwd_record = self._first_text(records, "CWD")
        path_records = records.records.get("PATH", [])
        sockaddr_record = self._first_text(records, "SOCKADDR")

        if syscall_record or execve_record or proctitle_record:
            if bool(syscall_record) != bool(execve_record):
                self.missing_correlations += 1
                self._record_anomaly(
                    f"{records.source_file}:{records.first_line}: incomplete execution event "
                    f"{records.timestamp_text}:{records.serial}; missing "
                    f"{'EXECVE' if syscall_record else 'SYSCALL'} record"
                )
            return self._normalize_execution(
                records,
                syscall_record,
                execve_record,
                proctitle_record,
                cwd_record,
                path_records,
                sockaddr_record,
            )

        for auth_type in (
            "USER_LOGIN",
            "USER_START",
            "USER_END",
            "USER_AUTH",
            "USER_ACCT",
            "USER_CMD",
            "LOGIN",
        ):
            auth_record = self._first_text(records, auth_type)
            if auth_record:
                return self._normalize_auth(records, auth_type, auth_record)

        self.unsupported_records += 1
        return None

    @staticmethod
    def _first_text(records: _EventRecords, record_type: str) -> str | None:
        values = records.records.get(record_type)
        return values[0].text if values else None

    def _normalize_execution(
        self,
        records: _EventRecords,
        syscall_record: str | None,
        execve_record: str | None,
        proctitle_record: str | None,
        cwd_record: str | None,
        path_records: list[_RawRecord],
        sockaddr_record: str | None,
    ) -> AuditEvent | None:
        timestamp = self._extract_timestamp(records.timestamp_text)
        if timestamp is None:
            self.incomplete_records += 1
            self._record_anomaly(
                f"{records.source_file}:{records.first_line}: invalid audit timestamp "
                f"{records.timestamp_text!r}; event was skipped",
                warning=True,
            )
            return None

        syscall_text = syscall_record or ""
        argv = self._parse_argv(execve_record) if execve_record else []
        if not argv and proctitle_record:
            argv = self._parse_proctitle(proctitle_record)
        command = shlex.join(argv) if argv else None
        exe = self._extract_field(syscall_text, "exe", decode_hex=True)
        if command is None and exe:
            command = shlex.join([exe])

        cwd = self._extract_field(cwd_record or "", "cwd", decode_hex=True)
        paths: list[str] = []
        for path_record in path_records:
            value = self._extract_field(path_record.text, "name", decode_hex=True)
            if value and value != "(null)":
                paths.append(value)

        auid = self._parse_int_field(syscall_text, "auid")
        uid = self._parse_int_field(syscall_text, "uid")
        # Local passwd databases are not reliable evidence for logs collected
        # from another host. Preserve the numeric audit identity deterministically.
        if auid is not None:
            user = f"auid_{auid}"
        elif uid is not None:
            user = f"uid_{uid}"
        else:
            user = None

        src_ip, dst_ip, src_port, dst_port, protocol = self._parse_sockaddr(sockaddr_record)
        if dst_ip is None:
            dst_ip, dst_port = self._network_from_argv(argv)

        event_type = self._determine_event_type(command, argv, exe, bool(paths))
        accessed_file = paths[0] if paths else None
        syscall = self._extract_field(syscall_text, "syscall")

        try:
            return AuditEvent(
                timestamp=timestamp,
                auid=auid,
                uid=uid,
                euid=self._parse_int_field(syscall_text, "euid"),
                suid=self._parse_int_field(syscall_text, "suid"),
                fsuid=self._parse_int_field(syscall_text, "fsuid"),
                gid=self._parse_int_field(syscall_text, "gid"),
                egid=self._parse_int_field(syscall_text, "egid"),
                sgid=self._parse_int_field(syscall_text, "sgid"),
                fsgid=self._parse_int_field(syscall_text, "fsgid"),
                user=user,
                exe=exe,
                command=command,
                argv=argv,
                cwd=cwd,
                tty=self._extract_field(syscall_text, "tty", decode_hex=True),
                pid=self._parse_int_field(syscall_text, "pid"),
                ppid=self._parse_int_field(syscall_text, "ppid"),
                session=self._parse_int_field(syscall_text, "ses"),
                event_type=event_type,
                syscall=syscall,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                paths=paths,
                accessed_file=accessed_file,
                file_operation=self._file_operation(syscall),
                audit_serial=records.serial,
                audit_message_id=f"{records.timestamp_text}:{records.serial}",
                source_file=records.source_file,
                source_line=records.first_line,
                record_types=list(records.records),
            )
        except (ValueError, TypeError) as exc:
            self.incomplete_records += 1
            self._record_anomaly(
                f"{records.source_file}:{records.first_line}: normalized event validation failed: {exc}",
                warning=True,
            )
            return None

    def _parse_argv(self, record: str) -> list[str]:
        argc = self._parse_int_field(record, "argc")
        if argc is not None and argc <= self.MAX_DIRECT_ARGUMENT_SCANS:
            return [
                value
                for index in range(argc)
                if (value := self._extract_field(record, f"a{index}", decode_hex=True)) is not None
            ]

        fields, quoted_fields = self._extract_fields(record)
        if argc is None:
            indexes = sorted(
                int(name[1:])
                for name in fields
                if name.startswith("a")
                and name[1:].isdigit()
                and int(name[1:]) < self.MAX_ARGUMENTS
            )
        else:
            indexes = list(range(min(argc, self.MAX_ARGUMENTS)))
        argv: list[str] = []
        for index in indexes:
            value = self._decoded_field(fields, quoted_fields, f"a{index}")
            if value is not None:
                argv.append(value)
        return argv

    def _parse_proctitle(self, record: str) -> list[str]:
        value = self._extract_field(record, "proctitle")
        if not value:
            return []
        try:
            decoded = bytes.fromhex(value).decode("utf-8", errors="replace")
        except ValueError:
            return []
        return [part for part in decoded.split("\x00") if part]

    def _normalize_auth(
        self,
        records: _EventRecords,
        record_type: str,
        record: str,
    ) -> AuditEvent | None:
        timestamp = self._extract_timestamp(records.timestamp_text)
        if timestamp is None:
            self.incomplete_records += 1
            return None
        fields, quoted_fields = self._extract_fields(record)
        auid = self._parse_int_value(fields.get("auid"))
        uid = self._parse_int_value(fields.get("uid"))
        user = self._decoded_field(fields, quoted_fields, "acct")
        user_id = auid if auid is not None else uid
        if not user and user_id is not None:
            user = f"auid_{auid}" if auid is not None else f"uid_{uid}"

        if record_type in {"USER_LOGIN", "USER_START"}:
            event_type = EventType.LOGIN
        elif record_type == "USER_END":
            event_type = EventType.LOGOUT
        elif record_type == "USER_CMD":
            event_type = EventType.EXEC
        else:
            event_type = EventType.AUTH
        command = self._decoded_field(fields, quoted_fields, "cmd")
        argv = []
        if command:
            try:
                argv = shlex.split(command)
            except ValueError:
                argv = [command]

        source_ip = self._validated_ip(fields.get("addr"))
        try:
            return AuditEvent(
                timestamp=timestamp,
                auid=auid,
                uid=uid,
                user=user,
                command=command,
                argv=argv,
                tty=self._decoded_field(fields, quoted_fields, "tty"),
                pid=self._parse_int_value(fields.get("pid")),
                session=self._parse_int_value(fields.get("ses")),
                event_type=event_type,
                src_ip=source_ip,
                audit_serial=records.serial,
                audit_message_id=f"{records.timestamp_text}:{records.serial}",
                source_file=records.source_file,
                source_line=records.first_line,
                record_types=list(records.records),
            )
        except (ValueError, TypeError) as exc:
            self.incomplete_records += 1
            self._record_anomaly(
                f"{records.source_file}:{records.first_line}: authentication event validation failed: {exc}"
            )
            return None

    def _determine_event_type(
        self,
        command: str | None,
        argv: list[str],
        exe: str | None,
        has_paths: bool,
    ) -> EventType:
        tokens = argv
        base = executable_basename(exe, tokens)
        if base == "sudo":
            return EventType.SUDO
        if base == "su":
            return EventType.SU
        if base in AuditEvent.NETWORK_EXECUTABLES:
            return EventType.NETWORK
        if has_paths:
            return EventType.FILE_ACCESS if not command else EventType.EXEC
        return EventType.EXEC if command else EventType.UNKNOWN

    @staticmethod
    def _file_operation(syscall: str | None) -> str | None:
        if syscall in {"unlink", "unlinkat", "rmdir", "87", "263", "84"}:
            return "delete"
        if syscall in {"rename", "renameat", "renameat2", "82", "264", "316"}:
            return "rename"
        if syscall in {"chmod", "fchmod", "fchmodat", "90", "91", "268"}:
            return "metadata_change"
        if syscall in {"open", "openat", "openat2", "2", "257", "437"}:
            return "open"
        return None

    def _network_from_argv(self, argv: list[str]) -> tuple[str | None, int | None]:
        for token in argv:
            candidate = token.strip("[](),")
            if "://" in candidate:
                parsed_url = urlsplit(candidate)
                validated_url_host = self._validated_ip(parsed_url.hostname)
                if validated_url_host:
                    try:
                        return validated_url_host, parsed_url.port
                    except ValueError:
                        return validated_url_host, None
            if "@" in candidate:
                candidate = candidate.rsplit("@", 1)[1]
            host = candidate
            port: int | None = None
            if candidate.count(":") == 1:
                host_part, port_part = candidate.rsplit(":", 1)
                if port_part.isdigit():
                    host, port = host_part, int(port_part)
            if "." not in host and ":" not in host:
                continue
            validated = self._validated_ip(host)
            if validated:
                return validated, port if port is None or port <= 65535 else None
        return None, None

    @staticmethod
    def _validated_ip(value: str | None) -> str | None:
        if not value or value in {"?", "(null)"}:
            return None
        try:
            return str(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            return None

    def _parse_sockaddr(
        self, record: str | None
    ) -> tuple[str | None, str | None, int | None, int | None, str | None]:
        if not record:
            return None, None, None, None, None
        encoded = self._extract_field(record, "saddr")
        if not encoded or not self._looks_hex_encoded(encoded):
            return None, None, None, None, None
        try:
            data = bytes.fromhex(encoded)
        except ValueError:
            return None, None, None, None, None
        if len(data) >= 8 and data[:2] == b"\x02\x00":
            port = int.from_bytes(data[2:4], "big")
            return None, socket.inet_ntop(socket.AF_INET, data[4:8]), None, port, "ip"
        if len(data) >= 24 and data[:2] == b"\x0a\x00":
            port = int.from_bytes(data[2:4], "big")
            return None, socket.inet_ntop(socket.AF_INET6, data[8:24]), None, port, "ip"
        return None, None, None, None, None
