"""Domain models and deterministic classification for Linux Audit events."""

from __future__ import annotations

import posixpath
import shlex
from datetime import datetime
from enum import Enum
from typing import ClassVar

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class RiskLevel(str, Enum):
    """Severity assigned to an observed event."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ConfidenceLevel(str, Enum):
    """Confidence in the event classification, independent of severity."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EventType(str, Enum):
    """Normalized event category."""

    LOGIN = "login"
    EXEC = "exec"
    SUDO = "sudo"
    SU = "su"
    LOGOUT = "logout"
    NETWORK = "network"
    FILE_ACCESS = "file_access"
    AUTH = "auth"
    UNKNOWN = "unknown"


def command_tokens(command: str | None, argv: list[str]) -> list[str]:
    """Return trusted argument boundaries when available, with a safe fallback."""

    if argv:
        return argv
    if not command:
        return []
    try:
        return shlex.split(command, posix=True)
    except ValueError:
        return command.split()


def executable_basename(executable: str | None, tokens: list[str]) -> str:
    """Return an exact executable basename for classification."""

    candidate = executable or (tokens[0] if tokens else "")
    return posixpath.basename(candidate).lower()


def _unwrap_command(tokens: list[str], executable: str | None) -> list[str]:
    """Expose a command invoked through sudo or a shell without losing boundaries."""

    if not tokens:
        return []
    base = executable_basename(executable, tokens)
    if base == "sudo":
        index = 1
        options_with_values = {
            "-u",
            "--user",
            "-g",
            "--group",
            "-h",
            "--host",
            "-p",
            "--prompt",
        }
        while index < len(tokens):
            token = tokens[index]
            if token == "--":
                index += 1
                break
            if token in options_with_values:
                index += 2
                continue
            if token.startswith("-"):
                index += 1
                continue
            break
        return tokens[index:]
    if base in {"sh", "bash", "dash", "zsh", "ksh"} and "-c" in tokens:
        index = tokens.index("-c")
        if index + 1 < len(tokens):
            try:
                return shlex.split(tokens[index + 1], posix=True)
            except ValueError:
                return [tokens[index + 1]]
    return tokens


def _normalized_path(value: str) -> str:
    """Normalize an absolute POSIX path lexically without filesystem access."""

    if not value.startswith("/"):
        return value
    normalized = posixpath.normpath(value)
    return normalized if normalized == "/" else normalized.rstrip("/")


class AuditEvent(BaseModel):
    """Normalized event with provenance and explainable derived findings."""

    timestamp: datetime
    auid: int | None = None
    uid: int | None = None
    euid: int | None = None
    suid: int | None = None
    fsuid: int | None = None
    gid: int | None = None
    egid: int | None = None
    sgid: int | None = None
    fsgid: int | None = None
    user: str | None = None
    exe: str | None = None
    command: str | None = None
    argv: list[str] = Field(default_factory=list)
    cwd: str | None = None
    tty: str | None = None
    pid: int | None = None
    ppid: int | None = None
    session: int | None = None
    event_type: EventType = EventType.UNKNOWN
    syscall: str | None = None

    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None

    paths: list[str] = Field(default_factory=list)
    accessed_file: str | None = None
    file_operation: str | None = None

    audit_serial: int | None = None
    audit_message_id: str | None = None
    source_file: str | None = None
    source_line: int | None = None
    record_types: list[str] = Field(default_factory=list)

    identity_transition: bool = False
    is_privilege_escalation: bool = False
    is_destructive: bool = False
    is_network_activity: bool = False
    is_critical_file_access: bool = False
    risk_level: RiskLevel = RiskLevel.LOW
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM
    detection_reasons: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    human_summary: str = ""

    CRITICAL_FILES: ClassVar[frozenset[str]] = frozenset(
        {
            "/etc/passwd",
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/crontab",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/fstab",
        }
    )
    CRITICAL_DIRECTORIES: ClassVar[tuple[str, ...]] = (
        "/root/.ssh",
        "/etc/ssh",
        "/var/log",
        "/etc/systemd",
        "/etc/network",
        "/boot",
    )
    NETWORK_EXECUTABLES: ClassVar[frozenset[str]] = frozenset(
        {
            "curl",
            "wget",
            "nc",
            "netcat",
            "ncat",
            "nmap",
            "ssh",
            "scp",
            "rsync",
            "telnet",
            "ftp",
            "sftp",
        }
    )

    @field_validator(
        "auid",
        "uid",
        "euid",
        "suid",
        "fsuid",
        "gid",
        "egid",
        "sgid",
        "fsgid",
        "pid",
        "ppid",
        "session",
        "audit_serial",
    )
    @classmethod
    def validate_non_negative_identifiers(cls, value: int | None) -> int | None:
        """Reject negative normalized identifiers while allowing unavailable values."""

        if value is not None and value < 0:
            raise ValueError("Identifiers must be non-negative")
        return value

    @field_validator("src_port", "dst_port")
    @classmethod
    def validate_port(cls, value: int | None) -> int | None:
        """Validate TCP/UDP port ranges."""

        if value is not None and not 0 <= value <= 65535:
            raise ValueError("Port must be between 0 and 65535")
        return value

    @model_validator(mode="after")
    def compute_derived_fields(self) -> "AuditEvent":
        """Compute deterministic classifications from normalized evidence."""

        tokens = command_tokens(self.command, self.argv)
        effective_tokens = _unwrap_command(tokens, self.exe)
        base = executable_basename(self.exe, tokens)
        effective_base = executable_basename(None, effective_tokens)
        effective_uid = self.euid if self.euid is not None else self.uid

        execution_context = self.event_type in {
            EventType.EXEC,
            EventType.SUDO,
            EventType.SU,
            EventType.NETWORK,
            EventType.FILE_ACCESS,
        }
        self.identity_transition = execution_context and (
            (self.auid is not None and self.uid is not None and self.auid != self.uid)
            or (self.uid is not None and self.euid is not None and self.uid != self.euid)
        )
        self.is_privilege_escalation = (
            execution_context and self.auid not in (None, 0) and effective_uid == 0
        )

        network_base = effective_base or base
        self.is_network_activity = bool(
            self.src_ip or self.dst_ip or network_base in self.NETWORK_EXECUTABLES
        )

        observed_paths = list(dict.fromkeys(self.paths)) if self.paths else []
        if self.accessed_file and self.accessed_file not in observed_paths:
            observed_paths.append(self.accessed_file)
        self.paths = observed_paths
        self.is_critical_file_access = any(self._is_critical_path(path) for path in observed_paths)

        destructive_risk, destructive_reason = self._classify_destructive(effective_tokens)
        self.is_destructive = destructive_risk is not None

        reasons: list[str] = []
        evidence: list[str] = list(self.evidence)
        risk = RiskLevel.LOW

        if destructive_reason:
            reasons.append(destructive_reason)
            risk = destructive_risk or RiskLevel.MEDIUM
            if effective_tokens:
                evidence.append(f"argv={effective_tokens!r}")
        if self.is_critical_file_access:
            reasons.append("Access to a security-sensitive path was observed")
            risk = self._max_risk(
                risk,
                RiskLevel.HIGH if self.is_privilege_escalation else RiskLevel.MEDIUM,
            )
            evidence.extend(
                f"path={path}" for path in observed_paths if self._is_critical_path(path)
            )
        if self.is_privilege_escalation:
            reasons.append("Authenticated non-root user executed with effective UID 0")
            risk = self._max_risk(risk, RiskLevel.MEDIUM)
            evidence.append(f"auid={self.auid},uid={self.uid},euid={self.euid}")
        elif self.identity_transition:
            reasons.append("An identity transition was observed")
            risk = self._max_risk(risk, RiskLevel.MEDIUM)
            evidence.append(f"auid={self.auid},uid={self.uid},euid={self.euid}")

        self.risk_level = risk
        self.detection_reasons = list(dict.fromkeys(reasons))
        self.evidence = list(dict.fromkeys(evidence))
        self.confidence = (
            ConfidenceLevel.HIGH if self.argv or self.paths else ConfidenceLevel.MEDIUM
        )
        self.human_summary = self._build_summary()
        return self

    @classmethod
    def _is_critical_path(cls, value: str) -> bool:
        normalized = _normalized_path(value)
        if normalized in cls.CRITICAL_FILES:
            return True
        return any(
            normalized == directory or normalized.startswith(f"{directory}/")
            for directory in cls.CRITICAL_DIRECTORIES
        )

    @staticmethod
    def _max_risk(left: RiskLevel, right: RiskLevel) -> RiskLevel:
        rank = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
        return left if rank[left] >= rank[right] else right

    @staticmethod
    def _option_targets(tokens: list[str]) -> list[str]:
        return [token for token in tokens[1:] if token and not token.startswith("-")]

    @classmethod
    def _classify_destructive(cls, tokens: list[str]) -> tuple[RiskLevel | None, str | None]:
        if not tokens:
            return None, None
        base = executable_basename(None, tokens)
        args = tokens[1:]

        if base == "rm":
            targets = cls._option_targets(tokens)
            recursive = any(
                token in {"-r", "-R", "--recursive"}
                or (token.startswith("-") and "r" in token.lower())
                for token in args
            )
            forced = any(
                token == "--force" or (token.startswith("-") and "f" in token.lower())
                for token in args
            )
            normalized_targets = {_normalized_path(target) for target in targets}
            if recursive and forced and "/" in normalized_targets:
                return RiskLevel.HIGH, "Recursive forced deletion targeted the filesystem root"
            if any(
                target == "/var/log" or target.startswith("/var/log/")
                for target in normalized_targets
            ):
                return RiskLevel.HIGH, "Deletion targeted audit-relevant log data"
            if recursive:
                return RiskLevel.MEDIUM, "Recursive deletion was observed"
        if base == "chmod":
            targets = cls._option_targets(tokens)
            recursive = any(token in {"-R", "--recursive"} for token in args)
            permissive = any(token in {"777", "0777", "a+rwx"} for token in args)
            normalized_targets = {_normalized_path(target) for target in targets}
            if recursive and permissive and "/" in normalized_targets:
                return (
                    RiskLevel.HIGH,
                    "Recursive world-writable permissions targeted the filesystem root",
                )
            if permissive:
                return RiskLevel.MEDIUM, "World-writable permissions were assigned"
        if base == "dd":
            outputs = [token[3:] for token in args if token.startswith("of=")]
            if any(output.startswith("/dev/") for output in outputs):
                return RiskLevel.HIGH, "Raw data write targeted a device"
        if base.startswith("mkfs"):
            return RiskLevel.HIGH, "Filesystem creation can destroy existing device data"
        if base in {"shutdown", "reboot", "poweroff", "halt", "userdel"}:
            return RiskLevel.MEDIUM, f"Disruptive system command '{base}' was executed"
        if base == "iptables" and any(token in {"-F", "--flush"} for token in args):
            return RiskLevel.MEDIUM, "Firewall rules were flushed"
        if base == "nft" and "flush" in args:
            return RiskLevel.MEDIUM, "Firewall rules were flushed"
        if base == "history" and "-c" in args:
            return RiskLevel.MEDIUM, "Shell history deletion was requested"
        if base == "truncate" and any(
            _normalized_path(target).startswith("/var/log/")
            for target in cls._option_targets(tokens)
        ):
            return RiskLevel.HIGH, "Log truncation was requested"
        return None, None

    def _build_summary(self) -> str:
        actor = self.user or (f"auid_{self.auid}" if self.auid is not None else "unknown user")
        command = self.command or ""
        if self.event_type == EventType.LOGIN:
            return f"{actor} logged in via {self.tty or 'unknown terminal'}"
        if self.event_type == EventType.LOGOUT:
            return f"{actor} logged out"
        if self.event_type == EventType.AUTH:
            return f"Authentication activity was recorded for {actor}"
        if self.event_type == EventType.SUDO:
            return f"{actor} invoked sudo{f': {command}' if command else ''}"
        if self.event_type == EventType.SU:
            return f"{actor} invoked su{f': {command}' if command else ''}"
        if command:
            return f"{actor} executed: {command}"
        if self.event_type == EventType.FILE_ACCESS and self.accessed_file:
            return f"{actor} accessed: {self.accessed_file}"
        return f"{actor} performed an action"

    model_config = ConfigDict(validate_assignment=False)
