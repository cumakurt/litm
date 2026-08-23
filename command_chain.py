"""
Command chain analysis for detecting suspicious execution patterns.
"""

import re
import logging
from typing import List, Optional, Dict
from dataclasses import dataclass
from datetime import datetime

from models import AuditEvent, RiskLevel, command_tokens, executable_basename


@dataclass
class CommandChain:
    """Represents a chain of related commands."""

    commands: List[AuditEvent]
    start_time: datetime
    end_time: datetime
    user: Optional[str]
    auid: Optional[int]
    is_suspicious: bool
    suspicious_reasons: List[str]
    risk_level: RiskLevel
    relationship: str


class CommandChainAnalyzer:
    """Analyze command chains for suspicious patterns."""

    # Time window for considering commands as part of a chain (seconds)
    CHAIN_TIME_WINDOW = 60

    def __init__(self, logger: Optional[logging.Logger] = None):
        """Initialize command chain analyzer.

        Args:
            logger: Optional logger instance
        """
        self.logger = logger or logging.getLogger(__name__)

    def detect_chains(self, events: List[AuditEvent]) -> List[CommandChain]:
        """Detect command execution chains.

        Args:
            events: List of audit events

        Returns:
            List of detected command chains
        """
        chains: List[CommandChain] = []

        # Explicit audit sessions prevent unrelated nearby activity from being
        # presented as one process chain.
        events_by_user: Dict[
            tuple[Optional[int], Optional[int], Optional[str]], List[AuditEvent]
        ] = {}
        for event in events:
            key = (event.auid, event.session, event.tty)
            if key not in events_by_user:
                events_by_user[key] = []
            events_by_user[key].append(event)

        # Analyze chains for each user
        for (auid, _session, _tty), user_events in events_by_user.items():
            sorted_events = sorted(user_events, key=lambda e: e.timestamp)

            # Detect chains
            user_chains = self._detect_user_chains(sorted_events, auid)
            chains.extend(user_chains)

        return chains

    def _detect_user_chains(
        self, events: List[AuditEvent], auid: Optional[int]
    ) -> List[CommandChain]:
        """Detect chains for a single user.

        Args:
            events: Events for a single user
            auid: Authenticated user ID

        Returns:
            List of command chains
        """
        chains: List[CommandChain] = []

        if not events:
            return chains

        current_chain: List[AuditEvent] = [events[0]]
        last_time = events[0].timestamp

        for i in range(1, len(events)):
            event = events[i]
            time_diff = (event.timestamp - last_time).total_seconds()

            # A chain requires a confirmed relationship to the preceding
            # process. Timestamp and session proximity alone are not causal evidence.
            if (
                time_diff <= self.CHAIN_TIME_WINDOW
                and self._relationship(current_chain[-1], event) == "confirmed_process"
            ):
                current_chain.append(event)
            else:
                # End current chain and start new one
                if len(current_chain) > 1:
                    chain = self._analyze_chain(current_chain, auid)
                    if chain:
                        chains.append(chain)
                current_chain = [event]

            last_time = event.timestamp

        # Process last chain
        if len(current_chain) > 1:
            chain = self._analyze_chain(current_chain, auid)
            if chain:
                chains.append(chain)

        return chains

    @staticmethod
    def _relationship(previous: AuditEvent, current: AuditEvent) -> str | None:
        if previous.pid is not None and (
            current.pid == previous.pid or current.ppid == previous.pid
        ):
            return "confirmed_process"
        if (
            previous.session is not None
            and current.session == previous.session
            and previous.tty == current.tty
        ):
            return "probable_session"
        return None

    def _analyze_chain(
        self, commands: List[AuditEvent], auid: Optional[int]
    ) -> Optional[CommandChain]:
        """Analyze a command chain for suspicious patterns.

        Args:
            commands: List of commands in chain
            auid: Authenticated user ID

        Returns:
            CommandChain if suspicious, None otherwise
        """
        if not commands:
            return None

        suspicious_reasons: List[str] = []
        risk_level = RiskLevel.LOW

        # Check for pipe chains
        pipe_patterns = [
            r"curl\s+.*\s+\|\s*sh",
            r"wget\s+.*\s+\|\s*sh",
            r"curl\s+.*\s+\|\s*bash",
            r"wget\s+.*\s+\|\s*bash",
            r".*\s+\|\s*base64\s+-d",
            r".*\s+\|\s*python\s+-c",
        ]

        command_texts = [cmd.command or "" for cmd in commands]
        combined_text = " ".join(command_texts)
        relationships = [
            self._relationship(previous, current)
            for previous, current in zip(commands, commands[1:])
        ]
        relationship = (
            "confirmed_process"
            if relationships and all(item == "confirmed_process" for item in relationships)
            else "probable_session"
        )

        for pattern in pipe_patterns:
            if re.search(pattern, combined_text, re.IGNORECASE):
                suspicious_reasons.append("Pipe to shell detected")
                risk_level = RiskLevel.HIGH
                break

        # Check for download and execute pattern
        download_commands = ["curl", "wget", "nc", "netcat"]
        execute_commands = ["sh", "bash", "python", "perl", "ruby"]

        basenames = [
            executable_basename(cmd.exe, command_tokens(cmd.command, cmd.argv)) for cmd in commands
        ]
        has_download = any(base in download_commands for base in basenames)
        has_execute = any(base in execute_commands for base in basenames)

        if has_download and has_execute and relationship == "confirmed_process":
            suspicious_reasons.append("Download and execute pattern detected")
            if risk_level == RiskLevel.LOW:
                risk_level = RiskLevel.MEDIUM

        # Check for privilege escalation chain
        privilege_escalations = sum(1 for cmd in commands if cmd.is_privilege_escalation)
        if privilege_escalations > 2:
            suspicious_reasons.append(f"Multiple privilege escalations ({privilege_escalations})")
            if risk_level == RiskLevel.LOW:
                risk_level = RiskLevel.MEDIUM

        # Check for obfuscation
        if self.detect_obfuscation(combined_text):
            suspicious_reasons.append("Command obfuscation detected")
            if risk_level == RiskLevel.LOW:
                risk_level = RiskLevel.MEDIUM

        # Only return chain if suspicious
        if not suspicious_reasons:
            return None

        return CommandChain(
            commands=commands,
            start_time=commands[0].timestamp,
            end_time=commands[-1].timestamp,
            user=commands[0].user,
            auid=auid,
            is_suspicious=True,
            suspicious_reasons=suspicious_reasons,
            risk_level=risk_level,
            relationship=relationship,
        )

    def detect_obfuscation(self, command: str) -> bool:
        """Detect obfuscated commands.

        Args:
            command: Command string to check

        Returns:
            True if obfuscation detected
        """
        obfuscation_patterns = [
            r"\\x[0-9a-fA-F]{2}",  # Hex encoding
            r"base64\s+-d|base64\s+--decode",  # Base64
            r"echo\s+[A-Za-z0-9+/=]{50,}",  # Long base64 string
            r"eval\s+.*\$",  # Eval with variables
            r"\$\{.*\}",  # Variable substitution
            r"\$\(.*\)",  # Command substitution
        ]

        for pattern in obfuscation_patterns:
            if re.search(pattern, command, re.IGNORECASE):
                return True

        return False

    def get_suspicious_chains(self, events: List[AuditEvent]) -> List[CommandChain]:
        """Get only suspicious command chains.

        Args:
            events: List of audit events

        Returns:
            List of suspicious command chains
        """
        all_chains = self.detect_chains(events)
        return [chain for chain in all_chains if chain.is_suspicious]
