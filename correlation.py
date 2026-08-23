"""Bounded temporal correlation without unsupported causal claims."""

from __future__ import annotations

import logging
import re
from collections import Counter, defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from models import AuditEvent, EventType, RiskLevel, command_tokens, executable_basename


@dataclass
class Correlation:
    """Events sharing an explicit signal inside a bounded time window."""

    events: list[AuditEvent]
    correlation_type: str
    description: str
    risk_level: RiskLevel
    timestamp: datetime
    users_involved: set[str]
    auids_involved: set[int | None]
    confidence: str = "low"


@dataclass
class LateralMovement:
    """Low-confidence remote-access candidate retained for API compatibility."""

    source_user: str | None
    target_user: str | None
    source_auid: int | None
    target_auid: int | None
    events: list[AuditEvent]
    timestamp: datetime
    risk_level: RiskLevel
    confidence: str = "low"


class CorrelationEngine:
    """Correlate shared signals in O(n log n) time plus bounded windows."""

    CORRELATION_TIME_WINDOW = 300
    SUSPICIOUS_COMMANDS = frozenset(
        {
            "bash",
            "chmod",
            "chown",
            "curl",
            "nc",
            "netcat",
            "ncat",
            "perl",
            "python",
            "rm",
            "scp",
            "sh",
            "ssh",
            "wget",
        }
    )

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self.logger = logger or logging.getLogger(__name__)

    def detect_coordinated_activity(self, events: list[AuditEvent]) -> list[Correlation]:
        """Return temporal patterns; timing alone is never described as coordination proof."""

        correlations: list[Correlation] = []
        correlations.extend(
            self._correlate_signal(
                [event for event in events if event.is_privilege_escalation],
                correlation_type="temporal_elevation_pattern",
                description="Multiple authenticated actors used elevated execution",
            )
        )
        correlations.extend(
            self._correlate_signal(
                [event for event in events if event.is_destructive],
                correlation_type="temporal_destructive_pattern",
                description="Multiple authenticated actors performed destructive actions",
            )
        )

        command_groups: dict[str, list[AuditEvent]] = defaultdict(list)
        for event in events:
            base = executable_basename(event.exe, command_tokens(event.command, event.argv))
            if base in self.SUSPICIOUS_COMMANDS:
                command_groups[base].append(event)
        for base in sorted(command_groups):
            correlations.extend(
                self._correlate_signal(
                    command_groups[base],
                    correlation_type="temporal_command_pattern",
                    description=f"Multiple authenticated actors executed '{base}'",
                )
            )

        correlations.sort(
            key=lambda item: (
                item.timestamp,
                item.correlation_type,
                sorted(item.auids_involved, key=lambda value: -1 if value is None else value),
            )
        )
        return correlations

    def _correlate_signal(
        self,
        events: list[AuditEvent],
        *,
        correlation_type: str,
        description: str,
    ) -> list[Correlation]:
        """Find disjoint cross-actor windows using a deque and actor counter."""

        ordered = sorted(events, key=lambda event: event.timestamp)
        window: deque[AuditEvent] = deque()
        actor_counts: Counter[str] = Counter()
        results: list[Correlation] = []

        for event in ordered:
            actor = self._actor_key(event)
            while (
                window
                and (event.timestamp - window[0].timestamp).total_seconds()
                > self.CORRELATION_TIME_WINDOW
            ):
                removed = window.popleft()
                removed_actor = self._actor_key(removed)
                if removed_actor:
                    actor_counts[removed_actor] -= 1
                    if actor_counts[removed_actor] == 0:
                        del actor_counts[removed_actor]
            window.append(event)
            if actor:
                actor_counts[actor] += 1

            if len(actor_counts) < 2:
                continue
            correlated_events = list(window)
            users = {candidate.user for candidate in correlated_events if candidate.user}
            risk = self._highest_risk(candidate.risk_level for candidate in correlated_events)
            results.append(
                Correlation(
                    events=correlated_events,
                    correlation_type=correlation_type,
                    description=(
                        f"{description} within {self.CORRELATION_TIME_WINDOW}s; "
                        "this is temporal correlation, not proof of coordination"
                    ),
                    risk_level=risk,
                    timestamp=correlated_events[0].timestamp,
                    users_involved=users,
                    auids_involved={candidate.auid for candidate in correlated_events},
                )
            )
            window.clear()
            actor_counts.clear()
        return results

    @staticmethod
    def _actor_key(event: AuditEvent) -> str | None:
        if event.auid is not None:
            return f"auid:{event.auid}"
        return f"user:{event.user}" if event.user else None

    @staticmethod
    def _highest_risk(levels: Iterable[RiskLevel]) -> RiskLevel:
        rank = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}
        return max(levels, key=rank.__getitem__)

    def detect_lateral_movement(self, events: list[AuditEvent]) -> list[LateralMovement]:
        """Return low-confidence SSH remote-access candidates, never confirmed movement."""

        movements: list[LateralMovement] = []
        for event in sorted(events, key=lambda candidate: candidate.timestamp):
            if event.event_type != EventType.NETWORK or not event.command:
                continue
            tokens = command_tokens(event.command, event.argv)
            if executable_basename(event.exe, tokens) != "ssh":
                continue
            target_user = self._extract_ssh_target(tokens)
            movements.append(
                LateralMovement(
                    source_user=event.user,
                    target_user=target_user,
                    source_auid=event.auid,
                    target_auid=None,
                    events=[event],
                    timestamp=event.timestamp,
                    risk_level=RiskLevel.LOW,
                )
            )
        return movements

    @staticmethod
    def _extract_ssh_target(tokens: list[str]) -> str | None:
        for token in tokens[1:]:
            match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_.-]*)@[^@]+", token)
            if match:
                return match.group(1)
        return None

    def correlate_by_ip(self, events: list[AuditEvent]) -> list[Correlation]:
        """Correlate shared IP observations only inside the configured time window."""

        groups: dict[str, list[AuditEvent]] = defaultdict(list)
        for event in events:
            for address in dict.fromkeys((event.src_ip, event.dst_ip)):
                if address:
                    groups[address].append(event)

        correlations: list[Correlation] = []
        for address in sorted(groups):
            correlations.extend(
                self._correlate_signal(
                    groups[address],
                    correlation_type="temporal_shared_ip",
                    description=f"Multiple authenticated actors referenced IP {address}",
                )
            )
        return correlations
