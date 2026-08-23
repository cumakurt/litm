"""Statistical analysis with explicit minimum baseline requirements."""

import logging
from typing import List, Optional, Dict, Set
from dataclasses import dataclass
from collections import defaultdict

from models import AuditEvent, RiskLevel


@dataclass
class UserBaseline:
    """Baseline behavior for a user."""

    user: str
    auid: Optional[int]
    typical_hours: Set[int]  # Hours of day when user is typically active
    common_commands: Dict[str, int]  # Command -> frequency
    common_directories: Dict[str, int]  # Directory -> frequency
    avg_session_duration: float  # Average session duration in seconds
    privilege_escalation_rate: float  # Percentage of commands with privilege escalation
    sample_size: int


@dataclass
class BehavioralAnomaly:
    """Represents a behavioral anomaly."""

    event: AuditEvent
    anomaly_type: str
    description: str
    risk_level: RiskLevel


class StatisticalAnalyzer:
    """Statistical analysis of user behavior."""

    # Business hours (9 AM to 5 PM)
    BUSINESS_HOUR_START = 9
    BUSINESS_HOUR_END = 17
    MIN_BASELINE_EVENTS = 20

    def __init__(
        self,
        business_hours: Optional[tuple[int, int]] = None,
        logger: Optional[logging.Logger] = None,
    ):
        """Initialize statistical analyzer.

        Args:
            business_hours: Tuple of (start_hour, end_hour) for business hours
            logger: Optional logger instance
        """
        if business_hours:
            self.BUSINESS_HOUR_START, self.BUSINESS_HOUR_END = business_hours

        self.logger = logger or logging.getLogger(__name__)
        self.baselines: Dict[Optional[int], UserBaseline] = {}

    def detect_off_hours_activity(self, events: List[AuditEvent]) -> List[AuditEvent]:
        """Detect activity outside normal business hours.

        Args:
            events: List of audit events

        Returns:
            List of events outside business hours
        """
        off_hours_events: List[AuditEvent] = []

        for event in events:
            event_hour = event.timestamp.hour

            if event_hour < self.BUSINESS_HOUR_START or event_hour >= self.BUSINESS_HOUR_END:
                off_hours_events.append(event)

        return off_hours_events

    def build_user_baseline(self, events: List[AuditEvent]) -> Dict[str, UserBaseline]:
        """Build baseline for each user's normal behavior.

        Args:
            events: List of audit events

        Returns:
            Dictionary mapping username to baseline
        """
        baselines: Dict[str, UserBaseline] = {}
        self.baselines.clear()

        # Group events by user
        events_by_user: Dict[Optional[int], List[AuditEvent]] = defaultdict(list)
        for event in events:
            events_by_user[event.auid].append(event)

        for auid, user_events in events_by_user.items():
            if not user_events:
                continue

            user = user_events[0].user or f"uid_{auid}"

            # Calculate typical hours
            hours = [e.timestamp.hour for e in user_events]
            hour_counts: Dict[int, int] = defaultdict(int)
            for hour in hours:
                hour_counts[hour] += 1

            # Get top 8 hours (typical work day)
            typical_hour_counts = sorted(hour_counts.items(), key=lambda x: x[1], reverse=True)[:8]
            typical_hours = {hour for hour, _count in typical_hour_counts}

            # Calculate common commands
            command_counts: Dict[str, int] = defaultdict(int)
            for event in user_events:
                if event.command:
                    base_cmd = self._extract_base_command(event.command)
                    if base_cmd:
                        command_counts[base_cmd] += 1

            # Calculate common directories
            dir_counts: Dict[str, int] = defaultdict(int)
            for event in user_events:
                if event.cwd:
                    # Get parent directory
                    parent = "/".join(event.cwd.split("/")[:3])
                    dir_counts[parent] += 1

            # Calculate average session duration
            sessions = self._detect_sessions(user_events)
            session_durations = []
            for session in sessions:
                if len(session) > 1:
                    duration = (session[-1].timestamp - session[0].timestamp).total_seconds()
                    session_durations.append(duration)

            avg_session_duration = (
                sum(session_durations) / len(session_durations) if session_durations else 0.0
            )

            # Calculate privilege escalation rate
            privilege_escalations = sum(1 for e in user_events if e.is_privilege_escalation)
            privilege_escalation_rate = (
                (privilege_escalations / len(user_events)) * 100 if user_events else 0.0
            )

            baseline = UserBaseline(
                user=user,
                auid=auid,
                typical_hours=typical_hours,
                common_commands=dict(command_counts),
                common_directories=dict(dir_counts),
                avg_session_duration=avg_session_duration,
                privilege_escalation_rate=privilege_escalation_rate,
                sample_size=len(user_events),
            )

            baselines[user] = baseline
            self.baselines[auid] = baseline

        return baselines

    def _extract_base_command(self, command: str) -> Optional[str]:
        """Extract base command from full command string.

        Args:
            command: Full command string

        Returns:
            Base command name or None
        """
        if not command:
            return None

        parts = command.strip().split()
        if parts:
            base = parts[0].split("/")[-1]
            return base.lower()

        return None

    def _detect_sessions(self, events: List[AuditEvent]) -> List[List[AuditEvent]]:
        """Detect sessions from events.

        Args:
            events: List of events for a user

        Returns:
            List of session event lists
        """
        if not events:
            return []

        sorted_events = sorted(events, key=lambda e: e.timestamp)
        sessions: List[List[AuditEvent]] = []
        current_session: List[AuditEvent] = [sorted_events[0]]
        last_time = sorted_events[0].timestamp

        for event in sorted_events[1:]:
            time_diff = (event.timestamp - last_time).total_seconds()

            # Session timeout: 1 hour
            if time_diff > 3600:
                sessions.append(current_session)
                current_session = [event]
            else:
                current_session.append(event)

            last_time = event.timestamp

        if current_session:
            sessions.append(current_session)

        return sessions

    def detect_behavioral_anomalies(self, events: List[AuditEvent]) -> List[BehavioralAnomaly]:
        """Detect deviations from baseline.

        Args:
            events: List of audit events to check

        Returns:
            List of behavioral anomalies
        """
        anomalies: List[BehavioralAnomaly] = []

        # Build baselines if not already built
        if not self.baselines:
            self.build_user_baseline(events)

        for event in events:
            baseline = self.baselines.get(event.auid)

            if not baseline:
                continue

            # A tiny sample is not a defensible behavioral baseline.
            if baseline.sample_size < self.MIN_BASELINE_EVENTS:
                continue

            # Check for off-hours activity
            event_hour = event.timestamp.hour
            if event_hour not in baseline.typical_hours:
                anomalies.append(
                    BehavioralAnomaly(
                        event=event,
                        anomaly_type="off_hours_activity",
                        description=f"Activity outside typical hours (typical: {sorted(baseline.typical_hours)})",
                        risk_level=RiskLevel.MEDIUM,
                    )
                )

            # Check for unusual command
            if event.command:
                base_cmd = self._extract_base_command(event.command)
                if base_cmd and baseline.common_commands.get(base_cmd, 0) == 1:
                    # A singleton within a sufficiently large baseline is rare,
                    # not necessarily malicious.
                    anomalies.append(
                        BehavioralAnomaly(
                            event=event,
                            anomaly_type="unusual_command",
                            description=f"Rare command in baseline: {base_cmd}",
                            risk_level=RiskLevel.LOW,
                        )
                    )

            # Check for unusual directory
            if event.cwd:
                parent = "/".join(event.cwd.split("/")[:3])
                if parent not in baseline.common_directories:
                    anomalies.append(
                        BehavioralAnomaly(
                            event=event,
                            anomaly_type="unusual_directory",
                            description=f"Unusual directory access: {parent}",
                            risk_level=RiskLevel.LOW,
                        )
                    )

            # Check for unusual privilege escalation rate
            if event.is_privilege_escalation:
                # If baseline has low privilege escalation rate, this is anomalous
                if baseline.privilege_escalation_rate < 5.0:
                    anomalies.append(
                        BehavioralAnomaly(
                            event=event,
                            anomaly_type="unusual_privilege_escalation",
                            description=f"Privilege escalation unusual for user (baseline rate: {baseline.privilege_escalation_rate:.1f}%)",
                            risk_level=RiskLevel.MEDIUM,
                        )
                    )

        return anomalies

    def get_statistics(self, events: List[AuditEvent]) -> Dict:
        """Get statistical summary of events.

        Args:
            events: List of audit events

        Returns:
            Dictionary with statistics
        """
        if not events:
            return {}

        total_events = len(events)
        unique_users = len(set(e.user for e in events if e.user))
        privilege_escalations = sum(1 for e in events if e.is_privilege_escalation)
        destructive_actions = sum(1 for e in events if e.is_destructive)
        network_activities = sum(1 for e in events if e.is_network_activity)
        critical_file_accesses = sum(1 for e in events if e.is_critical_file_access)

        timestamps = [event.timestamp for event in events]
        time_span = (max(timestamps) - min(timestamps)).total_seconds() if len(events) > 1 else 0

        return {
            "total_events": total_events,
            "unique_users": unique_users,
            "privilege_escalations": privilege_escalations,
            "destructive_actions": destructive_actions,
            "network_activities": network_activities,
            "critical_file_accesses": critical_file_accesses,
            "time_span_seconds": time_span,
            "events_per_hour": (total_events / (time_span / 3600)) if time_span > 0 else 0,
        }
