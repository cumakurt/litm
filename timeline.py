"""
Timeline service for generating human-readable event timelines.
Groups events by auid, detects sessions, and identifies privilege escalations.
"""
import logging
from datetime import datetime
from typing import Dict, List, Optional
from collections import defaultdict

from models import AuditEvent, EventType, RiskLevel


class TimelineEvent:
    """Timeline event with human-readable description."""
    
    def __init__(
        self,
        timestamp: datetime,
        description: str,
        risk_level: RiskLevel,
        auid: Optional[int] = None,
        user: Optional[str] = None,
        event: Optional[AuditEvent] = None
    ):
        """Initialize timeline event."""
        self.timestamp = timestamp
        self.description = description
        self.risk_level = risk_level
        self.auid = auid
        self.user = user
        self.event = event
    
    def __repr__(self) -> str:
        """String representation.
        
        Returns:
            String representation of the timeline event
        """
        return f"TimelineEvent(timestamp={self.timestamp}, description={self.description}, risk_level={self.risk_level})"


class TimelineService:
    """Service for generating event timelines from audit events."""
    
    def __init__(self, session_timeout_seconds: int = 3600, logger: Optional[logging.Logger] = None):
        """Initialize timeline service.
        
        Args:
            session_timeout_seconds: Session timeout in seconds
            logger: Optional logger instance
        """
        self.session_timeout_seconds = session_timeout_seconds
        self.logger = logger or logging.getLogger(__name__)
    
    def generate_timeline(
        self,
        events: List[AuditEvent],
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        user_filter: Optional[str] = None
    ) -> List[TimelineEvent]:
        """
        Generate human-readable timeline from audit events.
        
        Args:
            events: List of audit events
            start_time: Filter events after this time
            end_time: Filter events before this time
            user_filter: Filter by username (partial match)
            
        Returns:
            List of timeline events sorted by timestamp
        """
        # Filter events
        filtered_events = self._filter_events(events, start_time, end_time, user_filter)
        
        # Group by auid
        events_by_auid = self._group_by_auid(filtered_events)
        
        # Generate timeline for each auid group
        timeline_events: List[TimelineEvent] = []
        
        for auid, auid_events in events_by_auid.items():
            # Sort by timestamp
            auid_events.sort(key=lambda e: e.timestamp)
            
            # Detect sessions
            sessions = self._detect_sessions(auid_events)
            
            # Generate timeline events for each session
            for session in sessions:
                session_timeline = self._process_session(session, auid)
                timeline_events.extend(session_timeline)
        
        # Sort all timeline events by timestamp
        timeline_events.sort(key=lambda e: e.timestamp)
        
        return timeline_events
    
    def _filter_events(
        self,
        events: List[AuditEvent],
        start_time: Optional[datetime],
        end_time: Optional[datetime],
        user_filter: Optional[str]
    ) -> List[AuditEvent]:
        """Filter events by time range and user.
        
        Args:
            events: List of events to filter
            start_time: Filter events after this time
            end_time: Filter events before this time
            user_filter: Filter by username (partial match)
            
        Returns:
            Filtered list of events
        """
        filtered = events
        
        if start_time:
            filtered = [e for e in filtered if e.timestamp >= start_time]
        
        if end_time:
            filtered = [e for e in filtered if e.timestamp <= end_time]
        
        if user_filter:
            user_filter_lower = user_filter.lower()
            filtered = [
                e for e in filtered
                if e.user and user_filter_lower in e.user.lower()
            ]
        
        return filtered
    
    def _group_by_auid(self, events: List[AuditEvent]) -> Dict[Optional[int], List[AuditEvent]]:
        """Group events by auid (authenticated user ID).
        
        Args:
            events: List of events to group
            
        Returns:
            Dictionary mapping auid to list of events
        """
        grouped: Dict[Optional[int], List[AuditEvent]] = defaultdict(list)
        
        for event in events:
            grouped[event.auid].append(event)
        
        return grouped
    
    def _detect_sessions(self, events: List[AuditEvent]) -> List[List[AuditEvent]]:
        """Detect sessions from events.
        
        A session starts with a login and ends with logout or timeout.
        
        Args:
            events: List of events to analyze
            
        Returns:
            List of session event lists
        """
        if not events:
            return []
        
        sessions: List[List[AuditEvent]] = []
        current_session: List[AuditEvent] = []
        last_event_time: Optional[datetime] = None
        
        for event in events:
            # Check for session timeout
            if last_event_time and current_session:
                time_diff = (event.timestamp - last_event_time).total_seconds()
                if time_diff > self.session_timeout_seconds:
                    # Session timeout, start new session
                    if current_session:
                        sessions.append(current_session)
                    current_session = []
            
            # Check for login event
            if event.event_type == EventType.LOGIN:
                # End previous session if exists
                if current_session:
                    sessions.append(current_session)
                current_session = [event]
            elif event.event_type == EventType.LOGOUT:
                # End current session
                current_session.append(event)
                sessions.append(current_session)
                current_session = []
            else:
                # Add to current session
                if not current_session:
                    # No login event, but we have activity - implicit session start
                    current_session = []
                current_session.append(event)
            
            last_event_time = event.timestamp
        
        # Add remaining session
        if current_session:
            sessions.append(current_session)
        
        return sessions
    
    def _process_session(
        self,
        session_events: List[AuditEvent],
        auid: Optional[int]
    ) -> List[TimelineEvent]:
        """Process a session and generate timeline events."""
        timeline: List[TimelineEvent] = []
        current_uid: Optional[int] = None
        
        for event in session_events:
            # Track UID changes (privilege escalation)
            if event.uid != current_uid and current_uid is not None:
                if event.uid != auid:
                    # Privilege escalation detected
                    escalation_event = TimelineEvent(
                        timestamp=event.timestamp,
                        description=f"Privilege escalation detected: UID changed from {current_uid} to {event.uid}",
                        risk_level=RiskLevel.MEDIUM,
                        auid=auid,
                        user=event.user,
                        event=event
                    )
                    timeline.append(escalation_event)
            
            current_uid = event.uid
            
            # Generate timeline event from audit event
            timeline_event = self._create_timeline_event(event, auid)
            if timeline_event:
                timeline.append(timeline_event)
        
        return timeline
    
    def _create_timeline_event(
        self,
        event: AuditEvent,
        auid: Optional[int]
    ) -> Optional[TimelineEvent]:
        """Create a timeline event from an audit event."""
        # Use human_summary from the event model
        description = event.human_summary
        
        # Enhance description with context
        if event.is_privilege_escalation and event.event_type == EventType.EXEC:
            description = f"{description} [PRIVILEGE ESCALATION: auid={auid}, uid={event.uid}]"
        
        if event.is_destructive:
            description = f"{description} [DESTRUCTIVE ACTION]"
        
        # Add sudo/su context
        if event.event_type == EventType.SUDO:
            description = f"{event.user or 'Unknown'} used sudo: {event.command or 'privilege escalation'}"
        
        if event.event_type == EventType.SU:
            description = f"{event.user or 'Unknown'} used su: {event.command or 'user switch'}"
        
        return TimelineEvent(
            timestamp=event.timestamp,
            description=description,
            risk_level=event.risk_level,
            auid=auid,
            user=event.user,
            event=event
        )
    
    def detect_anomalies(self, timeline_events: List[TimelineEvent]) -> List[TimelineEvent]:
        """
        Detect anomalous patterns in timeline.
        Returns events that might indicate suspicious activity.
        """
        anomalies: List[TimelineEvent] = []
        
        # Group by auid for pattern analysis
        events_by_auid: Dict[Optional[int], List[TimelineEvent]] = defaultdict(list)
        for event in timeline_events:
            events_by_auid[event.auid].append(event)
        
        for auid, events in events_by_auid.items():
            # Check for rapid privilege escalations
            privilege_escalations = [
                e for e in events
                if e.event and e.event.is_privilege_escalation
            ]
            
            if len(privilege_escalations) > 3:
                # Multiple privilege escalations in short time
                anomalies.extend(privilege_escalations)
            
            # Check for destructive actions
            destructive_actions = [
                e for e in events
                if e.event and e.event.is_destructive
            ]
            
            if destructive_actions:
                anomalies.extend(destructive_actions)
            
            # Check for suspicious command patterns
            for event in events:
                if event.event and event.event.command:
                    cmd = event.event.command.lower()
                    suspicious_patterns = [
                        'curl | sh',
                        'wget | sh',
                        'python -c',
                        'perl -e',
                        'base64 -d',
                        'eval',
                    ]
                    
                    if any(pattern in cmd for pattern in suspicious_patterns):
                        anomalies.append(event)
        
        return anomalies
