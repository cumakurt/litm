"""
Parser for Linux audit.log files.
Handles multi-line records and correlates SYSCALL and EXECVE events.
"""
import logging
import re
from datetime import datetime
from typing import Dict, List, Optional
from collections import defaultdict

from models import AuditEvent, EventType
from exceptions import AuditLogParseError, AuditLogFileError


class AuditLogParser:
    """Parser for audit.log files with multi-line record support.
    
    Includes robustness against log manipulation:
    - Handles missing records (SYSCALL without EXECVE or vice versa)
    - Detects timestamp anomalies
    - Validates record integrity
    - Handles incomplete records gracefully
    """
    
    # Pattern to match audit message ID: msg=audit(1234567890.123:456)
    MSG_PATTERN = re.compile(r'msg=audit\(([0-9]+\.?[0-9]*):(\d+)\)')
    
    # Pattern to match timestamp at start of line
    TIMESTAMP_PATTERN = re.compile(r'^type=(\w+).*msg=audit\(([0-9]+\.?[0-9]*):(\d+)\)')
    
    def __init__(self, warn_on_anomalies: bool = True, logger: Optional[logging.Logger] = None):
        """Initialize parser.
        
        Args:
            warn_on_anomalies: If True, log warnings for detected anomalies
            logger: Optional logger instance
        """
        self.records: Dict[str, Dict[str, str]] = defaultdict(dict)
        self.current_record_id: Optional[str] = None
        self.current_record_lines: List[str] = []
        self.warn_on_anomalies = warn_on_anomalies
        self.anomalies: List[str] = []
        self.missing_correlations: int = 0
        self.incomplete_records: int = 0
        self.logger = logger or logging.getLogger(__name__)
    
    def parse_file(self, filepath: str) -> List[AuditEvent]:
        """
        Parse audit.log file and return normalized events.
        
        Args:
            filepath: Path to audit.log file
            
        Returns:
            List of normalized AuditEvent objects
        """
        self.records.clear()
        self.anomalies.clear()
        self.missing_correlations = 0
        self.incomplete_records = 0
        
        try:
            with open(filepath, 'r', encoding='utf-8', errors='replace') as f:
                for line_num, line in enumerate(f, 1):
                    try:
                        self._process_line(line.rstrip('\n'))
                    except (ValueError, AttributeError, KeyError, TypeError) as e:
                        error_msg = f"Line {line_num}: Parse error - {e}"
                        self.anomalies.append(error_msg)
                        self.logger.warning(error_msg)
                    except Exception as e:
                        error_msg = f"Line {line_num}: Unexpected error - {e}"
                        self.anomalies.append(error_msg)
                        self.logger.error(error_msg, exc_info=True)
        except (FileNotFoundError, PermissionError) as e:
            raise AuditLogFileError(f"Failed to read audit log file: {e}") from e
        except IOError as e:
            raise AuditLogParseError(f"Failed to read audit log file: {e}") from e
        
        # Save last record if exists
        if self.current_record_id and self.current_record_lines:
            self._save_record()
        
        # Correlate SYSCALL and EXECVE records
        events = self._correlate_and_normalize()
        
        # Report anomalies if requested
        if self.warn_on_anomalies and self.anomalies:
            self.logger.warning(f"{len(self.anomalies)} anomalies detected during parsing")
        
        if self.missing_correlations > 0:
            if self.warn_on_anomalies:
                self.logger.warning(
                    f"{self.missing_correlations} records with missing correlations "
                    "(possible log manipulation)"
                )
        
        return events
    
    def _process_line(self, line: str) -> None:
        """Process a single line from audit.log."""
        # Check if this is a new record (starts with type=)
        if line.startswith('type='):
            # Save previous record if exists
            if self.current_record_id and self.current_record_lines:
                self._save_record()
            
            # Extract record ID
            match = self.MSG_PATTERN.search(line)
            if match:
                timestamp, record_id = match.groups()
                self.current_record_id = f"{timestamp}:{record_id}"
                self.current_record_lines = [line]
            else:
                self.current_record_id = None
                self.current_record_lines = []
        elif self.current_record_id:
            # Continuation line (multi-line record)
            self.current_record_lines.append(line)
    
    def _save_record(self) -> None:
        """Save current record to records dictionary."""
        if not self.current_record_id:
            return
        
        full_record = ' '.join(self.current_record_lines)
        record_type = self._extract_field(full_record, 'type')
        
        if record_type:
            key = f"{record_type}:{self.current_record_id}"
            self.records[self.current_record_id][record_type] = full_record
    
    def _extract_field(self, record: str, field_name: str) -> Optional[str]:
        """Extract field value from audit record.
        
        Handles:
        - Quoted and unquoted values
        - Escaped characters
        - Missing fields gracefully
        """
        # Pattern: field_name="value" or field_name=value
        # Handle both quoted and unquoted values, including spaces
        pattern = re.compile(rf'{re.escape(field_name)}=("(?:[^"\\]|\\.)*"|[^\s]+)')
        match = pattern.search(record)
        if match:
            value = match.group(1)
            # Remove quotes if present
            if value.startswith('"') and value.endswith('"'):
                value = value[1:-1]
                # Handle escaped quotes
                value = value.replace('\\"', '"').replace('\\\\', '\\')
            return value
        return None
    
    def _extract_timestamp(self, record: str) -> Optional[datetime]:
        """Extract timestamp from audit record."""
        match = self.MSG_PATTERN.search(record)
        if match:
            timestamp_str = match.group(1)
            try:
                timestamp_float = float(timestamp_str)
                return datetime.fromtimestamp(timestamp_float)
            except (ValueError, OSError):
                pass
        return None
    
    def _correlate_and_normalize(self) -> List[AuditEvent]:
        """
        Correlate SYSCALL and EXECVE records by msg=audit ID.
        Returns normalized AuditEvent objects.
        
        Handles missing correlations gracefully (robust against log manipulation).
        """
        events: List[AuditEvent] = []
        
        for record_id, record_dict in self.records.items():
            # We need both SYSCALL and EXECVE for a complete event
            syscall_record = record_dict.get('SYSCALL')
            execve_record = record_dict.get('EXECVE')
            
            # Detect missing correlations (possible log manipulation)
            if (syscall_record and not execve_record) or (execve_record and not syscall_record):
                self.missing_correlations += 1
                anomaly_msg = (
                    f"Record {record_id}: Missing correlation - "
                    f"SYSCALL={'present' if syscall_record else 'missing'}, "
                    f"EXECVE={'present' if execve_record else 'missing'}"
                )
                if self.warn_on_anomalies:
                    self.anomalies.append(anomaly_msg)
                    self.logger.debug(anomaly_msg)
            
            # Also handle standalone records
            if not syscall_record and not execve_record:
                # Try to find any record type
                for record_type, record in record_dict.items():
                    if record_type in ('USER_LOGIN', 'USER_LOGOUT', 'USER_AUTH', 'LOGIN', 'LOGOUT'):
                        event = self._parse_auth_record(record, record_id)
                        if event:
                            events.append(event)
                continue
            
            # Correlate SYSCALL and EXECVE (even if one is missing)
            event = self._correlate_records(syscall_record, execve_record, record_id)
            if event:
                events.append(event)
            else:
                self.incomplete_records += 1
        
        return events
    
    def _correlate_records(
        self,
        syscall_record: Optional[str],
        execve_record: Optional[str],
        record_id: str
    ) -> Optional[AuditEvent]:
        """Correlate SYSCALL and EXECVE records into a single event.
        
        Robust against missing records - can create partial events if needed.
        """
        # Extract common fields
        timestamp = None
        auid = None
        uid = None
        user = None
        exe = None
        command = None
        cwd = None
        tty = None
        pid = None
        syscall = None
        
        # Parse SYSCALL record
        if syscall_record:
            timestamp = self._extract_timestamp(syscall_record)
            auid = self._parse_int_field(syscall_record, 'auid')
            uid = self._parse_int_field(syscall_record, 'uid')
            pid = self._parse_int_field(syscall_record, 'pid')
            syscall = self._extract_field(syscall_record, 'syscall')
            tty = self._extract_field(syscall_record, 'tty')
            cwd = self._extract_field(syscall_record, 'cwd')
            exe = self._extract_field(syscall_record, 'exe')
            
            # Validate timestamp (detect manipulation)
            if timestamp:
                # Check for future timestamps (likely manipulation)
                now = datetime.now()
                if timestamp > now:
                    anomaly_msg = (
                        f"Record {record_id}: Future timestamp detected "
                        f"({timestamp} > {now}) - possible log manipulation"
                    )
                    if self.warn_on_anomalies:
                        self.anomalies.append(anomaly_msg)
                        self.logger.warning(anomaly_msg)
        
        # Parse EXECVE record
        if execve_record:
            execve_timestamp = self._extract_timestamp(execve_record)
            
            # Validate timestamp consistency
            if timestamp and execve_timestamp:
                time_diff = abs((timestamp - execve_timestamp).total_seconds())
                if time_diff > 1.0:  # More than 1 second difference
                    anomaly_msg = (
                        f"Record {record_id}: Timestamp mismatch between SYSCALL and EXECVE "
                        f"({time_diff:.2f}s difference) - possible log manipulation"
                    )
                    if self.warn_on_anomalies:
                        self.anomalies.append(anomaly_msg)
                        self.logger.warning(anomaly_msg)
            
            if not timestamp:
                timestamp = execve_timestamp
            
            # Extract command arguments
            command_parts = []
            arg_idx = 0
            while True:
                arg = self._extract_field(execve_record, f'a{arg_idx}')
                if arg is None:
                    break
                command_parts.append(arg)
                arg_idx += 1
            
            if command_parts:
                command = ' '.join(command_parts)
        
        # Validate record integrity
        if not timestamp:
            # Cannot create event without timestamp
            error_msg = f"Record {record_id}: Missing timestamp - cannot create event"
            if self.warn_on_anomalies:
                self.anomalies.append(error_msg)
                self.logger.warning(error_msg)
            return None
        
        # Determine event type
        event_type = self._determine_event_type(syscall, command, exe)
        
        # Extract network information
        src_ip = None
        dst_ip = None
        dst_port = None
        protocol = None
        
        if command:
            # Try to extract IP addresses and ports from command
            import re
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            ips = re.findall(ip_pattern, command)
            if ips:
                dst_ip = ips[0]  # First IP found
            
            # Extract port (common patterns: :8080, -p 8080, --port 8080)
            port_patterns = [
                r':(\d{1,5})\b',
                r'-p\s+(\d{1,5})',
                r'--port\s+(\d{1,5})',
            ]
            for pattern in port_patterns:
                port_match = re.search(pattern, command)
                if port_match:
                    try:
                        dst_port = int(port_match.group(1))
                        break
                    except ValueError:
                        pass
        
        # Extract file access information
        accessed_file = None
        file_operation = None
        
        if command:
            # Check for file operations in command
            file_patterns = [
                (r'(cat|less|more|head|tail|grep)\s+([^\s]+)', 'read'),
                (r'(>|>>)\s+([^\s]+)', 'write'),
                (r'rm\s+([^\s]+)', 'delete'),
                (r'(cp|mv)\s+([^\s]+)', 'modify'),
            ]
            for pattern, operation in file_patterns:
                match = re.search(pattern, command)
                if match:
                    file_operation = operation
                    accessed_file = match.group(2) if len(match.groups()) > 1 else match.group(1)
                    break
        
        # Get username if available (from uid)
        if uid is not None:
            # Try to resolve UID to username
            from utils import UserResolver
            username = UserResolver.resolve(uid)
            user = username if username else f"uid_{uid}"
        
        # Create normalized event (even if incomplete)
        try:
            event = AuditEvent(
                timestamp=timestamp,
                auid=auid,
                uid=uid,
                user=user,
                exe=exe,
                command=command,
                cwd=cwd,
                tty=tty,
                pid=pid,
                event_type=event_type,
                syscall=syscall,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                protocol=protocol,
                accessed_file=accessed_file,
                file_operation=file_operation
            )
            
            # Mark incomplete events
            if not syscall_record or not execve_record:
                # Add note to human_summary about incomplete record
                if event.human_summary:
                    event.human_summary += " [INCOMPLETE RECORD - possible log manipulation]"
            
            return event
        except Exception as e:
            # Log error but continue processing
            error_msg = f"Record {record_id}: Failed to create event - {e}"
            if self.warn_on_anomalies:
                self.anomalies.append(error_msg)
                self.logger.error(error_msg, exc_info=True)
        
        return None
    
    def _parse_auth_record(self, record: str, record_id: str) -> Optional[AuditEvent]:
        """Parse authentication-related records (login/logout)."""
        timestamp = self._extract_timestamp(record)
        if not timestamp:
            return None
        
        record_type = self._extract_field(record, 'type')
        auid = self._parse_int_field(record, 'auid')
        uid = self._parse_int_field(record, 'auid')  # For login, auid == uid initially
        
        # Try to resolve username
        user = self._extract_field(record, 'acct')
        if not user and auid is not None:
            from utils import UserResolver
            username = UserResolver.resolve(auid)
            user = username if username else f"uid_{auid}"
        
        tty = self._extract_field(record, 'tty')
        
        event_type = EventType.UNKNOWN
        if 'LOGIN' in record_type:
            event_type = EventType.LOGIN
        elif 'LOGOUT' in record_type:
            event_type = EventType.LOGOUT
        
        try:
            return AuditEvent(
                timestamp=timestamp,
                auid=auid,
                uid=uid,
                user=user,
                event_type=event_type,
                tty=tty
            )
        except Exception:
            return None
    
    def _parse_int_field(self, record: str, field_name: str) -> Optional[int]:
        """Parse integer field from record."""
        value = self._extract_field(record, field_name)
        if value:
            try:
                # Handle special values like "unset" or "-1"
                if value in ('unset', '-1', '4294967295'):
                    return None
                return int(value)
            except ValueError:
                pass
        return None
    
    def _determine_event_type(
        self,
        syscall: Optional[str],
        command: Optional[str],
        exe: Optional[str]
    ) -> EventType:
        """Determine event type from syscall, command, and executable."""
        if not command:
            return EventType.UNKNOWN
        
        command_lower = command.lower()
        
        # Check for sudo
        if 'sudo' in command_lower or (exe and 'sudo' in exe.lower()):
            return EventType.SUDO
        
        # Check for su
        if command_lower.startswith('su ') or command_lower == 'su' or (exe and 'su' in exe.lower()):
            return EventType.SU
        
        # Check for network activity
        network_commands = ['curl', 'wget', 'nc', 'netcat', 'ssh', 'scp', 'rsync', 'telnet', 'ftp', 'sftp']
        if any(cmd in command_lower for cmd in network_commands):
            return EventType.NETWORK
        
        # Check for file access operations
        file_operations = ['cat', 'less', 'more', 'head', 'tail', 'grep', 'read', 'write', '>', '>>']
        if any(op in command_lower for op in file_operations):
            return EventType.FILE_ACCESS
        
        # Default to exec
        return EventType.EXEC
