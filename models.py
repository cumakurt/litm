"""
Pydantic models for Linux audit events.
"""
from datetime import datetime
from enum import Enum
from typing import Optional, ClassVar, List
from pydantic import BaseModel, Field, model_validator, ConfigDict


class RiskLevel(str, Enum):
    """Risk level enumeration."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EventType(str, Enum):
    """Event type enumeration."""
    LOGIN = "login"
    EXEC = "exec"
    SUDO = "sudo"
    SU = "su"
    LOGOUT = "logout"
    NETWORK = "network"
    FILE_ACCESS = "file_access"
    UNKNOWN = "unknown"


class AuditEvent(BaseModel):
    """Normalized audit event model."""
    timestamp: datetime
    auid: Optional[int] = None
    uid: Optional[int] = None
    user: Optional[str] = None
    exe: Optional[str] = None
    command: Optional[str] = None
    cwd: Optional[str] = None
    tty: Optional[str] = None
    pid: Optional[int] = None
    event_type: EventType = EventType.UNKNOWN
    syscall: Optional[str] = None
    
    # Network activity fields
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None  # tcp, udp, etc.
    
    # File access fields
    accessed_file: Optional[str] = None
    file_operation: Optional[str] = None  # read, write, delete, etc.
    
    # Derived fields (computed after initialization)
    is_privilege_escalation: bool = False
    is_destructive: bool = False
    is_network_activity: bool = False
    is_critical_file_access: bool = False
    risk_level: RiskLevel = RiskLevel.LOW
    human_summary: str = ""
    
    # Critical file/directory paths
    CRITICAL_PATHS: ClassVar[List[str]] = [
        '/etc/passwd', '/etc/shadow', '/etc/sudoers',
        '/root/.ssh/', '/etc/ssh/', '/var/log/',
        '/etc/crontab', '/etc/systemd/', '/etc/hosts',
        '/etc/resolv.conf', '/etc/network/', '/etc/fstab',
        '/boot/', '/proc/', '/sys/', '/dev/'
    ]
    
    @model_validator(mode='after')
    def compute_derived_fields(self):
        """Compute derived fields after model initialization."""
        # Compute privilege escalation
        if self.auid is not None and self.uid is not None:
            self.is_privilege_escalation = self.auid != self.uid
        
        # Compute destructive command detection
        if self.command:
            destructive_patterns = [
                'rm -rf',
                'rm -r',
                'chmod 777',
                'chmod 000',
                'mv /etc',
                'mv /usr',
                'mv /bin',
                'mv /sbin',
                'dd if=/dev/zero',
                'mkfs',
                'fdisk',
                '> /etc',
                '> /usr',
                '> /bin',
            ]
            
            command_lower = self.command.lower()
            self.is_destructive = any(pattern in command_lower for pattern in destructive_patterns)
        
        # Compute network activity detection
        if self.command:
            network_patterns = [
                'curl', 'wget', 'nc ', 'netcat', 'nmap', 'ssh ', 'scp ',
                'rsync', 'telnet', 'ftp', 'sftp', 'nc -l', 'nc -p',
                'python -m http.server', 'python -m SimpleHTTPServer'
            ]
            command_lower = self.command.lower()
            self.is_network_activity = any(pattern in command_lower for pattern in network_patterns)
        
        # Compute critical file access detection
        if self.accessed_file:
            self.is_critical_file_access = any(
                critical_path in self.accessed_file for critical_path in self.CRITICAL_PATHS
            )
        elif self.command:
            # Check if command accesses critical files
            command_lower = self.command.lower()
            self.is_critical_file_access = any(
                critical_path in command_lower for critical_path in self.CRITICAL_PATHS
            )
        
        # Compute risk level
        if self.is_destructive:
            self.risk_level = RiskLevel.HIGH
        elif self.is_critical_file_access and self.is_privilege_escalation:
            self.risk_level = RiskLevel.HIGH
        elif self.is_privilege_escalation and self.event_type in (EventType.SUDO, EventType.SU):
            self.risk_level = RiskLevel.HIGH
        elif self.event_type == EventType.SUDO and self.command and any(
            cmd in self.command.lower() for cmd in ['rm', 'chmod', 'mv', 'dd']
        ):
            self.risk_level = RiskLevel.HIGH
        elif self.is_critical_file_access:
            self.risk_level = RiskLevel.MEDIUM
        elif self.is_network_activity and self.dst_ip:
            # Network activity with specific destination IP
            self.risk_level = RiskLevel.MEDIUM
        elif self.is_privilege_escalation:
            self.risk_level = RiskLevel.MEDIUM
        elif self.event_type in (EventType.SUDO, EventType.SU):
            self.risk_level = RiskLevel.MEDIUM
        elif self.command and any(
            cmd in self.command.lower() for cmd in ['curl', 'wget', 'nc ', 'netcat', 'python -c', 'perl -e']
        ):
            self.risk_level = RiskLevel.MEDIUM
        elif self.is_network_activity:
            self.risk_level = RiskLevel.MEDIUM
        else:
            self.risk_level = RiskLevel.LOW
        
        # Generate human-readable summary
        user = self.user or 'unknown user'
        command = self.command or ''
        
        if self.event_type == EventType.LOGIN:
            tty = self.tty or 'unknown terminal'
            self.human_summary = f"{user} logged in via {tty}"
        elif self.event_type == EventType.SUDO:
            if command:
                self.human_summary = f"{user} used sudo to execute: {command}"
            else:
                self.human_summary = f"{user} used sudo to escalate privileges"
        elif self.event_type == EventType.SU:
            if command:
                self.human_summary = f"{user} used su to execute: {command}"
            else:
                self.human_summary = f"{user} used su to switch user"
        elif self.event_type == EventType.EXEC:
            if self.is_destructive:
                self.human_summary = f"{user} executed destructive command: {command}"
            elif self.is_privilege_escalation:
                self.human_summary = f"{user} executed command with elevated privileges: {command}"
            elif command:
                self.human_summary = f"{user} executed: {command}"
            else:
                self.human_summary = f"{user} executed a command"
        elif self.event_type == EventType.LOGOUT:
            self.human_summary = f"{user} logged out"
        elif self.event_type == EventType.NETWORK:
            if self.dst_ip and self.dst_port:
                self.human_summary = f"{user} established network connection to {self.dst_ip}:{self.dst_port}"
            elif self.dst_ip:
                self.human_summary = f"{user} established network connection to {self.dst_ip}"
            elif self.command:
                self.human_summary = f"{user} executed network command: {command}"
            else:
                self.human_summary = f"{user} performed network activity"
        elif self.event_type == EventType.FILE_ACCESS:
            if self.accessed_file:
                op = self.file_operation or "accessed"
                self.human_summary = f"{user} {op} file: {self.accessed_file}"
            else:
                self.human_summary = f"{user} accessed a file"
        else:
            self.human_summary = f"{user} performed an action"
        
        return self
    
    model_config = ConfigDict(use_enum_values=True)
