"""
Custom exceptions for Linux Incident Time Machine.
"""


class AuditLogError(Exception):
    """Base exception for audit log processing."""
    pass


class AuditLogParseError(AuditLogError):
    """Raised when parsing fails."""
    pass


class AuditLogFileError(AuditLogError):
    """Raised when file operations fail."""
    pass
