"""
Configuration management for Linux Incident Time Machine.
"""

import logging
import os
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class Config:
    """Application configuration."""

    default_audit_log: Path = Path("/var/log/audit/audit.log")
    session_timeout_seconds: int = 3600
    max_file_size_mb: int = 1000
    enable_anomaly_detection: bool = True
    log_level: str = "INFO"
    output_format: str = "human"
    warn_on_anomalies: bool = True

    @classmethod
    def from_env(cls) -> "Config":
        """Load configuration from environment variables.

        Handles invalid environment variable values gracefully
        by falling back to defaults and logging warnings.
        """
        # Parse session_timeout with error handling
        try:
            session_timeout = int(os.getenv("SESSION_TIMEOUT", "3600"))
            if session_timeout <= 0:
                raise ValueError("Session timeout must be positive")
        except (ValueError, TypeError) as e:
            session_timeout = 3600
            logger.warning(
                f"Invalid SESSION_TIMEOUT value, using default: {session_timeout}. Error: {e}"
            )

        # Parse max_file_size_mb with error handling
        try:
            max_file_size = int(os.getenv("MAX_FILE_SIZE_MB", "1000"))
            if max_file_size <= 0:
                raise ValueError("Max file size must be positive")
        except (ValueError, TypeError) as e:
            max_file_size = 1000
            logger.warning(
                f"Invalid MAX_FILE_SIZE_MB value, using default: {max_file_size}. Error: {e}"
            )

        enable_anomaly_detection = cls._parse_boolean("ENABLE_ANOMALY_DETECTION", True)
        warn_on_anomalies = cls._parse_boolean("WARN_ON_ANOMALIES", True)

        # Validate log_level
        valid_log_levels = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
        log_level = os.getenv("LOG_LEVEL", "INFO").upper()
        if log_level not in valid_log_levels:
            logger.warning(f"Invalid LOG_LEVEL '{log_level}', using default: INFO")
            log_level = "INFO"

        # Validate output_format
        valid_output_formats = ["human", "json", "csv", "html", "pdf"]
        output_format = os.getenv("OUTPUT_FORMAT", "human").lower()
        if output_format not in valid_output_formats:
            logger.warning(f"Invalid OUTPUT_FORMAT '{output_format}', using default: human")
            output_format = "human"

        return cls(
            default_audit_log=Path(os.getenv("AUDIT_LOG_PATH", "/var/log/audit/audit.log")),
            session_timeout_seconds=session_timeout,
            max_file_size_mb=max_file_size,
            enable_anomaly_detection=enable_anomaly_detection,
            log_level=log_level,
            output_format=output_format,
            warn_on_anomalies=warn_on_anomalies,
        )

    @classmethod
    def default(cls) -> "Config":
        """Get default configuration."""
        return cls()

    @staticmethod
    def _parse_boolean(name: str, default: bool) -> bool:
        """Parse a conventional environment boolean without silent coercion."""

        value = os.getenv(name)
        if value is None:
            return default
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
        logger.warning("Invalid %s value %r; using default %s", name, value, default)
        return default
