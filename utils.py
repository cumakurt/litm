"""
Utility functions for Linux Incident Time Machine.
"""

import copy
import logging
import os
import re
import sys
import tempfile
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Optional
import pwd
import unicodedata


class _SanitizingFormatter(logging.Formatter):
    """Render untrusted log messages without executing terminal controls."""

    def format(self, record: logging.LogRecord) -> str:
        safe_record = copy.copy(record)
        safe_record.msg = sanitize_terminal_text(record.getMessage())
        safe_record.args = ()
        safe_record.exc_text = None
        return super().format(safe_record)

    def formatException(self, exc_info: tuple) -> str:
        """Preserve traceback line breaks while sanitizing each rendered line."""

        rendered = super().formatException(exc_info)
        return "\n".join(sanitize_terminal_text(line) for line in rendered.splitlines())


def setup_logging(
    log_level: str = "INFO", log_file: Optional[Path] = None, quiet: bool = False
) -> logging.Logger:
    """
    Setup professional logging configuration.

    Args:
        log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        log_file: Optional file path for log output
        quiet: If True, only log warnings and errors

    Returns:
        Configured logger instance
    """
    level = logging.WARNING if quiet else getattr(logging, log_level.upper(), logging.INFO)

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))

    formatter = _SanitizingFormatter(
        fmt="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    for handler in handlers:
        handler.setFormatter(formatter)

    logging.basicConfig(
        level=level,
        handlers=handlers,
    )

    return logging.getLogger(__name__)


class UserResolver:
    """Resolve UID to username with thread-safe LRU cache."""

    _cache: OrderedDict[int, Optional[str]] = OrderedDict()
    _max_cache_size: int = 10000
    _lock = threading.Lock()

    @classmethod
    def resolve(cls, uid: int) -> Optional[str]:
        """
        Resolve UID to username with thread-safe LRU cache.

        Args:
            uid: User ID to resolve

        Returns:
            Username or None if not found
        """
        # Check cache first (thread-safe)
        with cls._lock:
            if uid in cls._cache:
                # Move to end (most recently used)
                cls._cache.move_to_end(uid)
                return cls._cache[uid]

        # Resolve UID (outside lock to avoid blocking)
        try:
            user_info = pwd.getpwuid(uid)
            username = user_info.pw_name
        except KeyError:
            username = None
        except OSError:
            # Some directory-backed account databases may be temporarily unavailable.
            username = None

        # Update cache (thread-safe)
        with cls._lock:
            # Check again in case another thread added it
            if uid in cls._cache:
                cls._cache.move_to_end(uid)
                return cls._cache[uid]

            # Check cache size and evict if needed
            if len(cls._cache) >= cls._max_cache_size:
                # Remove oldest entry (LRU eviction)
                cls._cache.popitem(last=False)

            # Add to cache
            cls._cache[uid] = username
            cls._cache.move_to_end(uid)

        return username

    @classmethod
    def clear_cache(cls) -> None:
        """Clear the username cache (thread-safe)."""
        with cls._lock:
            cls._cache.clear()

    @classmethod
    def get_cache_size(cls) -> int:
        """Get current cache size (thread-safe)."""
        with cls._lock:
            return len(cls._cache)


def validate_audit_log_file(filepath: Path, max_size_mb: int = 1000) -> None:
    """
    Validate audit log file before processing.

    Args:
        filepath: Path to audit log file
        max_size_mb: Maximum file size in MB

    Raises:
        FileNotFoundError: If file doesn't exist
        ValueError: If file is empty or too large
    """
    if not filepath.exists():
        raise FileNotFoundError(f"Audit log file not found: {filepath}")
    if not filepath.is_file():
        raise ValueError(f"Audit log path is not a regular file: {filepath}")
    if max_size_mb <= 0:
        raise ValueError("Maximum audit log size must be positive")

    file_size = filepath.stat().st_size

    if file_size == 0:
        raise ValueError(f"Audit log file is empty: {filepath}")

    size_mb = file_size / (1024 * 1024)
    if size_mb > max_size_mb:
        raise ValueError(
            f"Audit log file too large ({size_mb:.1f}MB > {max_size_mb}MB): {filepath}"
        )

    try:
        with filepath.open("r", encoding="utf-8", errors="replace") as stream:
            sample = stream.read(65_536)
    except OSError as exc:
        raise ValueError(f"Audit log file cannot be sampled: {filepath}: {exc}") from exc
    record_prefix = re.compile(r"(?m)^(?:node=\S+\s+)?type=[A-Z0-9_]+\b")
    if not record_prefix.search(sample) and "msg=audit(" not in sample:
        raise ValueError(
            f"Input does not appear to contain Linux Audit records: {filepath}. "
            "Files such as /var/log/auth.log use syslog format and are not supported."
        )


def discover_audit_log_path(
    configured_path: Path,
    auditd_config: Path = Path("/etc/audit/auditd.conf"),
) -> Path | None:
    """Discover an existing Linux Audit log without treating syslog as Audit evidence."""

    candidates = [Path(configured_path)]
    try:
        with auditd_config.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                content = line.split("#", 1)[0].strip()
                key, separator, value = content.partition("=")
                if separator and key.strip() == "log_file" and value.strip():
                    candidates.append(Path(value.strip().strip('"')))
                    break
    except (FileNotFoundError, PermissionError, IsADirectoryError, OSError):
        pass

    candidates.extend((Path("/var/log/audit/audit.log"), Path("/var/log/audit.log")))
    seen: set[Path] = set()
    for candidate in candidates:
        normalized = candidate.expanduser()
        if normalized in seen:
            continue
        seen.add(normalized)
        if normalized.is_file():
            return normalized
    return None


def sanitize_terminal_text(value: object) -> str:
    """Render control and formatting characters visibly instead of executing them."""

    text = str(value)
    safe: list[str] = []
    for character in text:
        category = unicodedata.category(character)
        if category in {"Cc", "Cf"}:
            codepoint = ord(character)
            safe.append(f"\\x{codepoint:02x}" if codepoint <= 0xFF else f"\\u{codepoint:04x}")
        else:
            safe.append(character)
    return "".join(safe)


def write_text_atomic(path: Path, content: str, *, newline: str | None = None) -> None:
    """Atomically replace a text output so failures do not leave partial reports."""

    path = Path(path)
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline=newline,
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary:
            temporary_name = temporary.name
            temporary.write(content)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.replace(temporary_name, path)
    except OSError:
        if temporary_name:
            try:
                Path(temporary_name).unlink()
            except FileNotFoundError:
                pass
        raise
