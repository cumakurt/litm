"""
IP address tracking and geolocation.
"""

import ipaddress
import re
import logging
from collections import Counter
from typing import List, Optional, Set, Dict
from dataclasses import dataclass

from models import AuditEvent


@dataclass
class GeoLocation:
    """Geolocation information for an IP address."""

    ip: str
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    isp: Optional[str] = None


class IPTracker:
    """Track and analyze IP addresses."""

    # IP address regex pattern
    IP_PATTERN = re.compile(r"[0-9A-Fa-f:.]+")
    PRIVATE_NETWORKS = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
    )

    def __init__(self, logger: Optional[logging.Logger] = None):
        """Initialize IP tracker.

        Args:
            logger: Optional logger instance
        """
        self.logger = logger or logging.getLogger(__name__)
        self.ip_cache: Dict[str, Optional[GeoLocation]] = {}

    def extract_ips(self, events: List[AuditEvent]) -> Set[str]:
        """Extract all IP addresses from events.

        Args:
            events: List of audit events

        Returns:
            Set of unique IP addresses
        """
        ips: Set[str] = set()

        for event in events:
            # Check dst_ip field
            if event.dst_ip:
                ips.add(event.dst_ip)

            # Check src_ip field
            if event.src_ip:
                ips.add(event.src_ip)

            # Extract IPs from command
            if event.command:
                command_ips = self._extract_ips_from_text(event.command)
                ips.update(command_ips)

            # Extract IPs from accessed_file
            if event.accessed_file:
                file_ips = self._extract_ips_from_text(event.accessed_file)
                ips.update(file_ips)

        return ips

    def _extract_ips_from_text(self, text: str) -> Set[str]:
        """Extract IP addresses from text.

        Args:
            text: Text to search

        Returns:
            Set of IP addresses found
        """
        ips: Set[str] = set()
        matches = self.IP_PATTERN.findall(text)

        for match in matches:
            # Validate IP address
            normalized = self._normalize_ip(match)
            if normalized:
                ips.add(normalized)

        return ips

    def _is_valid_ip(self, ip: str) -> bool:
        """Validate IP address format.

        Args:
            ip: IP address string

        Returns:
            True if valid IP
        """
        return self._normalize_ip(ip) is not None

    @staticmethod
    def _normalize_ip(value: str) -> Optional[str]:
        """Return canonical IPv4 or IPv6 text, rejecting malformed input."""

        try:
            return str(ipaddress.ip_address(value.strip("[]")))
        except ValueError:
            return None

    def get_geolocation(self, ip: str) -> Optional[GeoLocation]:
        """Get geolocation for IP address.

        Note: This is a placeholder implementation. For production use,
        integrate with a geolocation API like ipapi.co, ip-api.com, or MaxMind.

        Args:
            ip: IP address

        Returns:
            GeoLocation object or None
        """
        # Check cache
        if ip in self.ip_cache:
            return self.ip_cache[ip]

        # Check if local/private IP
        if self._classify_ip(ip) in {"private", "loopback", "link_local"}:
            location = GeoLocation(ip=ip, country="Local", city="Private Network")
            self.ip_cache[ip] = location
            return location

        # Placeholder: In production, call geolocation API
        # For now, return None
        self.ip_cache[ip] = None
        return None

    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private/local.

        Args:
            ip: IP address

        Returns:
            True if private IP
        """
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self.PRIVATE_NETWORKS)

    def _classify_ip(self, ip: str) -> str:
        """Classify an address into mutually exclusive network scopes."""

        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return "malformed"
        if address.is_loopback:
            return "loopback"
        if address.is_link_local:
            return "link_local"
        if address.is_multicast:
            return "multicast"
        if self._is_private_ip(ip):
            return "private"
        if address.is_global:
            return "public"
        return "reserved"

    def get_ip_statistics(self, events: List[AuditEvent]) -> Dict:
        """Get statistics about IP addresses in events.

        Args:
            events: List of audit events

        Returns:
            Dictionary with IP statistics
        """
        ips = self.extract_ips(events)

        # Count IP occurrences
        ip_counts: Dict[str, int] = {}
        for event in events:
            if event.dst_ip:
                ip_counts[event.dst_ip] = ip_counts.get(event.dst_ip, 0) + 1
            if event.src_ip:
                ip_counts[event.src_ip] = ip_counts.get(event.src_ip, 0) + 1

        scopes = Counter(self._classify_ip(ip) for ip in ips)

        return {
            "total_unique_ips": len(ips),
            "private_ips": scopes["private"],
            "public_ips": scopes["public"],
            "loopback_ips": scopes["loopback"],
            "link_local_ips": scopes["link_local"],
            "multicast_ips": scopes["multicast"],
            "reserved_ips": scopes["reserved"],
            "most_accessed_ips": sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:10],
            "ip_list": sorted(ips),
        }

    def clear_cache(self) -> None:
        """Clear IP geolocation cache."""
        self.ip_cache.clear()
