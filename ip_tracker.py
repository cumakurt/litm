"""
IP address tracking and geolocation.
"""
import re
import logging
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
    IP_PATTERN = re.compile(
        r'\b(?:\d{1,3}\.){3}\d{1,3}\b|'  # IPv4
        r'\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b'  # IPv6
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
            if self._is_valid_ip(match):
                ips.add(match)
        
        return ips
    
    def _is_valid_ip(self, ip: str) -> bool:
        """Validate IP address format.
        
        Args:
            ip: IP address string
            
        Returns:
            True if valid IP
        """
        # Basic validation
        if '.' in ip:  # IPv4
            parts = ip.split('.')
            if len(parts) != 4:
                return False
            try:
                return all(0 <= int(part) <= 255 for part in parts)
            except ValueError:
                return False
        elif ':' in ip:  # IPv6
            # Basic IPv6 validation
            return len(ip.split(':')) <= 8
        
        return False
    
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
        if self._is_private_ip(ip):
            location = GeoLocation(
                ip=ip,
                country="Local",
                city="Private Network"
            )
            self.ip_cache[ip] = location
            return location
        
        # Placeholder: In production, call geolocation API
        # For now, return None
        location = None
        self.ip_cache[ip] = location
        
        return location
    
    def _is_private_ip(self, ip: str) -> bool:
        """Check if IP is private/local.
        
        Args:
            ip: IP address
            
        Returns:
            True if private IP
        """
        if '.' in ip:  # IPv4
            parts = ip.split('.')
            if len(parts) == 4:
                first_octet = int(parts[0])
                # Private IP ranges
                if first_octet == 10:
                    return True
                if first_octet == 172 and 16 <= int(parts[1]) <= 31:
                    return True
                if first_octet == 192 and int(parts[1]) == 168:
                    return True
                if first_octet == 127:
                    return True
        
        return False
    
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
        
        # Separate private and public IPs
        private_ips = {ip for ip in ips if self._is_private_ip(ip)}
        public_ips = ips - private_ips
        
        return {
            "total_unique_ips": len(ips),
            "private_ips": len(private_ips),
            "public_ips": len(public_ips),
            "most_accessed_ips": sorted(
                ip_counts.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10],
            "ip_list": list(ips)
        }
    
    def clear_cache(self):
        """Clear IP geolocation cache."""
        self.ip_cache.clear()
