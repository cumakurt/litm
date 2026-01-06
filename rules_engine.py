"""
Custom rules engine for pattern matching and detection.
"""
import re
import logging
from typing import List, Optional, Dict
from dataclasses import dataclass

from models import AuditEvent, RiskLevel


@dataclass
class MatchedRule:
    """Represents a matched rule."""
    rule_name: str
    pattern: str
    risk_level: RiskLevel
    matched_text: str
    description: str


@dataclass
class CustomRule:
    """Custom detection rule."""
    name: str
    pattern: str
    risk_level: RiskLevel
    description: str
    enabled: bool = True


class RulesEngine:
    """Custom rules engine for pattern matching."""
    
    def __init__(self, logger: Optional[logging.Logger] = None):
        """Initialize rules engine.
        
        Args:
            logger: Optional logger instance
        """
        self.rules: List[CustomRule] = []
        self.logger = logger or logging.getLogger(__name__)
        self._load_default_rules()
    
    def _load_default_rules(self):
        """Load default detection rules."""
        default_rules = [
            CustomRule(
                name="base64_obfuscation",
                pattern=r"base64\s+-d|base64\s+--decode|echo\s+[A-Za-z0-9+/=]{20,}",
                risk_level=RiskLevel.MEDIUM,
                description="Base64 encoding/decoding detected"
            ),
            CustomRule(
                name="hex_obfuscation",
                pattern=r"\\x[0-9a-fA-F]{2}|hexdump|xxd\s+-r",
                risk_level=RiskLevel.MEDIUM,
                description="Hex encoding/decoding detected"
            ),
            CustomRule(
                name="pipe_to_shell",
                pattern=r"\|\s*(sh|bash|zsh|dash|ksh)|curl\s+.*\|\s*sh|wget\s+.*\|\s*sh",
                risk_level=RiskLevel.HIGH,
                description="Pipe to shell detected (potential malicious download)"
            ),
            CustomRule(
                name="eval_command",
                pattern=r"eval\s+|exec\s+.*eval|python\s+-c\s+.*eval",
                risk_level=RiskLevel.HIGH,
                description="Eval command detected"
            ),
            CustomRule(
                name="reverse_shell",
                pattern=r"bash\s+-i\s+>&|nc\s+-e\s+/bin/bash|nc\s+-e\s+/bin/sh|/dev/tcp/",
                risk_level=RiskLevel.HIGH,
                description="Reverse shell pattern detected"
            ),
            CustomRule(
                name="password_in_command",
                pattern=r"password\s*=\s*['\"][^'\"]+['\"]|passwd\s+[^\s]+|chpasswd",
                risk_level=RiskLevel.MEDIUM,
                description="Password manipulation detected"
            ),
            CustomRule(
                name="cron_injection",
                pattern=r"crontab\s+-e|crontab\s+-l|echo\s+.*\s+>>\s+/etc/crontab",
                risk_level=RiskLevel.HIGH,
                description="Cron job manipulation detected"
            ),
            CustomRule(
                name="ssh_key_modification",
                pattern=r"(>|>>)\s+/root/\.ssh/|(>|>>)\s+~/.ssh/|chmod\s+.*\.ssh",
                risk_level=RiskLevel.HIGH,
                description="SSH key modification detected"
            ),
            CustomRule(
                name="systemd_service_modification",
                pattern=r"(>|>>)\s+/etc/systemd/|systemctl\s+enable\s+.*\.service",
                risk_level=RiskLevel.MEDIUM,
                description="Systemd service modification detected"
            ),
            CustomRule(
                name="log_tampering",
                pattern=r"(>|>>)\s+/var/log/|rm\s+-f\s+/var/log/|truncate\s+/var/log/",
                risk_level=RiskLevel.HIGH,
                description="Log file tampering detected"
            ),
        ]
        
        self.rules.extend(default_rules)
    
    def add_rule(
        self,
        name: str,
        pattern: str,
        risk_level: RiskLevel,
        description: str = "",
        enabled: bool = True
    ):
        """Add custom detection rule.
        
        Args:
            name: Rule name
            pattern: Regex pattern to match
            risk_level: Risk level if pattern matches
            description: Description of what the rule detects
            enabled: Whether rule is enabled
        """
        try:
            # Validate pattern
            re.compile(pattern)
        except re.error as e:
            self.logger.warning(f"Invalid regex pattern for rule '{name}': {e}")
            return
        
        rule = CustomRule(
            name=name,
            pattern=pattern,
            risk_level=risk_level,
            description=description or f"Custom rule: {name}",
            enabled=enabled
        )
        
        self.rules.append(rule)
        self.logger.debug(f"Added rule: {name}")
    
    def remove_rule(self, name: str):
        """Remove rule by name.
        
        Args:
            name: Rule name to remove
        """
        self.rules = [r for r in self.rules if r.name != name]
        self.logger.debug(f"Removed rule: {name}")
    
    def enable_rule(self, name: str):
        """Enable a rule.
        
        Args:
            name: Rule name to enable
        """
        for rule in self.rules:
            if rule.name == name:
                rule.enabled = True
                self.logger.debug(f"Enabled rule: {name}")
                return
    
    def disable_rule(self, name: str):
        """Disable a rule.
        
        Args:
            name: Rule name to disable
        """
        for rule in self.rules:
            if rule.name == name:
                rule.enabled = False
                self.logger.debug(f"Disabled rule: {name}")
                return
    
    def match_rules(self, event: AuditEvent) -> List[MatchedRule]:
        """Match event against all enabled rules.
        
        Args:
            event: Audit event to check
            
        Returns:
            List of matched rules
        """
        matches: List[MatchedRule] = []
        
        if not event.command:
            return matches
        
        command_text = event.command
        
        for rule in self.rules:
            if not rule.enabled:
                continue
            
            try:
                pattern = re.compile(rule.pattern, re.IGNORECASE)
                match = pattern.search(command_text)
                
                if match:
                    matched_text = match.group(0)
                    matches.append(MatchedRule(
                        rule_name=rule.name,
                        pattern=rule.pattern,
                        risk_level=rule.risk_level,
                        matched_text=matched_text,
                        description=rule.description
                    ))
            except re.error as e:
                self.logger.warning(f"Error matching rule '{rule.name}': {e}")
                continue
        
        return matches
    
    def get_rules(self) -> List[CustomRule]:
        """Get all rules.
        
        Returns:
            List of all rules
        """
        return self.rules.copy()
    
    def get_rule(self, name: str) -> Optional[CustomRule]:
        """Get rule by name.
        
        Args:
            name: Rule name
            
        Returns:
            Rule if found, None otherwise
        """
        for rule in self.rules:
            if rule.name == name:
                return rule
        return None
