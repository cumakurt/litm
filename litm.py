"""
CLI tool for SOC analysts to analyze audit logs.
Provides colored output and risk indicators.
"""

import argparse
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from color_utils import Fore, Style, configure_colors
from config import Config
from exceptions import AuditLogParseError, AuditLogFileError, OutputFormatError
from formatters import JSONFormatter, CSVFormatter, HTMLFormatter, PDFFormatter
from metrics import ProcessingMetrics
from models import AuditEvent, RiskLevel, EventType
from parser import AuditLogParser
from timeline import TimelineService, TimelineEvent
from utils import (
    discover_audit_log_path,
    sanitize_terminal_text,
    setup_logging,
    validate_audit_log_file,
    write_text_atomic,
)
from rules_engine import RulesEngine
from command_chain import CommandChainAnalyzer
from correlation import CorrelationEngine
from litm_statistics import StatisticalAnalyzer
from ip_tracker import IPTracker

__version__ = "1.1.0"


class CLI:
    """Command-line interface for audit log analysis."""

    # Emoji for risk levels
    EMOJI_LOW = "✓"
    EMOJI_MEDIUM = "⚠"
    EMOJI_HIGH = "🔥"

    def __init__(self, config: Optional[Config] = None, logger: Optional[logging.Logger] = None):
        """Initialize CLI.

        Args:
            config: Configuration object
            logger: Logger instance
        """
        self.config = config or Config.default()
        self.logger = logger or logging.getLogger(__name__)
        self.parser = AuditLogParser(
            warn_on_anomalies=self.config.warn_on_anomalies, logger=self.logger
        )
        self.timeline_service = TimelineService(
            session_timeout_seconds=self.config.session_timeout_seconds, logger=self.logger
        )
        self.metrics = ProcessingMetrics(start_time=datetime.now())
        self.rules_engine = RulesEngine(logger=self.logger)
        self.command_chain_analyzer = CommandChainAnalyzer(logger=self.logger)
        self.correlation_engine = CorrelationEngine(logger=self.logger)
        self.statistical_analyzer = StatisticalAnalyzer(logger=self.logger)
        self.ip_tracker = IPTracker(logger=self.logger)

    def run(self, args: argparse.Namespace) -> None:
        """Run CLI with parsed arguments.

        Args:
            args: Parsed command-line arguments
        """
        no_color = bool(getattr(args, "no_color", False))
        configure_colors(False if no_color else None)
        show_progress = not args.quiet and args.output == "human"
        self.metrics = ProcessingMetrics(start_time=datetime.now())

        # Determine audit log path(s)
        audit_log_paths = []
        if args.merge:
            # Multi-file analysis
            audit_log_paths = [Path(p) for p in args.merge]
        else:
            if args.audit_log:
                audit_log_path = Path(args.audit_log)
            else:
                discovered_path = discover_audit_log_path(self.config.default_audit_log)
                if discovered_path is None:
                    self._error(
                        "No local Linux Audit log was found. LITM does not parse "
                        "/var/log/auth.log because it uses syslog format."
                    )
                    self._error(
                        "Pass an audit.log file explicitly, or install and start auditd "
                        "to collect local Linux Audit records."
                    )
                    raise SystemExit(2)
                audit_log_path = discovered_path
            audit_log_paths = [audit_log_path]

        if args.output_file:
            output_path = args.output_file.resolve(strict=False)
            if any(output_path == path.resolve(strict=False) for path in audit_log_paths):
                self._error("Output file must not overwrite an input audit log")
                raise SystemExit(2)

        # Validate files
        for audit_log_path in audit_log_paths:
            try:
                validate_audit_log_file(audit_log_path, self.config.max_file_size_mb)
            except (FileNotFoundError, ValueError) as e:
                self._error(str(e))
                raise SystemExit(2)

        # Show what we're analyzing (unless quiet)
        if show_progress:
            self._info(f"{Fore.CYAN}{Style.BRIGHT}Linux Incident Time Machine{Style.RESET_ALL}")
            if len(audit_log_paths) > 1:
                self._info(
                    f"{Fore.CYAN}Analyzing {len(audit_log_paths)} audit log files{Style.RESET_ALL}"
                )
            else:
                self._info(f"{Fore.CYAN}Analyzing: {audit_log_paths[0]}{Style.RESET_ALL}")
            print()

        # Parse audit log(s)
        all_events = []
        try:
            for audit_log_path in audit_log_paths:
                file_events = self.parser.parse_file(str(audit_log_path))
                all_events.extend(file_events)

            all_events = self._deduplicate_events(all_events)
            # Sort all events by timestamp
            all_events.sort(key=lambda e: e.timestamp)
            events = all_events
            self.metrics.events_parsed = len(events)
        except (AuditLogParseError, AuditLogFileError) as e:
            self._error(f"Failed to parse audit log: {e}")
            raise SystemExit(1)
        except Exception as e:
            self.logger.exception("Unexpected error during parsing")
            self._error(f"Unexpected error: {e}")
            raise SystemExit(1)

        if not events:
            self._warn("No events found in audit log.")
            raise SystemExit(0)

        if show_progress:
            self._info(f"{Fore.GREEN}Parsed {len(events)} audit events{Style.RESET_ALL}")

        # Parse time filters
        start_time = None
        end_time = None

        if args.start:
            try:
                start_time = self._parse_datetime(args.start)
                if show_progress:
                    self._info(
                        f"{Fore.CYAN}Time filter: from {start_time.strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}"
                    )
            except ValueError:
                self._error(f"Invalid start time format: {args.start}")
                self._error("Expected format: YYYY-MM-DDTHH:MM:SS or YYYY-MM-DDTHH:MM:SSZ")
                raise SystemExit(2)

        if args.end:
            try:
                end_time = self._parse_datetime(args.end)
                if show_progress:
                    self._info(
                        f"{Fore.CYAN}Time filter: until {end_time.strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}"
                    )
            except ValueError:
                self._error(f"Invalid end time format: {args.end}")
                self._error("Expected format: YYYY-MM-DDTHH:MM:SS or YYYY-MM-DDTHH:MM:SSZ")
                raise SystemExit(2)

        if start_time and end_time and start_time > end_time:
            self._error("Start time must not be after end time")
            raise SystemExit(2)

        if args.user:
            if show_progress:
                self._info(f"{Fore.CYAN}User filter: {args.user}{Style.RESET_ALL}")

        if (start_time or end_time or args.user) and show_progress:
            print()  # Empty line after filters

        # Generate timeline
        timeline = self.timeline_service.generate_timeline(
            events, start_time=start_time, end_time=end_time, user_filter=args.user
        )

        self.metrics.events_filtered = len(events) - len(timeline)

        if not timeline:
            self._warn("No events found matching the specified filters.")
            raise SystemExit(0)

        # Filter out low-risk routine events for cleaner output (unless all events are requested)
        if not args.verbose and args.output == "human":
            filtered_timeline = [
                e
                for e in timeline
                if e.risk_level != RiskLevel.LOW
                or e.event
                and (
                    e.event.is_privilege_escalation
                    or e.event.event_type
                    in (EventType.LOGIN, EventType.LOGOUT, EventType.SUDO, EventType.SU)
                )
            ]
            if len(filtered_timeline) < len(timeline) and show_progress:
                self._info(
                    f"{Fore.CYAN}Showing {len(filtered_timeline)} significant events (filtered {len(timeline) - len(filtered_timeline)} routine events){Style.RESET_ALL}"
                )
                self._info(f"{Fore.CYAN}Use --verbose to show all events{Style.RESET_ALL}")
                print()
            timeline = filtered_timeline

        # Apply custom rules if enabled
        if args.rules:
            matched_timeline_events = []
            for timeline_event in timeline:
                if timeline_event.event:
                    matches = self.rules_engine.match_rules(timeline_event.event)
                    if matches:
                        matched_timeline_events.append(timeline_event)
                        for match in matches:
                            timeline_event.event.detection_reasons.append(
                                f"Rule {match.rule_name}: {match.description}"
                            )
                            timeline_event.event.evidence.append(
                                f"matched_text={match.matched_text!r}"
                            )
                            if self._risk_rank(match.risk_level) > self._risk_rank(
                                timeline_event.risk_level
                            ):
                                timeline_event.risk_level = match.risk_level
                                timeline_event.event.risk_level = match.risk_level
                            if show_progress:
                                self.logger.info(
                                    f"Rule '{match.rule_name}' matched: {match.description}"
                                )
            timeline = matched_timeline_events

        # Detect anomalies if requested
        if args.anomalies:
            anomalies = self.timeline_service.detect_anomalies(timeline)
            self.metrics.anomalies_detected = len(anomalies)
            timeline = anomalies
            if not timeline and show_progress:
                self._warn("No anomalous events matched the selected filters.")

        # Command chain analysis
        if args.command_chains:
            chains = self.command_chain_analyzer.get_suspicious_chains(events)
            if chains and args.output == "human":
                if show_progress:
                    print(
                        f"\n{Fore.YELLOW}{Style.BRIGHT}🔗 SUSPICIOUS COMMAND CHAINS ({len(chains)}):{Style.RESET_ALL}\n"
                    )
                    for chain in chains:
                        print(
                            f"{Fore.YELLOW}Chain from {chain.start_time.strftime('%Y-%m-%d %H:%M:%S')} to {chain.end_time.strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}"
                        )
                        print(f"  User: {sanitize_terminal_text(chain.user)}")
                        print(
                            "  Reasons: "
                            f"{sanitize_terminal_text(', '.join(chain.suspicious_reasons))}"
                        )
                        print(f"  Relationship: {chain.relationship}")
                        print(f"  Commands: {len(chain.commands)}")
                        print()

        # Correlation analysis
        if args.correlations:
            correlations = self.correlation_engine.detect_coordinated_activity(events)
            if correlations and args.output == "human":
                if show_progress:
                    print(
                        f"\n{Fore.MAGENTA}{Style.BRIGHT}🔗 CORRELATIONS DETECTED ({len(correlations)}):{Style.RESET_ALL}\n"
                    )
                    for corr in correlations:
                        print(
                            f"{Fore.MAGENTA}{corr.correlation_type}: {corr.description}{Style.RESET_ALL}"
                        )
                        print(
                            "  Users involved: "
                            f"{sanitize_terminal_text(', '.join(str(u) for u in sorted(corr.users_involved, key=str)))}"
                        )
                        print(f"  Timestamp: {corr.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
                        print()

        # Statistical analysis
        if args.statistics:
            stats = self.statistical_analyzer.get_statistics(events)
            if stats and args.output == "human":
                if show_progress:
                    print(f"\n{Fore.CYAN}{Style.BRIGHT}📊 STATISTICS:{Style.RESET_ALL}\n")
                    for key, value in stats.items():
                        print(f"  {key}: {value}")
                    print()

        # Behavioral anomalies (requires baseline, so build it first)
        if args.behavioral_anomalies:
            # Build baseline first
            self.statistical_analyzer.build_user_baseline(events)
            behavioral_anomalies = self.statistical_analyzer.detect_behavioral_anomalies(events)
            if behavioral_anomalies and args.output == "human":
                if show_progress:
                    print(
                        f"\n{Fore.YELLOW}{Style.BRIGHT}⚠ BEHAVIORAL ANOMALIES ({len(behavioral_anomalies)}):{Style.RESET_ALL}\n"
                    )
                    for behavioral_anomaly in behavioral_anomalies[:20]:  # Limit to 20
                        print(
                            f"  {behavioral_anomaly.anomaly_type}: "
                            f"{sanitize_terminal_text(behavioral_anomaly.description)}"
                        )
                        print(
                            "    Event: "
                            f"{behavioral_anomaly.event.timestamp.strftime('%Y-%m-%d %H:%M:%S')} - "
                            f"{sanitize_terminal_text(behavioral_anomaly.event.user)}"
                        )
                    if len(behavioral_anomalies) > 20:
                        print(f"  ... and {len(behavioral_anomalies) - 20} more")
                    print()

        # IP tracking
        if args.ip_tracking:
            ip_stats = self.ip_tracker.get_ip_statistics(events)
            if ip_stats and args.output == "human":
                if show_progress:
                    print(
                        f"\n{Fore.CYAN}{Style.BRIGHT}🌐 IP ADDRESS STATISTICS:{Style.RESET_ALL}\n"
                    )
                    print(f"  Total unique IPs: {ip_stats['total_unique_ips']}")
                    print(f"  Private IPs: {ip_stats['private_ips']}")
                    print(f"  Public IPs: {ip_stats['public_ips']}")
                    print(f"  Reserved IPs: {ip_stats['reserved_ips']}")
                    print(f"  Loopback IPs: {ip_stats['loopback_ips']}")
                    print(f"  Link-local IPs: {ip_stats['link_local_ips']}")
                    if ip_stats["most_accessed_ips"]:
                        print("  Most accessed IPs:")
                        for ip, count in ip_stats["most_accessed_ips"]:
                            print(f"    {ip}: {count} times")
                    print()

        # Output formatting
        output_format = args.output or self.config.output_format

        try:
            if output_format == "human":
                self._output_human(timeline, args)
            elif output_format == "json":
                self._output_json(timeline, args)
            elif output_format == "csv":
                self._output_csv(timeline, args)
            elif output_format == "html":
                self._output_html(timeline, args)
            elif output_format == "pdf":
                self._output_pdf(timeline, args)
        except BrokenPipeError:
            raise
        except (OSError, OutputFormatError) as exc:
            self._error(str(exc))
            raise SystemExit(1) from exc

        # Finish metrics
        self.metrics.finish()

        # Show metrics if requested
        if args.metrics and not args.quiet:
            print(
                f"Metrics: {sanitize_terminal_text(self.metrics)}",
                file=sys.stderr,
            )

    def _output_human(self, timeline: list[TimelineEvent], args: argparse.Namespace) -> None:
        """Output in human-readable format.

        Args:
            timeline: List of timeline events to output
            args: Command-line arguments
        """
        if not timeline:
            return

        if not args.quiet:
            print(f"\n{Fore.CYAN}{Style.BRIGHT}{'='*70}{Style.RESET_ALL}")
            print(
                f"{Fore.CYAN}{Style.BRIGHT}EVENT TIMELINE ({len(timeline)} events){Style.RESET_ALL}"
            )
            print(f"{Fore.CYAN}{Style.BRIGHT}{'='*70}{Style.RESET_ALL}\n")

        # Group events by date for better readability
        current_date = None
        output_lines = []

        for event in timeline:
            event_date = event.timestamp.strftime("%Y-%m-%d")
            if current_date != event_date:
                if current_date is not None:
                    output_lines.append("")  # Empty line between days
                output_lines.append(f"{Fore.MAGENTA}{Style.BRIGHT}📅 {event_date}{Style.RESET_ALL}")
                current_date = event_date

            output_lines.append(self._format_timeline_event(event))

        # Write output
        output_text = "\n".join(output_lines)

        if args.output_file:
            write_text_atomic(args.output_file, self._strip_ansi_codes(output_text))
        else:
            for line in output_lines:
                print(line)

        # Print summary
        if not args.quiet:
            print()
            self._print_summary(timeline)

    def _output_json(self, timeline: list[TimelineEvent], args: argparse.Namespace) -> None:
        """Output in JSON format.

        Args:
            timeline: List of timeline events to output
            args: Command-line arguments
        """
        formatter = JSONFormatter()
        json_output = formatter.format(timeline)

        if args.output_file:
            write_text_atomic(args.output_file, json_output)
        else:
            print(json_output)

    def _output_csv(self, timeline: list[TimelineEvent], args: argparse.Namespace) -> None:
        """Output in CSV format.

        Args:
            timeline: List of timeline events to output
            args: Command-line arguments
        """
        formatter = CSVFormatter()
        csv_output = formatter.format(timeline, output_file=args.output_file)

        if args.output_file:
            # CSVFormatter already wrote to file
            if not args.quiet:
                print(f"CSV output written to {sanitize_terminal_text(args.output_file)}")
        else:
            print(csv_output)

    def _output_html(self, timeline: list[TimelineEvent], args: argparse.Namespace) -> None:
        """Output in HTML format.

        Args:
            timeline: List of timeline events to output
            args: Command-line arguments
        """
        formatter = HTMLFormatter()
        title = "LITM Incident Analysis Report"
        html_output = formatter.format(timeline, title=title, output_file=args.output_file)

        if args.output_file:
            if not args.quiet:
                print(f"HTML output written to {sanitize_terminal_text(args.output_file)}")
        else:
            print(html_output)

    def _output_pdf(self, timeline: list[TimelineEvent], args: argparse.Namespace) -> None:
        """Output in PDF format.

        Args:
            timeline: List of timeline events to output
            args: Command-line arguments
        """
        formatter = PDFFormatter()
        title = "LITM Incident Analysis Report"

        if not args.output_file:
            raise OutputFormatError("PDF output requires --output-file")

        formatter.format(timeline, title=title, output_file=args.output_file)

        if not args.quiet:
            print(f"PDF output written to {sanitize_terminal_text(args.output_file)}")

    def _format_timeline_event(self, event: TimelineEvent, highlight: bool = False) -> str:
        """Format a timeline event as string."""
        time_str = event.timestamp.strftime("%H:%M:%S")
        emoji = self._get_emoji(event.risk_level)

        if highlight:
            prefix = f"{Fore.YELLOW}{Style.BRIGHT}[{time_str}]{Style.RESET_ALL} {emoji} "
        else:
            prefix = f"{Fore.BLUE}[{time_str}]{Style.RESET_ALL} {emoji} "

        description = sanitize_terminal_text(event.description)

        # Color code description based on risk
        if event.risk_level == RiskLevel.HIGH:
            description = f"{Fore.RED}{Style.BRIGHT}{description}{Style.RESET_ALL}"
        elif event.risk_level == RiskLevel.MEDIUM:
            description = f"{Fore.YELLOW}{description}{Style.RESET_ALL}"
        else:
            description = f"{Fore.WHITE}{description}{Style.RESET_ALL}"

        lines = [f"{prefix}{description}"]

        # Add critical context only (reduce noise)
        if event.event:
            context_parts = []

            if event.event.is_privilege_escalation and event.risk_level != RiskLevel.LOW:
                context_parts.append(
                    f"{Fore.MAGENTA}⚠ Elevated execution "
                    f"(auid={event.auid} → euid={event.event.euid}){Style.RESET_ALL}"
                )

            if event.event.is_destructive:
                context_parts.append(f"{Fore.RED}🔥 Destructive command{Style.RESET_ALL}")

            # Only show working directory for high-risk events or if it's suspicious
            if event.event.cwd and (
                event.risk_level == RiskLevel.HIGH
                or "/tmp" in event.event.cwd
                or "/var/tmp" in event.event.cwd
            ):
                context_parts.append(
                    f"{Fore.CYAN}📁 {sanitize_terminal_text(event.event.cwd)}{Style.RESET_ALL}"
                )

            if context_parts:
                for part in context_parts:
                    lines.append(f"    {part}")

        return "\n".join(lines)

    def _print_timeline_event(self, event: TimelineEvent, highlight: bool = False) -> None:
        """Print a timeline event with colors and emoji."""
        print(self._format_timeline_event(event, highlight))

    def _get_emoji(self, risk_level: RiskLevel) -> str:
        """Get emoji for risk level."""
        if risk_level == RiskLevel.HIGH:
            return self.EMOJI_HIGH
        elif risk_level == RiskLevel.MEDIUM:
            return self.EMOJI_MEDIUM
        else:
            return self.EMOJI_LOW

    @staticmethod
    def _risk_rank(risk_level: RiskLevel) -> int:
        """Return a stable comparison rank for rule severity escalation."""

        return {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2}[risk_level]

    def _strip_ansi_codes(self, text: str) -> str:
        """Strip ANSI escape codes from text.

        Args:
            text: Text containing ANSI codes

        Returns:
            Text with ANSI codes removed
        """
        ansi_escape = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
        return ansi_escape.sub("", text)

    def _print_summary(self, timeline: list[TimelineEvent]) -> None:
        """Print summary statistics.

        Args:
            timeline: List of timeline events to summarize
        """
        print(f"{Fore.CYAN}{Style.BRIGHT}{'='*70}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{Style.BRIGHT}SUMMARY{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{Style.BRIGHT}{'='*70}{Style.RESET_ALL}\n")

        # Count by risk level
        risk_counts = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 0, RiskLevel.HIGH: 0}
        for event in timeline:
            risk_counts[event.risk_level] += 1

        print(f"  {Fore.WHITE}Total events analyzed: {Fore.CYAN}{len(timeline)}{Style.RESET_ALL}")
        print(
            f"  {self.EMOJI_LOW} {Fore.GREEN}Low risk: {risk_counts[RiskLevel.LOW]}{Style.RESET_ALL}"
        )
        print(
            f"  {self.EMOJI_MEDIUM} {Fore.YELLOW}Medium risk: {risk_counts[RiskLevel.MEDIUM]}{Style.RESET_ALL}"
        )
        print(
            f"  {self.EMOJI_HIGH} {Fore.RED}High risk: {risk_counts[RiskLevel.HIGH]}{Style.RESET_ALL}"
        )

        # Count critical indicators
        privilege_escalations = sum(
            1 for e in timeline if e.event and e.event.is_privilege_escalation
        )
        destructive_actions = sum(1 for e in timeline if e.event and e.event.is_destructive)

        if privilege_escalations > 0 or destructive_actions > 0:
            print()
            if privilege_escalations > 0:
                print(
                    f"  {Fore.YELLOW}⚠ Elevated executions: {privilege_escalations}{Style.RESET_ALL}"
                )
            if destructive_actions > 0:
                print(f"  {Fore.RED}🔥 Destructive actions: {destructive_actions}{Style.RESET_ALL}")

        # Time range
        if timeline:
            first_event = min(timeline, key=lambda e: e.timestamp)
            last_event = max(timeline, key=lambda e: e.timestamp)
            print()
            print(
                f"  {Fore.CYAN}Time range: {first_event.timestamp.strftime('%Y-%m-%d %H:%M:%S')} → {last_event.timestamp.strftime('%Y-%m-%d %H:%M:%S')}{Style.RESET_ALL}"
            )

    def _info(self, message: str) -> None:
        """Print info message.

        Args:
            message: Message to print
        """
        print(sanitize_terminal_text(message))

    def _warn(self, message: str) -> None:
        """Print warning message.

        Args:
            message: Warning message to print
        """
        print(
            f"{Fore.YELLOW}{sanitize_terminal_text(message)}{Style.RESET_ALL}",
            file=sys.stderr,
        )

    def _error(self, message: str) -> None:
        """Print error message.

        Args:
            message: Error message to print
        """
        print(
            f"{Fore.RED}Error: {sanitize_terminal_text(message)}{Style.RESET_ALL}",
            file=sys.stderr,
        )

    @staticmethod
    def _parse_datetime(value: str) -> datetime:
        """Parse an ISO-8601 filter and interpret timezone-less values as UTC."""

        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)

    @staticmethod
    def _deduplicate_events(events: list[AuditEvent]) -> list[AuditEvent]:
        """Collapse exact overlap from rotated files while retaining duplicate provenance."""

        unique: dict[tuple, AuditEvent] = {}
        for event in events:
            key = (
                event.audit_message_id,
                event.timestamp,
                event.auid,
                event.pid,
                event.command,
                tuple(event.record_types),
            )
            existing = unique.get(key)
            if existing is None:
                unique[key] = event
                continue
            if event.source_file:
                evidence = f"duplicate_source={event.source_file}:{event.source_line}"
                if evidence not in existing.evidence:
                    existing.evidence.append(evidence)
        return list(unique.values())


def main() -> None:
    """Main entry point for CLI application."""
    parser = argparse.ArgumentParser(
        description="Linux Incident Time Machine - Generate human-readable timelines from audit.log",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s                                    # Analyze default /var/log/audit/audit.log
  %(prog)s /path/to/audit.log                 # Analyze specific file
  %(prog)s --start 2024-01-01T00:00:00       # Events from specific time
  %(prog)s --start 2024-01-01T00:00:00 --end 2024-01-02T00:00:00  # Time range
  %(prog)s --user root                        # Filter by user
  %(prog)s --user root --anomalies            # Show only anomalies for user
  %(prog)s --verbose                          # Show all events (including low-risk)
  %(prog)s --output json --output-file events.json  # Export to JSON
  %(prog)s --output csv --output-file events.csv    # Export to CSV
        """,
    )

    parser.add_argument(
        "audit_log",
        type=str,
        nargs="?",
        default=None,
        help="Path to audit.log file (default: /var/log/audit/audit.log)",
    )

    parser.add_argument(
        "--start",
        type=str,
        metavar="DATETIME",
        help="Filter events from this time (ISO format: YYYY-MM-DDTHH:MM:SS). "
        "Useful for analyzing incidents within a specific time window.",
    )

    parser.add_argument(
        "--end",
        type=str,
        metavar="DATETIME",
        help="Filter events until this time (ISO format: YYYY-MM-DDTHH:MM:SS). "
        "Useful for analyzing incidents within a specific time window.",
    )

    parser.add_argument(
        "--user",
        type=str,
        metavar="USERNAME",
        help="Filter events by username (partial match). "
        "Useful for tracking activities of a specific user.",
    )

    parser.add_argument(
        "--anomalies",
        action="store_true",
        help="Highlight and show only anomalous events. "
        "Anomalies include: repeated elevated execution, destructive actions, "
        "and suspicious command patterns.",
    )

    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Show all events including low-risk routine activities. "
        "By default, routine low-risk events are filtered for cleaner output.",
    )

    parser.add_argument(
        "--output",
        choices=["human", "json", "csv", "html", "pdf"],
        default=None,
        help="Output format (default: OUTPUT_FORMAT environment value or human)",
    )

    parser.add_argument(
        "--merge", nargs="+", metavar="FILE", help="Merge multiple audit log files for analysis"
    )

    parser.add_argument(
        "--rules", action="store_true", help="Show events matched by built-in detection rules"
    )

    parser.add_argument(
        "--command-chains",
        action="store_true",
        help="Analyze command chains for suspicious patterns",
    )

    parser.add_argument(
        "--correlations",
        action="store_true",
        help="Detect bounded temporal correlations without asserting coordination",
    )

    parser.add_argument(
        "--statistics", action="store_true", help="Show statistical analysis of events"
    )

    parser.add_argument(
        "--behavioral-anomalies",
        action="store_true",
        help="Detect behavioral anomalies (requires --statistics)",
    )

    parser.add_argument(
        "--ip-tracking", action="store_true", help="Track and analyze IP addresses in events"
    )

    parser.add_argument(
        "--output-file", type=Path, metavar="FILE", help="Write output to file instead of stdout"
    )

    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress non-essential output (warnings and errors still shown)",
    )

    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors. Colors are also disabled for non-TTY output and when NO_COLOR is set.",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    parser.add_argument("--metrics", action="store_true", help="Show processing metrics at the end")

    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default=None,
        help="Set logging level (default: LOG_LEVEL environment value or INFO)",
    )

    args = parser.parse_args()

    if args.merge and args.audit_log:
        parser.error("audit_log cannot be combined with --merge")
    if args.behavioral_anomalies and not args.statistics:
        parser.error("--behavioral-anomalies requires --statistics")
    # Load config
    config = Config.from_env()
    if args.log_level:
        config.log_level = args.log_level
    if args.output:
        config.output_format = args.output
    args.output = config.output_format
    if args.output == "pdf" and not args.output_file:
        parser.error("PDF output requires --output-file")
    if args.anomalies and not config.enable_anomaly_detection:
        parser.error("Anomaly detection is disabled by ENABLE_ANOMALY_DETECTION")

    # Setup logging
    logger = setup_logging(log_level=config.log_level, quiet=args.quiet)

    cli = CLI(config=config, logger=logger)
    try:
        cli.run(args)
    except BrokenPipeError:
        null_descriptor = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null_descriptor, sys.stdout.fileno())
        finally:
            os.close(null_descriptor)


if __name__ == "__main__":
    main()
