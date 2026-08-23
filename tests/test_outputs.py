"""Output consistency and injection-hardening tests."""

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path

from formatters import CSVFormatter, HTMLFormatter, JSONFormatter, PDFFormatter
from models import AuditEvent, EventType
from timeline import TimelineService
from timeline import TimelineEvent
from utils import sanitize_terminal_text


def timeline_for(event: AuditEvent) -> list[TimelineEvent]:
    """Build a one-item normalized timeline."""

    return TimelineService().generate_timeline([event])


def malicious_event() -> AuditEvent:
    """Return attacker-controlled fields representative of audit input."""

    return AuditEvent(
        timestamp=datetime(2024, 1, 1, tzinfo=timezone.utc),
        auid=1000,
        uid=1000,
        euid=1000,
        user='=2+2<script>alert("x")</script>\x1b[2J',
        exe="/usr/bin/echo",
        command='echo "<img src=x onerror=alert(1)>"',
        argv=["echo", "<img src=x onerror=alert(1)>"],
        cwd="/tmp/<unsafe>",
        event_type=EventType.EXEC,
        audit_serial=42,
        audit_message_id="1704067200.000:42",
        source_file="evil<script>.log",
        source_line=9,
        record_types=["SYSCALL", "EXECVE"],
    )


def test_json_contains_canonical_traceability_fields(basic_event: AuditEvent) -> None:
    payload = json.loads(JSONFormatter().format(timeline_for(basic_event)))

    assert payload[0]["schema_version"] == "1.1"
    assert payload[0]["timestamp"].endswith("+00:00")
    assert payload[0]["audit_message_id"] == "1700000000.000:10"
    assert payload[0]["source_file"] == "synthetic.log"
    assert payload[0]["record_types"] == ["SYSCALL", "EXECVE"]


def test_csv_neutralizes_spreadsheet_formulas() -> None:
    content = CSVFormatter().format(timeline_for(malicious_event()))
    row = next(csv.DictReader(io.StringIO(content)))

    assert row["user"].startswith("'=2+2")
    assert row["description"].startswith("'=2+2")


def test_csv_neutralizes_formula_after_leading_control_character() -> None:
    event = malicious_event()
    event.user = '\n=HYPERLINK("https://example.invalid")'
    timeline = timeline_for(event)

    row = next(csv.DictReader(io.StringIO(CSVFormatter().format(timeline))))

    assert row["user"].startswith("'\n=")


def test_html_escapes_every_dynamic_field_and_is_offline() -> None:
    report = HTMLFormatter().format(
        timeline_for(malicious_event()), title='<script id="title">bad()</script>'
    )

    assert '<script id="title">' not in report
    assert "<img src=x onerror=alert(1)>" not in report
    assert "evil<script>.log" not in report
    assert "&lt;img src=x onerror=alert(1)&gt;" in report
    assert "https://" not in report
    assert "http://" not in report
    assert 'id="search"' in report
    assert "Evidence and provenance" in report


def test_pdf_generation_handles_markup_and_writes_valid_document(tmp_path: Path) -> None:
    output = tmp_path / "report.pdf"

    PDFFormatter().format(timeline_for(malicious_event()), output_file=output)

    assert output.read_bytes().startswith(b"%PDF-")
    assert output.stat().st_size > 1000


def test_terminal_control_characters_are_rendered_visibly() -> None:
    sanitized = sanitize_terminal_text("before\x1b[2Jafter\u202eright-to-left")

    assert "\x1b" not in sanitized
    assert "\u202e" not in sanitized
    assert r"\x1b[2J" in sanitized
    assert r"\u202e" in sanitized
