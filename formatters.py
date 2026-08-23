"""Deterministic and injection-safe output formatters."""

from __future__ import annotations

import csv
import html
import io
import json
import os
import tempfile
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from exceptions import OutputFormatError
from models import RiskLevel
from timeline import TimelineEvent
from utils import write_text_atomic

SCHEMA_VERSION = "1.1"


def timeline_event_data(item: TimelineEvent) -> dict[str, Any]:
    """Return the canonical ordered representation used by machine outputs."""

    event = item.event
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": item.timestamp.isoformat(),
        "description": item.description,
        "risk_level": item.risk_level.value,
        "confidence": event.confidence.value if event else None,
        "event_type": event.event_type.value if event else None,
        "user": item.user,
        "auid": item.auid,
        "uid": event.uid if event else None,
        "euid": event.euid if event else None,
        "identity_transition": event.identity_transition if event else None,
        "is_privilege_escalation": event.is_privilege_escalation if event else None,
        "is_destructive": event.is_destructive if event else None,
        "is_network_activity": event.is_network_activity if event else None,
        "is_critical_file_access": event.is_critical_file_access if event else None,
        "exe": event.exe if event else None,
        "command": event.command if event else None,
        "argv": event.argv if event else [],
        "cwd": event.cwd if event else None,
        "tty": event.tty if event else None,
        "pid": event.pid if event else None,
        "ppid": event.ppid if event else None,
        "session": event.session if event else None,
        "src_ip": event.src_ip if event else None,
        "dst_ip": event.dst_ip if event else None,
        "src_port": event.src_port if event else None,
        "dst_port": event.dst_port if event else None,
        "protocol": event.protocol if event else None,
        "paths": event.paths if event else [],
        "file_operation": event.file_operation if event else None,
        "detection_reasons": event.detection_reasons if event else [],
        "evidence": event.evidence if event else [],
        "audit_serial": event.audit_serial if event else None,
        "audit_message_id": event.audit_message_id if event else None,
        "source_file": event.source_file if event else None,
        "source_line": event.source_line if event else None,
        "record_types": event.record_types if event else [],
    }


class BaseFormatter(ABC):
    """Base class for output formatters."""

    @abstractmethod
    def format(self, timeline: list[TimelineEvent], **kwargs: Any) -> str:
        """Format timeline events."""


class HumanFormatter(BaseFormatter):
    """Placeholder for the CLI-owned human representation."""

    def format(self, timeline: list[TimelineEvent], **kwargs: Any) -> str:
        """Return an empty string because the CLI streams human output."""

        return ""


class JSONFormatter(BaseFormatter):
    """Machine-readable JSON formatter."""

    def format(
        self,
        timeline: list[TimelineEvent],
        indent: int | None = 2,
        **kwargs: Any,
    ) -> str:
        """Serialize every canonical event field with ISO-8601 timestamps."""

        return json.dumps(
            [timeline_event_data(event) for event in timeline],
            indent=indent,
            ensure_ascii=False,
            separators=None if indent is not None else (",", ":"),
        )


class CSVFormatter(BaseFormatter):
    """Deterministic CSV formatter hardened against spreadsheet formulas."""

    FIELDNAMES = [
        "schema_version",
        "timestamp",
        "description",
        "risk_level",
        "confidence",
        "event_type",
        "user",
        "auid",
        "uid",
        "euid",
        "identity_transition",
        "is_privilege_escalation",
        "is_destructive",
        "is_network_activity",
        "is_critical_file_access",
        "exe",
        "command",
        "argv",
        "cwd",
        "tty",
        "pid",
        "ppid",
        "session",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "paths",
        "file_operation",
        "detection_reasons",
        "evidence",
        "audit_serial",
        "audit_message_id",
        "source_file",
        "source_line",
        "record_types",
    ]

    def format(
        self,
        timeline: list[TimelineEvent],
        output_file: Path | None = None,
        **kwargs: Any,
    ) -> str:
        """Serialize a stable column order and neutralize formula-capable cells."""

        output = io.StringIO(newline="")
        writer = csv.DictWriter(output, fieldnames=self.FIELDNAMES, lineterminator="\n")
        writer.writeheader()
        for event in timeline:
            data = timeline_event_data(event)
            row: dict[str, Any] = {}
            for field_name in self.FIELDNAMES:
                value = data[field_name]
                if isinstance(value, list):
                    value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
                elif value is None:
                    value = ""
                row[field_name] = self._safe_cell(value)
            writer.writerow(row)

        content = output.getvalue()
        if output_file:
            write_text_atomic(output_file, content, newline="")
            return ""
        return content

    @staticmethod
    def _safe_cell(value: Any) -> Any:
        if not isinstance(value, str):
            return value
        if value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@")):
            return f"'{value}"
        return value


class HTMLFormatter(BaseFormatter):
    """Self-contained, accessible SOC/DFIR HTML report."""

    def format(self, timeline: list[TimelineEvent], **kwargs: Any) -> str:
        """Generate an offline report with escaped evidence and local filtering."""

        title = str(kwargs.get("title", "LITM Incident Analysis Report"))
        output_file = kwargs.get("output_file")
        risk_counts = {
            level: sum(item.risk_level == level for item in timeline) for level in RiskLevel
        }
        privilege_count = sum(
            bool(item.event and item.event.is_privilege_escalation) for item in timeline
        )
        destructive_count = sum(bool(item.event and item.event.is_destructive) for item in timeline)
        network_count = sum(
            bool(item.event and item.event.is_network_activity) for item in timeline
        )
        start = timeline[0].timestamp.isoformat() if timeline else "N/A"
        end = timeline[-1].timestamp.isoformat() if timeline else "N/A"

        parts = [
            "<!doctype html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width,initial-scale=1">',
            '<meta name="color-scheme" content="dark">',
            f"<title>{html.escape(title)}</title>",
            "<style>",
            self._styles(),
            "</style>",
            "</head>",
            "<body>",
            '<main class="shell">',
            '<header class="report-header">',
            '<div><p class="eyebrow">FORENSIC ANALYSIS / OFFLINE REPORT</p>',
            f"<h1>{html.escape(title)}</h1>",
            f'<p class="range">Evidence window: <time>{html.escape(start)}</time> — <time>{html.escape(end)}</time></p></div>',
            '<div class="brand" aria-label="LITM">LITM<span>◆</span></div>',
            "</header>",
            '<section aria-labelledby="summary-title">',
            '<h2 id="summary-title">Executive summary</h2>',
            '<div class="stats">',
            self._stat_card("Total events", len(timeline), "neutral"),
            self._stat_card("High severity", risk_counts[RiskLevel.HIGH], "high"),
            self._stat_card("Medium severity", risk_counts[RiskLevel.MEDIUM], "medium"),
            self._stat_card("Elevated execution", privilege_count, "elevated"),
            self._stat_card("Destructive activity", destructive_count, "destructive"),
            self._stat_card("Network activity", network_count, "network"),
            "</div></section>",
            '<section class="controls" aria-label="Timeline filters">',
            '<label>Search evidence<input id="search" type="search" placeholder="Command, user, path, IP, serial…" autocomplete="off"></label>',
            '<label>Severity<select id="risk-filter"><option value="all">All severities</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select></label>',
            '<label>Event type<select id="type-filter"><option value="all">All event types</option>',
        ]
        event_types = sorted(
            {item.event.event_type.value for item in timeline if item.event is not None}
        )
        parts.extend(
            f'<option value="{html.escape(event_type)}">{html.escape(event_type.replace("_", " ").title())}</option>'
            for event_type in event_types
        )
        parts.extend(
            [
                "</select></label>",
                '<p id="result-count" role="status" aria-live="polite"></p>',
                "</section>",
                '<section aria-labelledby="timeline-title">',
                '<div class="section-heading"><h2 id="timeline-title">Evidence timeline</h2><p>Severity and confidence are independent. Expand an event to inspect normalized evidence and provenance.</p></div>',
                '<div id="timeline" class="timeline">',
            ]
        )
        parts.extend(self._event_card(item, index + 1) for index, item in enumerate(timeline))
        parts.extend(
            [
                '<p id="empty-state" class="empty" hidden>No events match the active filters.</p>',
                "</div></section>",
                "<footer><p>Generated locally by LITM. No external resources or network services are used.</p>",
                f"<p>Output schema {SCHEMA_VERSION}</p></footer>",
                "</main>",
                "<script>",
                self._script(),
                "</script>",
                "</body></html>",
            ]
        )
        report = "\n".join(parts)
        if output_file:
            write_text_atomic(Path(output_file), report)
            return ""
        return report

    @staticmethod
    def _stat_card(label: str, value: int, modifier: str) -> str:
        return (
            f'<article class="stat {modifier}"><span>{html.escape(label)}</span>'
            f"<strong>{value}</strong></article>"
        )

    def _event_card(self, item: TimelineEvent, index: int) -> str:
        data = timeline_event_data(item)
        event_type = str(data["event_type"] or "unknown")
        searchable = " ".join(
            str(value)
            for value in (
                data["description"],
                data["user"],
                data["command"],
                data["paths"],
                data["src_ip"],
                data["dst_ip"],
                data["audit_message_id"],
            )
            if value
        ).lower()
        reasons = data["detection_reasons"] or [
            "No risk detection fired; event retained as forensic context."
        ]
        evidence = data["evidence"] or ["No derived evidence annotations."]
        paths = data["paths"] or []
        network = self._network_text(data)
        return "\n".join(
            [
                f'<article class="event risk-{data["risk_level"]}" data-risk="{data["risk_level"]}" data-type="{html.escape(event_type)}" data-search="{html.escape(searchable, quote=True)}">',
                '<div class="event-rail" aria-hidden="true"></div>',
                '<div class="event-body">',
                '<div class="event-meta">',
                f'<span class="event-number">#{index:04d}</span>',
                f'<time datetime="{html.escape(str(data["timestamp"]), quote=True)}">{html.escape(str(data["timestamp"]))}</time>',
                f'<span class="badge risk">{html.escape(str(data["risk_level"]).upper())}</span>',
                f'<span class="badge confidence">{html.escape(str(data["confidence"] or "unknown").upper())} CONFIDENCE</span>',
                f'<span class="badge type">{html.escape(event_type.upper())}</span>',
                "</div>",
                f'<h3>{html.escape(str(data["description"]))}</h3>',
                '<div class="quick-grid">',
                self._detail("Actor", data["user"]),
                self._detail(
                    "AUID / UID / EUID", f'{data["auid"]} / {data["uid"]} / {data["euid"]}'
                ),
                self._detail(
                    "Process",
                    f'PID {data["pid"]} · PPID {data["ppid"]} · session {data["session"]}',
                ),
                self._detail("Executable", data["exe"], code=True),
                "</div>",
                f'<pre class="command"><code>{html.escape(str(data["command"] or "(command unavailable)"))}</code></pre>',
                '<details><summary>Evidence and provenance</summary><div class="detail-grid">',
                self._list_detail("Detection reasons", reasons),
                self._list_detail("Evidence", evidence),
                self._list_detail("Paths", paths or ["None observed"]),
                self._list_detail("Record types", data["record_types"] or ["Unknown"]),
                self._detail("Working directory", data["cwd"], code=True),
                self._detail("TTY", data["tty"]),
                self._detail("Network", network, code=True),
                self._detail("Audit message ID", data["audit_message_id"], code=True),
                self._detail("Source", f'{data["source_file"]}:{data["source_line"]}', code=True),
                "</div></details>",
                "</div></article>",
            ]
        )

    @staticmethod
    def _detail(label: str, value: Any, code: bool = False) -> str:
        display = "—" if value in (None, "") else str(value)
        tag = "code" if code else "span"
        return (
            f'<div class="detail"><small>{html.escape(label)}</small>'
            f"<{tag}>{html.escape(display)}</{tag}></div>"
        )

    @staticmethod
    def _list_detail(label: str, values: list[Any]) -> str:
        items = "".join(f"<li>{html.escape(str(value))}</li>" for value in values)
        return f'<div class="detail wide"><small>{html.escape(label)}</small><ul>{items}</ul></div>'

    @staticmethod
    def _network_text(data: dict[str, Any]) -> str:
        source = data["src_ip"] or "?"
        destination = data["dst_ip"] or "?"
        if data["src_port"] is not None:
            source = f'{source}:{data["src_port"]}'
        if data["dst_port"] is not None:
            destination = f'{destination}:{data["dst_port"]}'
        return f'{source} → {destination} ({data["protocol"] or "protocol unknown"})'

    @staticmethod
    def _styles() -> str:
        return """
:root{--bg:#081018;--panel:#0e1924;--panel2:#122231;--line:#24394a;--text:#e6eef5;--muted:#8da2b5;--cyan:#32d6d0;--high:#ff5c6c;--medium:#ffbd4a;--low:#57d38c;--blue:#6aa9ff}*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 80% -10%,#17324a 0,transparent 35%),var(--bg);color:var(--text);font:15px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}.shell{max-width:1440px;margin:auto;padding:44px}.report-header,.section-heading{display:flex;justify-content:space-between;gap:30px;align-items:flex-end}.eyebrow{color:var(--cyan);font:700 12px/1.2 ui-monospace,monospace;letter-spacing:.18em}.report-header h1{font-size:clamp(30px,4vw,54px);line-height:1.05;margin:10px 0}.range,.section-heading p,footer{color:var(--muted)}.brand{font:800 28px ui-monospace,monospace;letter-spacing:.15em}.brand span{color:var(--cyan)}h2{margin-top:46px;font-size:22px}.stats{display:grid;grid-template-columns:repeat(6,minmax(140px,1fr));gap:12px}.stat{position:relative;overflow:hidden;background:linear-gradient(145deg,var(--panel2),var(--panel));border:1px solid var(--line);border-radius:10px;padding:18px}.stat:before{content:"";position:absolute;inset:0 auto 0 0;width:3px;background:var(--blue)}.stat.high:before,.risk-high .event-rail{background:var(--high)}.stat.medium:before,.risk-medium .event-rail{background:var(--medium)}.stat.destructive:before{background:var(--high)}.stat.network:before,.stat.elevated:before{background:var(--cyan)}.stat span{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}.stat strong{display:block;font:700 30px ui-monospace,monospace;margin-top:8px}.controls{position:sticky;top:0;z-index:5;display:grid;grid-template-columns:2fr 1fr 1fr auto;gap:12px;align-items:end;margin:34px 0;padding:16px;background:rgba(8,16,24,.94);border:1px solid var(--line);border-radius:12px;backdrop-filter:blur(12px)}label{color:var(--muted);font-size:12px}input,select{display:block;width:100%;margin-top:6px;border:1px solid var(--line);border-radius:7px;background:#07111a;color:var(--text);padding:11px}#result-count{margin:0 0 10px;color:var(--cyan);font:700 12px ui-monospace,monospace}.timeline{display:grid;gap:12px}.event{display:grid;grid-template-columns:4px 1fr;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}.event-rail{background:var(--low)}.event-body{padding:18px 22px}.event-meta{display:flex;gap:9px;align-items:center;flex-wrap:wrap;color:var(--muted);font:12px ui-monospace,monospace}.event-number{color:var(--cyan)}.badge{border:1px solid var(--line);border-radius:999px;padding:2px 8px}.risk-high .badge.risk{color:var(--high);border-color:#74303c}.risk-medium .badge.risk{color:var(--medium);border-color:#735b2e}.risk-low .badge.risk{color:var(--low);border-color:#275d42}.event h3{margin:13px 0;font-size:17px}.quick-grid,.detail-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.detail{min-width:0}.detail small{display:block;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;font-size:10px}.detail span,.detail code{display:block;overflow-wrap:anywhere;margin-top:3px}.detail.wide{grid-column:span 2}.detail ul{margin:5px 0;padding-left:18px}.command{overflow:auto;margin:16px 0 0;padding:13px;border:1px solid var(--line);border-radius:7px;background:#07111a;color:#d7f5f1;white-space:pre-wrap;overflow-wrap:anywhere}details{margin-top:12px;border-top:1px solid var(--line);padding-top:12px}summary{cursor:pointer;color:var(--cyan)}details[open] summary{margin-bottom:14px}.empty{text-align:center;padding:50px;color:var(--muted)}footer{display:flex;justify-content:space-between;margin-top:48px;border-top:1px solid var(--line);padding-top:18px;font-size:12px}@media(max-width:1000px){.stats{grid-template-columns:repeat(3,1fr)}.controls{grid-template-columns:1fr 1fr}.quick-grid,.detail-grid{grid-template-columns:repeat(2,1fr)}}@media(max-width:620px){.shell{padding:22px}.report-header,.section-heading{display:block}.brand{margin-top:20px}.stats,.controls,.quick-grid,.detail-grid{grid-template-columns:1fr}.detail.wide{grid-column:auto}}@media print{body{background:#fff;color:#111}.shell{max-width:none;padding:0}.controls,.brand{display:none}.stat,.event{break-inside:avoid;background:#fff;border-color:#bbb}.event{margin-bottom:10px}.command{background:#f5f5f5;color:#111}.range,.section-heading p,footer,.detail small,.event-meta{color:#444}details{display:block}details>summary{display:none}details>div{display:grid!important}}
""".strip()

    @staticmethod
    def _script() -> str:
        return """
(() => {
  const search = document.getElementById('search');
  const risk = document.getElementById('risk-filter');
  const type = document.getElementById('type-filter');
  const cards = Array.from(document.querySelectorAll('.event'));
  const status = document.getElementById('result-count');
  const empty = document.getElementById('empty-state');
  const apply = () => {
    const query = search.value.trim().toLowerCase();
    let visible = 0;
    cards.forEach(card => {
      const show = (!query || card.dataset.search.includes(query)) &&
        (risk.value === 'all' || card.dataset.risk === risk.value) &&
        (type.value === 'all' || card.dataset.type === type.value);
      card.hidden = !show;
      if (show) visible += 1;
    });
    status.textContent = `${visible} of ${cards.length} events`;
    empty.hidden = visible !== 0;
  };
  [search, risk, type].forEach(control => control.addEventListener('input', apply));
  apply();
})();
""".strip()


class PDFFormatter(BaseFormatter):
    """Paginated offline PDF formatter with wrapped evidence."""

    def format(self, timeline: list[TimelineEvent], **kwargs: Any) -> str:
        """Write a PDF or raise a clear output-boundary error."""

        output_file = kwargs.get("output_file")
        if not output_file:
            raise OutputFormatError("PDF output requires an output file")
        title = str(kwargs.get("title", "LITM Incident Analysis Report"))
        try:
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_LEFT
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
            from reportlab.lib.units import mm
            from reportlab.platypus import (
                KeepTogether,
                PageBreak,
                Paragraph,
                SimpleDocTemplate,
                Spacer,
                Table,
                TableStyle,
            )
        except ImportError as exc:
            raise OutputFormatError(
                "PDF output requires the optional reportlab dependency"
            ) from exc

        temporary_pdf: Path | None = None
        try:
            output_path = Path(output_file)
            with tempfile.NamedTemporaryFile(
                dir=output_path.parent,
                prefix=f".{output_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as temporary:
                temporary_pdf = Path(temporary.name)
            document = SimpleDocTemplate(
                str(temporary_pdf),
                pagesize=A4,
                rightMargin=16 * mm,
                leftMargin=16 * mm,
                topMargin=18 * mm,
                bottomMargin=18 * mm,
                title=title,
                author="LITM",
            )
            styles = getSampleStyleSheet()
            styles.add(
                ParagraphStyle(
                    name="EventCommand",
                    parent=styles["Code"],
                    fontName="Courier",
                    fontSize=7.5,
                    leading=10,
                    backColor=colors.HexColor("#F1F5F8"),
                    borderPadding=6,
                    wordWrap="CJK",
                )
            )
            styles.add(
                ParagraphStyle(
                    name="EventMeta",
                    parent=styles["Normal"],
                    fontSize=8,
                    leading=10,
                    textColor=colors.HexColor("#526575"),
                )
            )
            title_style = ParagraphStyle(
                name="ReportTitle",
                parent=styles["Title"],
                fontSize=22,
                leading=26,
                alignment=TA_LEFT,
                textColor=colors.HexColor("#17324A"),
                spaceAfter=12,
            )
            story: list[Any] = [Paragraph(xml_escape(title), title_style)]
            risk_counts = {
                level: sum(item.risk_level == level for item in timeline) for level in RiskLevel
            }
            stats = [
                ["Total events", "High", "Medium", "Low"],
                [
                    str(len(timeline)),
                    str(risk_counts[RiskLevel.HIGH]),
                    str(risk_counts[RiskLevel.MEDIUM]),
                    str(risk_counts[RiskLevel.LOW]),
                ],
            ]
            table = Table(stats, repeatRows=1, colWidths=[40 * mm] * 4)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324A")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B5C2CC")),
                        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                        ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ]
                )
            )
            story.extend(
                [table, Spacer(1, 8 * mm), Paragraph("Evidence Timeline", styles["Heading2"])]
            )
            for index, item in enumerate(timeline, 1):
                data = timeline_event_data(item)
                reasons = "; ".join(data["detection_reasons"]) or "No risk detection fired"
                provenance = f'{data["source_file"]}:{data["source_line"]} · audit {data["audit_message_id"]}'
                block = [
                    Paragraph(
                        xml_escape(
                            f'#{index:04d} · {data["timestamp"]} · {str(data["risk_level"]).upper()} · confidence {data["confidence"]}'
                        ),
                        styles["EventMeta"],
                    ),
                    Paragraph(xml_escape(str(data["description"])), styles["Heading4"]),
                    Paragraph(
                        xml_escape(str(data["command"] or "(command unavailable)")),
                        styles["EventCommand"],
                    ),
                    Paragraph(xml_escape(f"Reason: {reasons}"), styles["EventMeta"]),
                    Paragraph(xml_escape(f"Source: {provenance}"), styles["EventMeta"]),
                    Spacer(1, 4 * mm),
                ]
                story.append(KeepTogether(block))
                if index % 40 == 0:
                    story.append(PageBreak())

            def add_page(canvas: Any, doc: Any) -> None:
                canvas.saveState()
                canvas.setFont("Helvetica", 8)
                canvas.setFillColor(colors.HexColor("#526575"))
                canvas.drawString(16 * mm, 9 * mm, "LITM · Offline forensic report")
                canvas.drawRightString(194 * mm, 9 * mm, f"Page {doc.page}")
                canvas.restoreState()

            document.build(story, onFirstPage=add_page, onLaterPages=add_page)
            os.replace(temporary_pdf, output_path)
            temporary_pdf = None
        except (OSError, ValueError, TypeError) as exc:
            if temporary_pdf is not None:
                try:
                    temporary_pdf.unlink()
                except FileNotFoundError:
                    pass
            raise OutputFormatError(f"Failed to generate PDF report: {exc}") from exc
        return ""
