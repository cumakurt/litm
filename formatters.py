"""
Output formatters for different output formats.
"""
import csv
import json
from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Optional
from datetime import datetime

from models import RiskLevel
from timeline import TimelineEvent


class BaseFormatter(ABC):
    """Base class for output formatters."""
    
    @abstractmethod
    def format(self, timeline: List[TimelineEvent], **kwargs) -> str:
        """Format timeline events to string.
        
        Args:
            timeline: List of timeline events to format
            **kwargs: Additional formatting options
            
        Returns:
            Formatted string representation
        """
        pass


class HumanFormatter(BaseFormatter):
    """Human-readable formatter (default)."""
    
    def format(self, timeline: List[TimelineEvent], **kwargs) -> str:
        """Format as human-readable text.
        
        Note: This is primarily handled by CLI class,
        so this formatter returns empty string.
        
        Args:
            timeline: List of timeline events to format
            **kwargs: Additional formatting options
            
        Returns:
            Empty string (formatting handled by CLI)
        """
        return ""


class JSONFormatter(BaseFormatter):
    """JSON output formatter."""
    
    def format(self, timeline: List[TimelineEvent], indent: int = 2, **kwargs) -> str:
        """
        Format timeline events as JSON.
        
        Args:
            timeline: List of timeline events
            indent: JSON indentation level
            
        Returns:
            JSON string
        """
        events_data = []
        for event in timeline:
            event_data = {
                "timestamp": event.timestamp.isoformat(),
                "description": event.description,
                "risk_level": event.risk_level.value,
                "user": event.user,
                "auid": event.auid
            }
            
            if event.event:
                event_data.update({
                    "is_privilege_escalation": event.event.is_privilege_escalation,
                    "is_destructive": event.event.is_destructive,
                    "command": event.event.command,
                    "exe": event.event.exe,
                    "cwd": event.event.cwd,
                    "tty": event.event.tty,
                    "pid": event.event.pid
                })
            
            events_data.append(event_data)
        
        return json.dumps(events_data, indent=indent, default=str)


class CSVFormatter(BaseFormatter):
    """CSV output formatter."""
    
    def format(self, timeline: List[TimelineEvent], output_file: Optional[Path] = None, **kwargs) -> str:
        """
        Format timeline events as CSV.
        
        Args:
            timeline: List of timeline events
            output_file: Optional file path to write CSV
            
        Returns:
            CSV string (if output_file is None) or empty string
        """
        import io
        
        output = io.StringIO()
        fieldnames = [
            'timestamp', 'description', 'risk_level', 'user', 'auid',
            'is_privilege_escalation', 'is_destructive', 'command', 'exe', 'cwd', 'tty', 'pid'
        ]
        
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        
        for event in timeline:
            row = {
                'timestamp': event.timestamp.isoformat(),
                'description': event.description,
                'risk_level': event.risk_level.value,
                'user': event.user or '',
                'auid': event.auid or ''
            }
            
            if event.event:
                row.update({
                    'is_privilege_escalation': event.event.is_privilege_escalation,
                    'is_destructive': event.event.is_destructive,
                    'command': event.event.command or '',
                    'exe': event.event.exe or '',
                    'cwd': event.event.cwd or '',
                    'tty': event.event.tty or '',
                    'pid': event.event.pid or ''
                })
            else:
                row.update({
                    'is_privilege_escalation': '',
                    'is_destructive': '',
                    'command': '',
                    'exe': '',
                    'cwd': '',
                    'tty': '',
                    'pid': ''
                })
            
            writer.writerow(row)
        
        csv_content = output.getvalue()
        output.close()
        
        if output_file:
            with open(output_file, 'w', newline='', encoding='utf-8') as f:
                f.write(csv_content)
            return ""
        
        return csv_content


class HTMLFormatter(BaseFormatter):
    """HTML report formatter with interactive timeline."""
    
    def format(self, timeline: List[TimelineEvent], **kwargs) -> str:
        """Generate HTML report with interactive timeline.
        
        Args:
            timeline: List of timeline events
            **kwargs: Additional options (title, output_file, etc.)
            
        Returns:
            HTML string
        """
        title = kwargs.get('title', 'Linux Incident Time Machine Report')
        output_file = kwargs.get('output_file')
        
        # Calculate statistics
        risk_counts = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 0, RiskLevel.HIGH: 0}
        for event in timeline:
            risk_counts[event.risk_level] += 1
        
        privilege_escalations = sum(
            1 for e in timeline
            if e.event and e.event.is_privilege_escalation
        )
        destructive_actions = sum(
            1 for e in timeline
            if e.event and e.event.is_destructive
        )
        
        # Generate HTML
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            margin: 0;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #2c3e50;
            border-bottom: 3px solid #3498db;
            padding-bottom: 10px;
        }}
        .stats {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin: 30px 0;
        }}
        .stat-card {{
            background: #ecf0f1;
            padding: 20px;
            border-radius: 6px;
            text-align: center;
        }}
        .stat-card h3 {{
            margin: 0 0 10px 0;
            color: #34495e;
        }}
        .stat-card .value {{
            font-size: 2em;
            font-weight: bold;
            color: #2c3e50;
        }}
        .risk-low {{ color: #27ae60; }}
        .risk-medium {{ color: #f39c12; }}
        .risk-high {{ color: #e74c3c; }}
        .timeline {{
            margin-top: 30px;
        }}
        .timeline-item {{
            border-left: 3px solid #bdc3c7;
            padding: 15px 20px;
            margin-bottom: 15px;
            background: #fafafa;
            border-radius: 4px;
        }}
        .timeline-item.risk-high {{
            border-left-color: #e74c3c;
            background: #fee;
        }}
        .timeline-item.risk-medium {{
            border-left-color: #f39c12;
            background: #fff8e1;
        }}
        .timeline-item.risk-low {{
            border-left-color: #27ae60;
        }}
        .timestamp {{
            color: #7f8c8d;
            font-size: 0.9em;
            margin-bottom: 5px;
        }}
        .description {{
            font-size: 1.1em;
            margin: 5px 0;
        }}
        .user {{
            color: #3498db;
            font-weight: bold;
        }}
        .filters {{
            margin: 20px 0;
            padding: 15px;
            background: #ecf0f1;
            border-radius: 6px;
        }}
        .filters button {{
            margin: 5px;
            padding: 8px 15px;
            border: none;
            border-radius: 4px;
            cursor: pointer;
            background: #3498db;
            color: white;
        }}
        .filters button:hover {{
            background: #2980b9;
        }}
        .filters button.active {{
            background: #2c3e50;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background: #34495e;
            color: white;
        }}
        tr:hover {{
            background: #f5f5f5;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>{title}</h1>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        
        <div class="stats">
            <div class="stat-card">
                <h3>Total Events</h3>
                <div class="value">{len(timeline)}</div>
            </div>
            <div class="stat-card">
                <h3 class="risk-high">High Risk</h3>
                <div class="value risk-high">{risk_counts[RiskLevel.HIGH]}</div>
            </div>
            <div class="stat-card">
                <h3 class="risk-medium">Medium Risk</h3>
                <div class="value risk-medium">{risk_counts[RiskLevel.MEDIUM]}</div>
            </div>
            <div class="stat-card">
                <h3 class="risk-low">Low Risk</h3>
                <div class="value risk-low">{risk_counts[RiskLevel.LOW]}</div>
            </div>
            <div class="stat-card">
                <h3>Privilege Escalations</h3>
                <div class="value">{privilege_escalations}</div>
            </div>
            <div class="stat-card">
                <h3>Destructive Actions</h3>
                <div class="value">{destructive_actions}</div>
            </div>
        </div>
        
        <div class="filters">
            <button onclick="filterTimeline('all')" class="active">All</button>
            <button onclick="filterTimeline('high')">High Risk</button>
            <button onclick="filterTimeline('medium')">Medium Risk</button>
            <button onclick="filterTimeline('low')">Low Risk</button>
        </div>
        
        <div class="timeline" id="timeline">
"""
        
        # Add timeline items
        current_date = None
        for event in timeline:
            event_date = event.timestamp.strftime("%Y-%m-%d")
            if current_date != event_date:
                if current_date is not None:
                    html += "        </div>\n"
                html += f"""        <h2 style="margin-top: 30px; color: #34495e;">📅 {event_date}</h2>
        <div class="date-group">
"""
                current_date = event_date
            
            risk_class = f"risk-{event.risk_level.value}"
            emoji = "🔥" if event.risk_level == RiskLevel.HIGH else "⚠" if event.risk_level == RiskLevel.MEDIUM else "✓"
            
            html += f"""            <div class="timeline-item {risk_class}" data-risk="{event.risk_level.value}">
                <div class="timestamp">{event.timestamp.strftime('%H:%M:%S')}</div>
                <div class="description">
                    {emoji} <span class="user">{event.user or 'unknown'}</span>: {self._escape_html(event.description)}
                </div>
"""
            
            if event.event:
                if event.event.is_privilege_escalation:
                    html += f"""                <div style="color: #e74c3c; margin-top: 5px;">⚠ Privilege escalation (auid={event.auid} → uid={event.event.uid})</div>
"""
                if event.event.is_destructive:
                    html += f"""                <div style="color: #e74c3c; margin-top: 5px;">🔥 Destructive command</div>
"""
                if event.event.cwd:
                    html += f"""                <div style="color: #7f8c8d; margin-top: 5px;">📁 {self._escape_html(event.event.cwd)}</div>
"""
            
            html += "            </div>\n"
        
        if current_date:
            html += "        </div>\n"
        
        html += """        </div>
    </div>
    
    <script>
        function filterTimeline(risk) {
            const items = document.querySelectorAll('.timeline-item');
            const buttons = document.querySelectorAll('.filters button');
            
            buttons.forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');
            
            items.forEach(item => {
                if (risk === 'all' || item.dataset.risk === risk) {
                    item.style.display = 'block';
                } else {
                    item.style.display = 'none';
                }
            });
        }
    </script>
</body>
</html>"""
        
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write(html)
            return ""
        
        return html
    
    def _escape_html(self, text: str) -> str:
        """Escape HTML special characters.
        
        Args:
            text: Text to escape
            
        Returns:
            Escaped text
        """
        if not text:
            return ""
        return (text
                .replace('&', '&amp;')
                .replace('<', '&lt;')
                .replace('>', '&gt;')
                .replace('"', '&quot;')
                .replace("'", '&#x27;'))


class PDFFormatter(BaseFormatter):
    """PDF report formatter."""
    
    def format(self, timeline: List[TimelineEvent], **kwargs) -> str:
        """Generate PDF report.
        
        Note: Requires reportlab library. Falls back to HTML if not available.
        
        Args:
            timeline: List of timeline events
            **kwargs: Additional options (output_file, title, etc.)
            
        Returns:
            Empty string (writes to file)
        """
        try:
            from reportlab.lib.pagesizes import letter, A4
            from reportlab.lib import colors
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
            from reportlab.lib.units import inch
        except ImportError:
            # Fallback to HTML if reportlab not available
            html_formatter = HTMLFormatter()
            output_file = kwargs.get('output_file')
            if output_file:
                html_file = Path(str(output_file).replace('.pdf', '.html'))
                kwargs['output_file'] = html_file
                html_formatter.format(timeline, **kwargs)
                return ""
            return ""
        
        output_file = kwargs.get('output_file')
        if not output_file:
            return ""
        
        title = kwargs.get('title', 'Linux Incident Time Machine Report')
        
        # Create PDF
        doc = SimpleDocTemplate(str(output_file), pagesize=letter)
        story = []
        styles = getSampleStyleSheet()
        
        # Title
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#2c3e50'),
            spaceAfter=30
        )
        story.append(Paragraph(title, title_style))
        story.append(Spacer(1, 0.2*inch))
        
        # Statistics
        risk_counts = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 0, RiskLevel.HIGH: 0}
        for event in timeline:
            risk_counts[event.risk_level] += 1
        
        stats_data = [
            ['Metric', 'Value'],
            ['Total Events', str(len(timeline))],
            ['High Risk', str(risk_counts[RiskLevel.HIGH])],
            ['Medium Risk', str(risk_counts[RiskLevel.MEDIUM])],
            ['Low Risk', str(risk_counts[RiskLevel.LOW])],
        ]
        
        stats_table = Table(stats_data)
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 14),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(stats_table)
        story.append(Spacer(1, 0.3*inch))
        
        # Timeline events
        story.append(Paragraph("Event Timeline", styles['Heading2']))
        story.append(Spacer(1, 0.2*inch))
        
        current_date = None
        for event in timeline:
            event_date = event.timestamp.strftime("%Y-%m-%d")
            if current_date != event_date:
                if current_date is not None:
                    story.append(Spacer(1, 0.1*inch))
                story.append(Paragraph(f"Date: {event_date}", styles['Heading3']))
                current_date = event_date
            
            time_str = event.timestamp.strftime("%H:%M:%S")
            emoji = "🔥" if event.risk_level == RiskLevel.HIGH else "⚠" if event.risk_level == RiskLevel.MEDIUM else "✓"
            desc = f"{emoji} [{time_str}] {event.user or 'unknown'}: {event.description}"
            story.append(Paragraph(desc, styles['Normal']))
            story.append(Spacer(1, 0.05*inch))
        
        # Build PDF
        doc.build(story)
        
        return ""
