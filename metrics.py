"""
Metrics tracking for processing performance.
"""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass
class ProcessingMetrics:
    """Track processing metrics."""

    start_time: datetime
    end_time: Optional[datetime] = None
    events_parsed: int = 0
    events_filtered: int = 0
    anomalies_detected: int = 0
    processing_time: Optional[float] = None

    def finish(self) -> None:
        """Mark processing as finished and calculate processing time."""
        self.end_time = datetime.now()
        if self.start_time:
            self.processing_time = (self.end_time - self.start_time).total_seconds()

    def __str__(self) -> str:
        """String representation of metrics."""
        return (
            f"Processing metrics: "
            f"{self.events_parsed} events parsed, "
            f"{self.events_filtered} filtered, "
            f"{self.anomalies_detected} anomalies, "
            f"{self.processing_time:.2f}s processing time"
        )
