"""Generate synthetic Audit records and measure parser throughput and peak memory."""

from __future__ import annotations

import argparse
import tempfile
import time
import tracemalloc
from pathlib import Path

from parser import AuditLogParser


def write_dataset(path: Path, event_count: int) -> None:
    """Write a deterministic three-record execution dataset."""

    with path.open("w", encoding="utf-8") as stream:
        for serial in range(1, event_count + 1):
            timestamp = f"1700000000.{serial % 1000:03d}"
            stream.write(
                f"type=SYSCALL msg=audit({timestamp}:{serial}): syscall=59 "
                f"ppid=1 pid={serial + 1000} auid=1000 uid=1000 euid=1000 "
                'ses=7 tty=pts0 exe="/usr/bin/ls"\n'
            )
            stream.write(f'type=EXECVE msg=audit({timestamp}:{serial}): argc=2 a0="ls" a1="-la"\n')
            stream.write(f"type=EOE msg=audit({timestamp}:{serial}):\n")


def benchmark(event_count: int) -> None:
    """Print a single reproducible parser measurement."""

    with tempfile.TemporaryDirectory(prefix="litm-benchmark-") as directory:
        dataset = Path(directory) / "synthetic-audit.log"
        write_dataset(dataset, event_count)
        parser = AuditLogParser(warn_on_anomalies=False)
        tracemalloc.start()
        started = time.perf_counter()
        events = parser.parse_file(dataset)
        elapsed = time.perf_counter() - started
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        print(
            f"events={event_count} parsed={len(events)} seconds={elapsed:.3f} "
            f"events_per_second={event_count / elapsed:.0f} "
            f"peak_mib={peak / 1024 / 1024:.1f}"
        )


def main() -> None:
    """Run requested dataset sizes."""

    argument_parser = argparse.ArgumentParser()
    argument_parser.add_argument("counts", nargs="*", type=int, default=[10_000, 100_000])
    arguments = argument_parser.parse_args()
    for count in arguments.counts:
        if count < 1:
            argument_parser.error("counts must be positive")
        benchmark(count)


if __name__ == "__main__":
    main()
