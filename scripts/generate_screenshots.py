"""Regenerate README screenshots from real LITM commands and synthetic fixtures."""

from __future__ import annotations

import argparse
import html
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
OUTPUT = ROOT / "docs" / "screenshots"
CLI = [sys.executable, str(ROOT / "litm.py")]


@dataclass(frozen=True)
class Capture:
    """One terminal screenshot specification."""

    filename: str
    display_command: str
    command: list[str]
    height: int = 900


CAPTURES = [
    Capture("bootstrap.png", "./run.sh", [str(ROOT / "run.sh")], 720),
    Capture("cli-help.png", "litm --help", [*CLI, "--help"], 1000),
    Capture(
        "timeline.png",
        "litm tests/fixtures/showcase.log --verbose --no-color",
        [*CLI, str(FIXTURES / "showcase.log"), "--verbose", "--no-color"],
        1050,
    ),
    Capture(
        "filters-anomalies.png",
        "litm tests/fixtures/showcase.log --user auid_1000 --anomalies --no-color",
        [
            *CLI,
            str(FIXTURES / "showcase.log"),
            "--user",
            "auid_1000",
            "--anomalies",
            "--no-color",
        ],
        780,
    ),
    Capture(
        "rules.png",
        "litm tests/fixtures/showcase.log --rules --verbose --no-color",
        [
            *CLI,
            str(FIXTURES / "showcase.log"),
            "--rules",
            "--verbose",
            "--no-color",
        ],
        760,
    ),
    Capture(
        "chains-correlations.png",
        "litm tests/fixtures/showcase.log --command-chains --correlations --verbose --no-color",
        [
            *CLI,
            str(FIXTURES / "showcase.log"),
            "--command-chains",
            "--correlations",
            "--verbose",
            "--no-color",
        ],
        880,
    ),
    Capture(
        "statistics-ip.png",
        "litm tests/fixtures/showcase.log --statistics --ip-tracking --no-color",
        [
            *CLI,
            str(FIXTURES / "showcase.log"),
            "--statistics",
            "--ip-tracking",
            "--no-color",
        ],
        900,
    ),
    Capture(
        "behavioral.png",
        "litm tests/fixtures/behavioral.log --statistics --behavioral-anomalies --no-color",
        [
            *CLI,
            str(FIXTURES / "behavioral.log"),
            "--statistics",
            "--behavioral-anomalies",
            "--no-color",
        ],
        720,
    ),
    Capture(
        "json.png",
        "litm tests/fixtures/basic_exec.log --output json",
        [*CLI, str(FIXTURES / "basic_exec.log"), "--output", "json"],
        980,
    ),
    Capture(
        "csv.png",
        "litm tests/fixtures/basic_exec.log --output csv",
        [*CLI, str(FIXTURES / "basic_exec.log"), "--output", "csv"],
        520,
    ),
    Capture(
        "merge.png",
        "litm --merge tests/fixtures/rotated_a.log tests/fixtures/rotated_b.log --verbose --no-color",
        [
            *CLI,
            "--merge",
            str(FIXTURES / "rotated_a.log"),
            str(FIXTURES / "rotated_b.log"),
            "--verbose",
            "--no-color",
        ],
        720,
    ),
]


def run(command: list[str], overrides: dict[str, str] | None = None) -> str:
    """Run a capture command and return combined, deterministic text."""

    environment = os.environ.copy()
    environment["NO_COLOR"] = "1"
    if overrides:
        environment.update(overrides)
    result = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    output = result.stdout
    if result.returncode != 0:
        raise RuntimeError(
            f"Capture command failed ({result.returncode}): {' '.join(command)}\n{output}"
        )
    return output.rstrip().replace(str(ROOT), "~/litm")


def terminal_html(command: str, output: str) -> str:
    """Wrap verbatim CLI output in a browser-rendered terminal frame."""

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><style>
*{{box-sizing:border-box}}html,body{{margin:0;min-height:100%;background:#071018}}body{{padding:34px;font-family:Inter,system-ui,sans-serif}}.terminal{{max-width:1370px;margin:auto;border:1px solid #294153;border-radius:14px;overflow:hidden;background:#0b1620;box-shadow:0 24px 70px #0009}}.bar{{height:48px;display:flex;align-items:center;gap:9px;padding:0 17px;background:#122330;border-bottom:1px solid #294153}}.dot{{width:12px;height:12px;border-radius:50%}}.red{{background:#ff5f57}}.yellow{{background:#febc2e}}.green{{background:#28c840}}.title{{margin:auto;color:#8fa6b8;font:600 13px ui-monospace,monospace;transform:translateX(-31px)}}pre{{margin:0;padding:24px 28px;color:#d8e7ef;font:15px/1.48 "DejaVu Sans Mono",ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere}}.prompt{{color:#35d7d0}}.command{{color:#f0f7fa}}
</style></head><body><section class="terminal"><div class="bar"><i class="dot red"></i><i class="dot yellow"></i><i class="dot green"></i><span class="title">litm · offline forensic workstation</span></div><pre><span class="prompt">analyst@forensics</span>:<span class="command">~/litm$ {html.escape(command)}</span>\n{html.escape(output)}</pre></section></body></html>"""


def chromium_screenshot(chromium: str, source: Path, target: Path, height: int) -> None:
    """Capture a local HTML file without external network access."""

    subprocess.run(
        [
            chromium,
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-background-networking",
            "--hide-scrollbars",
            f"--window-size=1440,{height}",
            f"--screenshot={target}",
            source.resolve().as_uri(),
        ],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=True,
    )


def generate_terminal_captures(chromium: str, temporary: Path) -> None:
    for capture in CAPTURES:
        overrides: dict[str, str] = {}
        launcher_dir: Path | None = None
        if capture.filename == "bootstrap.png":
            launcher_dir = temporary / "launcher-bin"
            overrides["LITM_BIN_DIR"] = str(launcher_dir)
            overrides["PATH"] = f"{launcher_dir}:{os.environ['PATH']}"
        output = run(capture.command, overrides)
        if launcher_dir is not None:
            output = output.replace(str(launcher_dir), "/usr/local/bin")
        source = temporary / f"{capture.filename}.html"
        source.write_text(
            terminal_html(capture.display_command, output),
            encoding="utf-8",
        )
        chromium_screenshot(chromium, source, OUTPUT / capture.filename, capture.height)


def generate_report_captures(chromium: str, temporary: Path) -> None:
    html_report = temporary / "report.html"
    pdf_report = temporary / "report.pdf"
    run(
        [
            *CLI,
            str(FIXTURES / "showcase.log"),
            "--output",
            "html",
            "--output-file",
            str(html_report),
            "--quiet",
        ]
    )
    chromium_screenshot(chromium, html_report, OUTPUT / "html-report.png", 1100)
    run(
        [
            *CLI,
            str(FIXTURES / "showcase.log"),
            "--output",
            "pdf",
            "--output-file",
            str(pdf_report),
            "--quiet",
        ]
    )
    pdftoppm = shutil.which("pdftoppm")
    if pdftoppm is None:
        raise RuntimeError("pdftoppm is required to render the PDF screenshot")
    prefix = temporary / "pdf-report"
    subprocess.run(
        [pdftoppm, "-f", "1", "-singlefile", "-png", "-r", "130", str(pdf_report), str(prefix)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    shutil.copyfile(prefix.with_suffix(".png"), OUTPUT / "pdf-report.png")


def main() -> None:
    """Regenerate all documentation screenshots."""

    argument_parser = argparse.ArgumentParser()
    argument_parser.add_argument(
        "--chromium", default=shutil.which("chromium") or shutil.which("google-chrome")
    )
    arguments = argument_parser.parse_args()
    if not arguments.chromium:
        argument_parser.error("Chromium or Google Chrome is required")
    OUTPUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="litm-screenshots-") as directory:
        temporary = Path(directory)
        generate_terminal_captures(arguments.chromium, temporary)
        generate_report_captures(arguments.chromium, temporary)
    print(f"Generated {len(CAPTURES) + 2} screenshots in {OUTPUT}")


if __name__ == "__main__":
    main()
