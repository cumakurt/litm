"""End-to-end command-line contract tests."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[1]
CLI = ROOT / "litm.py"
FIXTURES = ROOT / "tests" / "fixtures"


def run_cli(*arguments: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run the real entry point in an isolated subprocess."""

    command_env = os.environ.copy()
    for name in ("OUTPUT_FORMAT", "LOG_LEVEL", "AUDIT_LOG_PATH"):
        command_env.pop(name, None)
    if env:
        command_env.update(env)
    return subprocess.run(
        [sys.executable, str(CLI), *arguments],
        cwd=ROOT,
        env=command_env,
        text=True,
        capture_output=True,
        check=False,
    )


def test_help_and_version() -> None:
    help_result = run_cli("--help")
    version_result = run_cli("--version")

    assert help_result.returncode == 0
    assert "--no-color" in help_result.stdout
    assert version_result.returncode == 0
    assert "1.1.0" in version_result.stdout


def test_json_stdout_contains_no_progress_banners() -> None:
    result = run_cli(str(FIXTURES / "basic_exec.log"), "--output", "json")

    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload[0]["audit_serial"] == 100
    assert "Linux Incident Time Machine" not in result.stdout


def test_environment_output_format_is_honored() -> None:
    result = run_cli(str(FIXTURES / "basic_exec.log"), env={"OUTPUT_FORMAT": "json"})

    assert result.returncode == 0
    assert json.loads(result.stdout)[0]["audit_serial"] == 100


def test_invalid_file_and_timestamp_have_usage_exit_codes() -> None:
    missing = run_cli("missing.log")
    invalid_time = run_cli(str(FIXTURES / "basic_exec.log"), "--start", "not-a-time")

    assert missing.returncode == 2
    assert "not found" in missing.stderr
    assert invalid_time.returncode == 2
    assert "Invalid start time" in invalid_time.stderr


def test_syslog_auth_input_is_rejected_with_forensic_format_guidance(tmp_path: Path) -> None:
    auth_log = tmp_path / "auth.log"
    auth_log.write_text(
        "Aug 23 19:25:00 host sshd[10]: Accepted publickey for analyst\n",
        encoding="utf-8",
    )

    result = run_cli(str(auth_log))

    assert result.returncode == 2
    assert "does not appear to contain Linux Audit records" in result.stderr
    assert "syslog format" in result.stderr


def test_human_output_has_no_ansi_when_redirected_or_no_color_is_set() -> None:
    result = run_cli(str(FIXTURES / "sudo.log"), "--verbose", "--no-color", env={"NO_COLOR": "1"})

    assert result.returncode == 0
    assert "\x1b[" not in result.stdout
    assert "ELEVATED" not in result.stderr


def test_output_file_cannot_overwrite_evidence() -> None:
    evidence = FIXTURES / "basic_exec.log"
    result = run_cli(str(evidence), "--output", "json", "--output-file", str(evidence))

    assert result.returncode == 2
    assert "must not overwrite" in result.stderr


def test_merge_collapses_exact_rotated_overlap_with_provenance() -> None:
    evidence = str(FIXTURES / "rotated_a.log")
    result = run_cli("--merge", evidence, evidence, "--output", "json")

    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert len(payload) == 1
    assert payload[0]["evidence"] == [f"duplicate_source={evidence}:1"]


def test_html_and_pdf_output_files(tmp_path: Path) -> None:
    html_output = tmp_path / "report.html"
    pdf_output = tmp_path / "report.pdf"

    html_result = run_cli(
        str(FIXTURES / "basic_exec.log"),
        "--output",
        "html",
        "--output-file",
        str(html_output),
        "--quiet",
    )
    pdf_result = run_cli(
        str(FIXTURES / "basic_exec.log"),
        "--output",
        "pdf",
        "--output-file",
        str(pdf_output),
        "--quiet",
    )

    assert html_result.returncode == 0
    assert pdf_result.returncode == 0
    assert html_output.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert pdf_output.read_bytes().startswith(b"%PDF-")
