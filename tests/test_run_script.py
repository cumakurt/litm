"""Bootstrap launcher regression tests."""

import os
import shlex
import subprocess
from pathlib import Path

ROOT = Path(__file__).parents[1]
RUN_SCRIPT = ROOT / "run.sh"


def _source_command(tmp_path: Path, body: str) -> tuple[str, dict[str, str], Path, Path]:
    venv_dir = tmp_path / "venv"
    launcher_dir = tmp_path / "bin"
    install_log = tmp_path / "install.log"
    target = venv_dir / "bin" / "litm"
    target.parent.mkdir(parents=True)
    target.write_text('#!/usr/bin/env bash\nprintf "litm 1.1.0\\n"\n', encoding="utf-8")
    target.chmod(0o755)
    environment = os.environ.copy()
    environment["PATH"] = f"{launcher_dir}:{environment['PATH']}"
    command = "\n".join(
        [
            f"source {shlex.quote(str(RUN_SCRIPT))}",
            f"VENV_DIR={shlex.quote(str(venv_dir))}",
            f"INSTALL_LOG={shlex.quote(str(install_log))}",
            f"LITM_BIN_DIR={shlex.quote(str(launcher_dir))}",
            body,
        ]
    )
    return command, environment, target, launcher_dir / "litm"


def test_launcher_makes_bare_litm_command_available(tmp_path: Path) -> None:
    command, environment, target, launcher = _source_command(
        tmp_path, "install_launcher\nprint_usage"
    )

    result = subprocess.run(
        ["bash", "-c", command],
        text=True,
        capture_output=True,
        env=environment,
        check=True,
    )

    assert launcher.is_symlink()
    assert launcher.resolve() == target
    assert "  litm --help" in result.stdout
    version = subprocess.run(
        ["litm", "--version"],
        text=True,
        capture_output=True,
        env=environment,
        check=True,
    )
    assert version.stdout.strip() == "litm 1.1.0"


def test_launcher_refuses_to_replace_an_existing_command(tmp_path: Path) -> None:
    command, environment, _target, launcher = _source_command(tmp_path, "install_launcher")
    launcher.parent.mkdir(parents=True)
    launcher.write_text("unrelated command\n", encoding="utf-8")

    result = subprocess.run(
        ["bash", "-c", command],
        text=True,
        capture_output=True,
        env=environment,
        check=False,
    )

    assert result.returncode == 1
    assert "Refusing to replace an existing command" in result.stderr
    assert launcher.read_text(encoding="utf-8") == "unrelated command\n"


def test_auditd_check_warns_when_service_is_not_enabled(tmp_path: Path) -> None:
    command, environment, _target, launcher = _source_command(tmp_path, "check_auditd_status")
    launcher.parent.mkdir(parents=True)
    auditd = launcher.parent / "auditd"
    auditd.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    auditd.chmod(0o755)
    systemctl = launcher.parent / "systemctl"
    systemctl.write_text(
        '#!/usr/bin/env bash\nif [[ "$1" == "is-enabled" ]]; then\n'
        '  printf "disabled\\n"\n  exit 1\nfi\nprintf "inactive\\n"\n',
        encoding="utf-8",
    )
    systemctl.chmod(0o755)

    result = subprocess.run(
        ["bash", "-c", command],
        text=True,
        capture_output=True,
        env=environment,
        check=True,
    )

    assert "auditd is installed but not enabled" in result.stderr
    assert "systemctl enable --now auditd" in result.stderr
