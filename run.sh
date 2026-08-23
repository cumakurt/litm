#!/usr/bin/env bash

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
VENV_DIR="${SCRIPT_DIR}/.venv"
STATE_FILE="${VENV_DIR}/.litm-install-state"
INSTALL_LOG="${SCRIPT_DIR}/.litm-install.log"

info() {
    printf '[LITM] %s\n' "$1"
}

fail() {
    printf '[LITM] ERROR: %s\n' "$1" >&2
    if [[ -s "${INSTALL_LOG}" ]]; then
        printf '[LITM] Detailed log: %s\n' "${INSTALL_LOG}" >&2
        printf '[LITM] Last log entries:\n' >&2
        tail -n 40 "${INSTALL_LOG}" >&2
    fi
    exit 1
}

read_os_value() {
    local key="$1"
    local value=""
    if [[ -r /etc/os-release ]]; then
        value="$(awk -F= -v requested="${key}" '$1 == requested {print substr($0, index($0, "=") + 1); exit}' /etc/os-release)"
        value="${value%\"}"
        value="${value#\"}"
    fi
    printf '%s' "${value}"
}

run_logged() {
    : >"${INSTALL_LOG}"
    if ! "$@" >>"${INSTALL_LOG}" 2>&1; then
        fail "A setup command failed: $*"
    fi
}

privileged_command() {
    if [[ "${EUID}" -eq 0 ]]; then
        "$@"
    elif command -v sudo >/dev/null 2>&1; then
        sudo "$@"
    else
        fail "System packages are required, but neither root access nor sudo is available."
    fi
}

install_python_runtime() {
    info "Python 3.10+ or venv support is missing; preparing system prerequisites."
    : >"${INSTALL_LOG}"
    if command -v apt-get >/dev/null 2>&1; then
        privileged_command apt-get update -qq >>"${INSTALL_LOG}" 2>&1 || fail "apt metadata update failed."
        privileged_command apt-get install -y -qq python3 python3-venv python3-pip >>"${INSTALL_LOG}" 2>&1 || fail "apt package installation failed."
    elif command -v dnf >/dev/null 2>&1; then
        privileged_command dnf install -y -q python3 python3-pip >>"${INSTALL_LOG}" 2>&1 || fail "dnf package installation failed."
    elif command -v zypper >/dev/null 2>&1; then
        privileged_command zypper --non-interactive install python3 python3-pip >>"${INSTALL_LOG}" 2>&1 || fail "zypper package installation failed."
    elif command -v pacman >/dev/null 2>&1; then
        privileged_command pacman -S --needed --noconfirm python python-pip >>"${INSTALL_LOG}" 2>&1 || fail "pacman package installation failed."
    elif command -v apk >/dev/null 2>&1; then
        privileged_command apk add --quiet python3 py3-pip py3-virtualenv >>"${INSTALL_LOG}" 2>&1 || fail "apk package installation failed."
    else
        fail "No supported package manager was found. Install Python 3.10+, pip, and venv manually."
    fi
}

select_python() {
    local candidate
    for candidate in python3 python; do
        if command -v "${candidate}" >/dev/null 2>&1 && "${candidate}" -c 'import sys; raise SystemExit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
            command -v "${candidate}"
            return 0
        fi
    done
    return 1
}

dependency_state() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${SCRIPT_DIR}/pyproject.toml" "${SCRIPT_DIR}/requirements.txt" | sha256sum | awk '{print $1}'
    else
        cksum "${SCRIPT_DIR}/pyproject.toml" "${SCRIPT_DIR}/requirements.txt" | cksum | awk '{print $1 ":" $2}'
    fi
}

print_usage() {
    printf '\nLITM is ready. Run it with:\n\n'
    printf '  %q /var/log/audit/audit.log\n' "${VENV_DIR}/bin/litm"
    printf '  %q --help\n' "${VENV_DIR}/bin/litm"
    printf '  %q tests/fixtures/basic_exec.log --output html --output-file report.html\n\n' "${VENV_DIR}/bin/litm"
    printf 'Activate the environment for repeated use:\n\n'
    printf '  source %q\n' "${VENV_DIR}/bin/activate"
    printf '  litm --help\n'
}

if [[ "$(uname -s)" != "Linux" ]]; then
    fail "This bootstrap script supports Linux only. Use 'python -m pip install .' on other platforms."
fi

OS_NAME="$(read_os_value PRETTY_NAME)"
OS_ID="$(read_os_value ID)"
info "Detected Linux system: ${OS_NAME:-${OS_ID:-unknown distribution}}"

PYTHON_BIN="$(select_python || true)"
if [[ -z "${PYTHON_BIN}" ]]; then
    install_python_runtime
    PYTHON_BIN="$(select_python || true)"
fi
[[ -n "${PYTHON_BIN}" ]] || fail "Python 3.10+ is still unavailable after prerequisite setup."

CURRENT_STATE="$(dependency_state)"
if [[ -x "${VENV_DIR}/bin/litm" && -f "${STATE_FILE}" ]] \
    && [[ "$(<"${STATE_FILE}")" == "${CURRENT_STATE}" ]] \
    && "${VENV_DIR}/bin/python" -c 'import litm, pydantic, reportlab' >/dev/null 2>&1; then
    info "Existing environment is current; no packages were reinstalled."
    print_usage
    exit 0
fi

if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
    info "Creating isolated environment at ${VENV_DIR}."
    if ! "${PYTHON_BIN}" -m venv "${VENV_DIR}" >>"${INSTALL_LOG}" 2>&1; then
        install_python_runtime
        run_logged "${PYTHON_BIN}" -m venv "${VENV_DIR}"
    fi
fi

info "Installing or refreshing LITM dependencies. Detailed output is logged."
run_logged "${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check --quiet --editable "${SCRIPT_DIR}"
printf '%s\n' "${CURRENT_STATE}" >"${STATE_FILE}"

if ! "${VENV_DIR}/bin/litm" --version >/dev/null 2>&1; then
    fail "Installation completed, but the LITM entry point failed its verification check."
fi

rm -f "${INSTALL_LOG}"
info "Environment verification passed."
print_usage
