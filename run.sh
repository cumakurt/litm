#!/usr/bin/env bash

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
VENV_DIR="${SCRIPT_DIR}/.venv"
STATE_FILE="${VENV_DIR}/.litm-install-state"
INSTALL_LOG="${SCRIPT_DIR}/.litm-install.log"
LITM_COMMAND="${VENV_DIR}/bin/litm"

info() {
    printf '[LITM] %s\n' "$1"
}

warn() {
    printf '[LITM] WARNING: %s\n' "$1" >&2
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
        fail "A privileged setup operation is required, but neither root access nor sudo is available."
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

detect_local_audit_log() {
    local configured="${AUDIT_LOG_PATH:-/var/log/audit/audit.log}"
    local auditd_path=""
    local candidate
    if [[ -r /etc/audit/auditd.conf ]]; then
        auditd_path="$(
            awk -F= '
                /^[[:space:]]*#/ { next }
                $1 ~ /^[[:space:]]*log_file[[:space:]]*$/ {
                    value = substr($0, index($0, "=") + 1)
                    sub(/[[:space:]]*#.*/, "", value)
                    gsub(/^[[:space:]\"]+|[[:space:]\"]+$/, "", value)
                    print value
                    exit
                }
            ' /etc/audit/auditd.conf
        )"
    fi
    for candidate in \
        "${configured}" \
        "${auditd_path}" \
        /var/log/audit/audit.log \
        /var/log/audit.log; do
        if [[ -n "${candidate}" && -f "${candidate}" ]]; then
            printf '%s' "${candidate}"
            return 0
        fi
    done
    return 1
}

check_auditd_status() {
    local auditd_binary=""
    local enabled_state="unknown"
    local active_state="unknown"

    auditd_binary="$(command -v auditd || true)"
    if [[ -z "${auditd_binary}" ]]; then
        for auditd_binary in /usr/sbin/auditd /sbin/auditd; do
            if [[ -x "${auditd_binary}" ]]; then
                break
            fi
            auditd_binary=""
        done
    fi
    if [[ -z "${auditd_binary}" ]]; then
        warn "auditd is not installed; local Linux Audit collection is unavailable. Exported audit.log files can still be analyzed."
        return 0
    fi

    if ! command -v systemctl >/dev/null 2>&1; then
        warn "auditd is installed at ${auditd_binary}, but this system has no systemctl command to verify service enablement."
        return 0
    fi

    enabled_state="$(systemctl is-enabled auditd.service 2>/dev/null || true)"
    if [[ "${enabled_state}" != "enabled" ]]; then
        warn "auditd is installed but not enabled (state: ${enabled_state:-unknown}). Run: sudo systemctl enable --now auditd"
        return 0
    fi

    active_state="$(systemctl is-active auditd.service 2>/dev/null || true)"
    if [[ "${active_state}" != "active" ]]; then
        warn "auditd is enabled but not active (state: ${active_state:-unknown}). Run: sudo systemctl start auditd"
        return 0
    fi
    info "auditd is installed, enabled, and active."
}

install_launcher() {
    local target="${VENV_DIR}/bin/litm"
    local launcher_dir="${LITM_BIN_DIR:-/usr/local/bin}"
    local launcher="${launcher_dir}/litm"

    if [[ -e "${launcher}" || -L "${launcher}" ]]; then
        if [[ "${launcher}" -ef "${target}" ]]; then
            info "Command launcher is current: ${launcher}"
        else
            fail "Refusing to replace an existing command at ${launcher}. Set LITM_BIN_DIR to an unused directory or remove the conflict manually."
        fi
    else
        if [[ ! -d "${launcher_dir}" ]]; then
            if ! mkdir -p -- "${launcher_dir}" >/dev/null 2>&1; then
                run_logged privileged_command install -d -m 0755 -- "${launcher_dir}"
            fi
        fi
        if [[ -w "${launcher_dir}" ]]; then
            if ! ln -s -- "${target}" "${launcher}"; then
                fail "Failed to create command launcher at ${launcher}."
            fi
        else
            run_logged privileged_command ln -s -- "${target}" "${launcher}"
        fi
        info "Command launcher installed: ${launcher}"
    fi

    if ! "${launcher}" --version >/dev/null 2>&1; then
        fail "The command launcher was created, but its verification check failed."
    fi
    if [[ ":${PATH}:" == *":${launcher_dir}:"* ]]; then
        LITM_COMMAND="litm"
    else
        LITM_COMMAND="${launcher}"
        info "${launcher_dir} is not in the current PATH; using the absolute command below."
    fi
}

print_usage() {
    local audit_log
    audit_log="$(detect_local_audit_log || true)"
    printf '\nLITM is ready. Run it with:\n\n'
    if [[ -n "${audit_log}" ]]; then
        printf '  %q %q\n' "${LITM_COMMAND}" "${audit_log}"
    else
        printf '  %q /path/to/audit.log\n' "${LITM_COMMAND}"
    fi
    printf '  %q --help\n' "${LITM_COMMAND}"
    printf '  %q tests/fixtures/basic_exec.log --output html --output-file report.html\n\n' "${LITM_COMMAND}"
    if [[ -z "${audit_log}" ]]; then
        info "No local Linux Audit log was detected. /var/log/auth.log is syslog and is not a compatible substitute."
        if command -v apt-get >/dev/null 2>&1; then
            printf 'To collect local Audit records on Debian/Kali:\n\n'
            printf '  sudo apt install auditd\n'
            printf '  sudo systemctl enable --now auditd\n\n'
        else
            printf "%s\n\n" "Install and start your distribution's auditd service to collect local Audit records."
        fi
    fi
    printf 'Virtual environment activation is optional:\n\n'
    printf '  source %q\n' "${VENV_DIR}/bin/activate"
}

main() {
    if [[ "$(uname -s)" != "Linux" ]]; then
        fail "This bootstrap script supports Linux only. Use 'python -m pip install .' on other platforms."
    fi

    local os_name
    local os_id
    local python_bin
    local current_state
    os_name="$(read_os_value PRETTY_NAME)"
    os_id="$(read_os_value ID)"
    info "Detected Linux system: ${os_name:-${os_id:-unknown distribution}}"
    check_auditd_status

    python_bin="$(select_python || true)"
    if [[ -z "${python_bin}" ]]; then
        install_python_runtime
        python_bin="$(select_python || true)"
    fi
    [[ -n "${python_bin}" ]] || fail "Python 3.10+ is still unavailable after prerequisite setup."

    current_state="$(dependency_state)"
    if [[ -x "${VENV_DIR}/bin/litm" && -f "${STATE_FILE}" ]] \
        && [[ "$(<"${STATE_FILE}")" == "${current_state}" ]] \
        && "${VENV_DIR}/bin/python" -c 'import litm, pydantic, reportlab' >/dev/null 2>&1; then
        info "Existing environment is current; no packages were reinstalled."
        install_launcher
        rm -f "${INSTALL_LOG}"
        print_usage
        return 0
    fi

    if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
        info "Creating isolated environment at ${VENV_DIR}."
        if ! "${python_bin}" -m venv "${VENV_DIR}" >>"${INSTALL_LOG}" 2>&1; then
            install_python_runtime
            run_logged "${python_bin}" -m venv "${VENV_DIR}"
        fi
    fi

    info "Installing or refreshing LITM dependencies. Detailed output is logged."
    run_logged "${VENV_DIR}/bin/python" -m pip install --disable-pip-version-check --quiet --editable "${SCRIPT_DIR}"
    printf '%s\n' "${current_state}" >"${STATE_FILE}"

    if ! "${VENV_DIR}/bin/litm" --version >/dev/null 2>&1; then
        fail "Installation completed, but the LITM entry point failed its verification check."
    fi

    install_launcher
    rm -f "${INSTALL_LOG}"
    info "Environment verification passed."
    print_usage
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
