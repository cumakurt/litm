# Linux Incident Time Machine

LITM is an offline Linux Audit log parser and timeline generator for SOC and DFIR work. It correlates records by `msg=audit(timestamp:serial)`, preserves source provenance, classifies a deliberately limited set of observable risks, and exports the same timeline to human, JSON, CSV, HTML, and PDF formats.

![LITM incident timeline](docs/screenshots/timeline.png)

> [!IMPORTANT]
> LITM is an analysis aid, not a source of ground truth. A missing record is reported as incomplete correlation, not as proof of log tampering. Temporal correlation is not proof of coordination, and an identity transition is not automatically a malicious privilege escalation.

## Highlights

- Correlates `SYSCALL`, `EXECVE`, `CWD`, multiple `PATH`, `PROCTITLE`, `SOCKADDR`, and `EOE` records by Audit message ID.
- Normalizes `auid`, `uid`, `euid`, saved/filesystem IDs, groups, PID, PPID, audit session, TTY, command arguments, paths, and network endpoints without conflating their meanings.
- Preserves audit serial, message ID, source file, first source line, and contributing record types.
- Uses exact executable basenames and argument boundaries instead of command substrings for built-in command classification.
- Separates severity from confidence and includes detection reasons plus evidence in machine reports.
- Protects terminal output from control-sequence injection, HTML/PDF from markup injection, and CSV from spreadsheet-formula injection.
- Produces a responsive, searchable, self-contained HTML report with no CDN or external network dependency.
- Installs as `litm`, continues to support `python litm.py`, and includes an idempotent Linux bootstrap script.

## Quick start

The recommended Linux setup is:

```bash
./run.sh
```

`run.sh` detects the Linux distribution, checks whether `auditd` is installed, enabled, and active, finds Python 3.10+, creates `.venv`, installs only when the environment or dependency definition requires it, and creates `/usr/local/bin/litm` so the command remains available after the script exits. Missing or disabled `auditd` produces an actionable warning but does not prevent analysis of exported evidence. The script uses `sudo` for the launcher only when required and refuses to overwrite an unrelated command. Set `LITM_BIN_DIR` to select another launcher directory. Normal output stays short; setup failures show the detailed log path and the last relevant log lines.

![Idempotent Linux bootstrap](docs/screenshots/bootstrap.png)

After setup:

```bash
litm /path/to/exported/audit.log
litm  # auto-discover a local auditd log when available
litm --help
```

Activating `.venv` is optional after the launcher has been installed.

With no input argument, LITM discovers the configured `log_file` from `/etc/audit/auditd.conf` and then checks conventional Linux Audit locations. `/var/log/auth.log` is a syslog authentication file, not a Linux Audit log, and is intentionally rejected rather than parsed with incorrect semantics.

Manual installation is also supported:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
litm /var/log/audit/audit.log
```

Direct execution remains available:

```bash
python litm.py /var/log/audit/audit.log
```

## CLI

```text
litm [audit_log] [--start DATETIME] [--end DATETIME] [--user USERNAME]
     [--anomalies] [--verbose] [--output human|json|csv|html|pdf]
     [--merge FILE ...] [--rules] [--command-chains] [--correlations]
     [--statistics] [--behavioral-anomalies] [--ip-tracking]
     [--output-file FILE] [--quiet] [--no-color] [--metrics]
```

![CLI help](docs/screenshots/cli-help.png)

Colors are disabled automatically when stdout is not a TTY. `--no-color` and the `NO_COLOR` environment variable provide explicit control. Machine formats do not print progress banners to stdout, so their output can be piped directly to another program.

### Time, actor, and anomaly filters

ISO-8601 filters without an offset are interpreted as UTC. `Z` and explicit offsets are accepted.

```bash
litm audit.log --start 2024-01-01T00:00:00Z --end 2024-01-02T00:00:00Z
litm audit.log --user auid_1000
litm audit.log --anomalies
```

`--anomalies` returns only deduplicated anomaly events. It does not print an anomaly section and then repeat the full timeline.

![Actor and anomaly filtering](docs/screenshots/filters-anomalies.png)

### Multi-file and rotated-log analysis

```bash
litm --merge audit.log.2 audit.log.1 audit.log
```

Files are parsed with isolated parser state and merged in timestamp order. Exact overlap from rotation is collapsed; the additional source location is retained in the event evidence.

![Multi-file merge](docs/screenshots/merge.png)

## Detection model

### Identity and elevated execution

LITM retains Linux Audit identity fields independently. It distinguishes:

- `identity_transition`: an execution record has differing authenticated, real, or effective identities;
- `is_privilege_escalation`: a non-root authenticated identity executed with effective UID 0;
- login/authentication records: daemon `uid=0` is not treated as execution elevation.

An elevated execution is normally medium severity. A security-sensitive path accessed under that context can raise the event to high severity. Severity describes impact; confidence describes how much structured evidence was available.

### Context-aware destructive activity

Classification uses executable and `argv`, including commands unwrapped from `sudo` or `shell -c`:

| Observation | Severity |
|---|---:|
| `rm -rf /` | High |
| deletion/truncation under `/var/log` | High |
| `mkfs*` or `dd of=/dev/...` | High |
| `rm -rf /tmp/example` | Medium |
| `chmod 777 file` | Medium |
| `chmod -R 777 /` | High |
| firewall flush, shutdown, reboot, `userdel`, history clear | Medium |
| ordinary `rm file` | Low/no destructive finding |

Critical path matching respects path boundaries, so `/tmp/etc/shadow.backup` does not match `/etc/shadow`.

### Built-in rules

`--rules` returns only events matched by the built-in regular-expression rule set and adds the rule reason and matched evidence to JSON, CSV, HTML, and PDF output.

```bash
litm audit.log --rules --output json
```

![Built-in rule evidence](docs/screenshots/rules.png)

### Command chains and temporal correlation

Command chains require a confirmed process relationship: same PID across exec or child `ppid` matching the previous PID. Same-user temporal proximity alone is not emitted as a causal chain.

Temporal correlation uses bounded five-minute sliding windows and explicit actor/signal indexes. Cross-actor destructive activity, elevated execution, exact suspicious executable names, and shared IP observations are labeled low-confidence temporal patterns. Reports explicitly say that these patterns are not proof of coordination.

```bash
litm audit.log --command-chains --correlations
```

![Confirmed command chain and bounded correlation](docs/screenshots/chains-correlations.png)

### Statistics, behavioral heuristics, and IP scope

```bash
litm audit.log --statistics --ip-tracking
litm baseline.log --statistics --behavioral-anomalies
```

IP parsing uses Python's `ipaddress` module and separates private, public, loopback, link-local, multicast, reserved, and malformed addresses. No geolocation request is made.

![Statistics and IP scope](docs/screenshots/statistics-ip.png)

Behavioral findings require at least 20 events for an actor. A singleton command in that sample is labeled rare, not malicious. The current CLI builds the descriptive baseline from the analyzed dataset; it does not claim to be a trained or historical behavioral model.

![Behavioral minimum sample and rare command](docs/screenshots/behavioral.png)

## Output formats

All formats originate from one canonical timeline representation. Timestamps are timezone-aware ISO-8601 values in machine output, CSV columns are deterministic, and forensic provenance is included.

### Human

```bash
litm audit.log --verbose
litm audit.log --output-file timeline.txt --no-color
```

Human output sanitizes ANSI, C0/C1 control characters, and Unicode formatting controls before writing to a terminal. Broken pipes are handled quietly for normal Linux pipelines such as `litm ... | head`.

### JSON

```bash
litm audit.log --output json
litm audit.log --output json --output-file events.json
```

The JSON root remains an array for backward compatibility. Each event includes `schema_version: "1.1"`, identity/process fields, classification booleans, confidence, reasons, evidence, network/file context, and provenance.

![Canonical JSON output](docs/screenshots/json.png)

### CSV

```bash
litm audit.log --output csv --output-file events.csv
```

Lists are compact JSON strings inside deterministic columns. Cells beginning with spreadsheet formula triggers are prefixed with an apostrophe.

![Deterministic CSV output](docs/screenshots/csv.png)

### HTML

```bash
litm audit.log --output html --output-file report.html
```

The report is self-contained and offline. It provides an executive summary, evidence time range, full-text search, severity and event-type filters, responsive event cards, confidence labels, expandable reasons/evidence/provenance, and print styles. Every dynamic value is HTML-escaped.

![Self-contained SOC/DFIR HTML report](docs/screenshots/html-report.png)

### PDF

```bash
litm audit.log --output pdf --output-file report.pdf
```

PDF output uses A4 pages, wrapped monospace commands, repeated visual structure, page numbers, source provenance, and atomic replacement. A PDF generation error is reported at the output boundary and does not masquerade as a successful export.

![Paginated PDF report](docs/screenshots/pdf-report.png)

## Linux Audit semantics

### Correlation key

Records are correlated by the complete Audit message ID:

```text
msg=audit(epoch.fraction:serial)
```

The parser accepts bounded out-of-order correlation with up to 4,096 pending message IDs by default. `EOE` closes an event immediately. Identical duplicate records are ignored and diagnosed; multiple distinct `PATH` records are retained in order.

### Supported normalized records

| Record | Normalized behavior |
|---|---|
| `SYSCALL` | identity, groups, syscall, executable, PID/PPID, session, TTY |
| `EXECVE` | bounded `argc`/`aN` arguments, quoted values, Audit hex values |
| `CWD` | working directory |
| `PATH` | all observed path names and basic syscall-derived operation |
| `PROCTITLE` | NUL-separated fallback arguments when `EXECVE` is unavailable |
| `SOCKADDR` | IPv4/IPv6 address and port from encoded sockaddr evidence |
| `USER_LOGIN`, `USER_START`, `USER_END` | session lifecycle and `acct` actor evidence |
| `USER_AUTH`, `USER_ACCT`, `LOGIN` | authentication observation |
| `USER_CMD` | user-space command observation |
| `EOE` | explicit event boundary |

Unknown record types are counted as unsupported when they cannot contribute to a supported event. They are not silently relabeled as malformed or malicious.

### Incomplete and malformed evidence

- `SYSCALL` without `EXECVE` and `EXECVE` without `SYSCALL` can still produce partial execution events.
- Missing correlation is a parser diagnostic, not a tampering verdict.
- Invalid message IDs, orphan continuations, oversized lines, and model validation failures are separate diagnostics.
- `auid=unset`, `-1`, and `4294967295` normalize to unavailable identity.
- UTF-8 decoding uses replacement characters so malformed bytes are visible instead of crashing analysis.

## Architecture

```text
audit file(s)
    │
    ▼
bounded record correlation ── parser diagnostics
    │
    ▼
AuditEvent + provenance + argv/paths/network
    │
    ├── deterministic classification and evidence
    ├── session-aware timeline
    ├── confirmed process chains
    ├── bounded temporal correlation
    ├── statistics / behavioral heuristics
    └── IP scope analysis
    │
    ▼
canonical TimelineEvent representation
    │
    ├── terminal
    ├── JSON
    ├── CSV
    ├── offline HTML
    └── PDF
```

The project intentionally remains a small flat-module application. `litm_statistics.py` avoids colliding with Python's standard-library `statistics` module when installed as a console script.

## Security and privacy

- Audit fields are treated as attacker-controlled display data.
- HTML uses escaped text and no external assets.
- PDF paragraphs escape ReportLab markup.
- CSV neutralizes formula-capable cells.
- Terminal output renders control characters visibly.
- Text and report files use same-directory temporary files plus atomic replacement.
- `--output-file` cannot overwrite an input evidence file.
- Input is never uploaded. Runtime analysis is fully offline.
- No telemetry, cloud service, LLM, API key, or network lookup is used.

Installation may contact the configured Python package index when dependencies are not already available. Runtime does not require network access.

## Performance and limits

Run the reproducible synthetic benchmark with:

```bash
python -m benchmarks.benchmark_parser 10000 100000
```

The raw-record correlation window is bounded and records are released at `EOE`, but the CLI still retains the complete normalized event list for global sorting, timelines, correlation, and reports. Measurements on the development host under Python 3.13 with `tracemalloc` were:

| Synthetic events | Elapsed | Throughput | Peak traced memory |
|---:|---:|---:|---:|
| 10,000 | 1.256 s | 7,963 events/s | 46.9 MiB |
| 100,000 | 16.890 s | 5,921 events/s | 468.8 MiB |

These figures describe this host and benchmark, not a universal guarantee. Multi-million-event or GB-scale full reports can require substantial memory. Streaming JSONL is not implemented in version 1.1.0.

Other deliberate limitations:

- LITM does not hash or sign input evidence and is not a chain-of-custody system.
- Numeric UIDs are not resolved through the analysis host's `/etc/passwd`; that database may belong to a different machine. `acct=` is used when the log provides it, otherwise labels remain numeric (`auid_1000`).
- Syscall-number-to-operation mapping is intentionally small; syscall names are preferred when present.
- `SOCKADDR` establishes an IP-family endpoint, not whether the socket was TCP or UDP.
- SSH execution is a low-confidence remote-access candidate, not confirmed lateral movement.
- Custom rule files, gzip input, stdin input, JSONL streaming, SIEM upload, and online geolocation are not implemented.

## Configuration

Environment variables:

| Variable | Default | Accepted values |
|---|---:|---|
| `AUDIT_LOG_PATH` | `/var/log/audit/audit.log` | file path |
| `SESSION_TIMEOUT` | `3600` | positive seconds |
| `MAX_FILE_SIZE_MB` | `1000` | positive integer |
| `ENABLE_ANOMALY_DETECTION` | `true` | `true/false`, `yes/no`, `on/off`, `1/0` |
| `WARN_ON_ANOMALIES` | `true` | same boolean values |
| `LOG_LEVEL` | `INFO` | `DEBUG` through `CRITICAL` |
| `OUTPUT_FORMAT` | `human` | `human`, `json`, `csv`, `html`, `pdf` |

Invalid values fall back to documented defaults with a warning.

## Development and validation

Install development tools:

```bash
python -m pip install '.[dev]'
```

Run the validation loop:

```bash
python -m compileall .
pytest -q
pytest --cov=. --cov-report=term-missing
mypy .
flake8 .
black --check .
bash -n run.sh
```

Synthetic fixtures cover correlated execution records, multiple paths, sudo/effective UID semantics, IPv4/IPv6, authentication, malformed and incomplete data, duplicate/rotated logs, behavioral minimum samples, and an end-to-end reporting showcase. No customer log data is stored in the repository.

Documentation screenshots are generated from the real CLI and reports:

```bash
python scripts/generate_screenshots.py
```

The screenshot generator requires Chromium and `pdftoppm`; neither is a runtime dependency.

## Project layout

```text
.
├── litm.py                     # CLI and orchestration
├── parser.py                   # bounded Audit record correlation
├── models.py                   # normalized model and classification
├── timeline.py                 # filters, sessions, anomaly timeline
├── command_chain.py            # confirmed process chains
├── correlation.py              # bounded temporal correlations
├── rules_engine.py             # compiled built-in detection rules
├── litm_statistics.py          # descriptive and behavioral analysis
├── ip_tracker.py               # IP extraction and scope classification
├── formatters.py               # JSON, CSV, HTML, and PDF
├── config.py                   # validated environment configuration
├── run.sh                      # idempotent Linux bootstrap
├── pyproject.toml              # packaging and tool configuration
├── benchmarks/                 # reproducible synthetic benchmark
├── scripts/                    # documentation asset generation
├── docs/screenshots/           # real feature screenshots
└── tests/                      # pytest suite and synthetic audit fixtures
```

## Compatibility notes for 1.1.0

- The JSON root remains an array; new canonical fields are additive and identified by `schema_version`.
- Machine timestamps now include the UTC offset.
- `auid != uid` alone no longer means malicious privilege escalation.
- Login daemon UID differences no longer raise elevated-execution findings.
- Command and network detection now require exact executable context instead of substrings.
- Missing execution correlation is no longer described as proof of log manipulation.
- `statistics.py` was renamed to `litm_statistics.py` so the installed `litm` command cannot import the standard-library module by mistake.

## License

GPL-3.0. See [LICENSE](LICENSE).
