# sqlsafe 🛡️

> **SQL Injection Risk Analyzer** — scan SQL queries, score their SQLi risk, and integrate into CI/CD pipelines.

[![CI](https://github.com/alikesk222/sqlsafe/actions/workflows/ci.yml/badge.svg)](https://github.com/alikesk222/sqlsafe/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![PyPI](https://img.shields.io/pypi/v/sqlsafe.svg)](https://pypi.org/project/sqlsafe/)

---

## What is sqlsafe?

`sqlsafe` is a **static analysis CLI tool** that inspects raw SQL queries for SQL injection patterns, assigns each query a **risk score (0–10)**, and exits with a non-zero code when vulnerabilities above a configurable threshold are found — making it drop-in ready for **CI/CD pipelines**.

```
sqlsafe scan queries/*.sql --fail-on HIGH
```

---

## Features

- 🔍 **20+ detection patterns** — tautologies, UNION-based, blind (time & boolean), stacked queries, DDL injection, system execution (`xp_cmdshell`), file access, information gathering, evasion techniques
- 📊 **Risk scoring** — each query gets a score 0–10 with labels `SAFE / LOW / MEDIUM / HIGH / CRITICAL`
- 🖥️ **Beautiful terminal output** via [rich](https://github.com/Textualize/rich) with colored tables and panels
- 📁 **Scan SQL files** or pass inline queries directly
- 🔄 **stdin support** — pipe queries from any tool
- 📤 **JSON output** for downstream tooling / dashboards
- ⚙️ **CI/CD ready** — configurable `--fail-on` exit code, GitHub Actions example included
- 🪝 **Pre-commit hook** support
- 🧪 **Test suite** — 30+ unit tests

---

## Installation

```bash
pip install sqlsafe
```

Or install from source:

```bash
git clone https://github.com/alikesk222/sqlsafe
cd sqlsafe
pip install -e .
```

---

## Quick Start

### Scan a SQL file

```bash
sqlsafe scan queries.sql
```

### Scan multiple files

```bash
sqlsafe scan migrations/*.sql app/queries/*.sql
```

### Check an inline query

```bash
sqlsafe check "SELECT * FROM users WHERE id='1' OR 1=1--"
```

### Read from stdin

```bash
cat login.sql | sqlsafe check --stdin
```

### JSON output (for dashboards / scripts)

```bash
sqlsafe scan queries.sql --format json | jq '.[] | {source, score, risk_label}'
```

---

## Demo Output

```
  🔴 examples/vulnerable_queries.sql:query#2  Score: 10/10  Risk: CRITICAL  Findings: 3

╭────────────┬──────────────────────┬────────────────────────────────────┬─────┬──────────┬──────────────────────────────╮
│ ID         │ Category             │ Name                               │ Sev │ Risk     │ Match                        │
├────────────┼──────────────────────┼────────────────────────────────────┼─────┼──────────┼──────────────────────────────┤
│ UNION_001  │ UNION-Based          │ UNION SELECT Injection             │ 10  │ CRITICAL │ UNION SELECT username, pass… │
│ CMNT_001   │ Comment Injection    │ Inline Comment Terminator          │  8  │ HIGH     │ --                           │
│ INFO_001   │ Information Gathering│ Information Schema Access          │  7  │ HIGH     │ INFORMATION_SCHEMA           │
╰────────────┴──────────────────────┴────────────────────────────────────┴─────┴──────────┴──────────────────────────────╯

╭─────────────────────────────────────── Summary ───────────────────────────────────────╮
│ Queries analyzed: 8   Total findings: 21                                               │
│   🔴 CRITICAL: 4                                                                       │
│   🟠 HIGH: 2                                                                           │
│   🟡 MEDIUM: 1                                                                         │
│   ✅ SAFE: 1                                                                           │
╰────────────────────────────────────────────────────────────────────────────────────────╯
```

---

## CLI Reference

### `sqlsafe scan <files...>`

| Option | Default | Description |
|--------|---------|-------------|
| `--format`, `-f` | `rich` | Output format: `rich`, `plain`, `json` |
| `--verbose`, `-v` | off | Show description + remediation for each finding |
| `--min-score` | `0` | Only report queries with score ≥ value |
| `--fail-on` | `HIGH` | Minimum risk level that triggers exit code 1 |
| `--no-exit-code` | — | Disable non-zero exit on findings |

### `sqlsafe check <sql>`

| Option | Default | Description |
|--------|---------|-------------|
| `--stdin` | — | Read SQL from stdin instead of argument |
| `--label` | `<inline>` | Label shown in output |
| *(same as scan)* | | |

---

## Risk Score Reference

| Score | Label | Severity |
|-------|-------|----------|
| 0 | ✅ SAFE | No patterns detected |
| 1–3 | 🔵 LOW | Minor / informational |
| 4–6 | 🟡 MEDIUM | Potential risk, context-dependent |
| 7–8 | 🟠 HIGH | Strong injection indicators |
| 9–10 | 🔴 CRITICAL | Confirmed high-severity injection pattern |

---

## Detection Patterns

| ID | Name | Category | Severity |
|----|------|----------|----------|
| TAUT_001 | Always-True Tautology | Tautology | 9 |
| TAUT_002 | AND Tautology | Tautology | 7 |
| CMNT_001 | Inline Comment Terminator | Comment Injection | 8 |
| UNION_001 | UNION SELECT Injection | UNION-Based | 10 |
| BLIND_001 | SLEEP / WAITFOR Delay | Blind Injection | 10 |
| BLIND_002 | CASE/IF Boolean Blind | Blind Injection | 8 |
| STACK_001 | Stacked Query (`;`) | Stacked Queries | 10 |
| DDL_001 | DROP Statement | Destructive DDL | 10 |
| DDL_002 | TRUNCATE Statement | Destructive DDL | 10 |
| DDL_003 | ALTER Statement | Destructive DDL | 8 |
| SYS_001 | xp_cmdshell | System Execution | 10 |
| SYS_002 | EXEC / EXECUTE | System Execution | 9 |
| SYS_003 | LOAD_FILE / INTO OUTFILE | File System Access | 10 |
| SYS_004 | GRANT / REVOKE | Privilege Escalation | 9 |
| INFO_001 | INFORMATION_SCHEMA Access | Information Gathering | 7 |
| INFO_002 | System Table Access | Information Gathering | 8 |
| INFO_003 | Database Version Functions | Information Gathering | 6 |
| EVAD_001 | CHAR() Encoding | Evasion | 7 |
| EVAD_002 | HEX / UNHEX Encoding | Evasion | 6 |
| EVAD_003 | String Concatenation Evasion | Evasion | 5 |
| QUOT_001 | Unbalanced Quote | Quote Manipulation | 5 |
| PROC_001 | Stored Procedure Call | Stored Procedure | 7 |

---

## CI/CD Integration

### GitHub Actions

```yaml
- name: Install sqlsafe
  run: pip install sqlsafe

- name: Scan SQL queries
  run: sqlsafe scan app/queries/*.sql --fail-on HIGH --format plain
```

### Pre-commit Hook

sqlsafe ships a [pre-commit](https://pre-commit.com) hook. Add to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/alikesk222/sqlsafe
    rev: v1.0.0
    hooks:
      - id: sqlsafe
```

Then `pre-commit install`. Every staged `.sql` file is scanned, and the commit
is blocked on HIGH or CRITICAL findings. pre-commit builds and caches the
environment itself — no global install needed.

Tune the threshold with `args`:

```yaml
      - id: sqlsafe
        args: ["--fail-on", "MEDIUM"]
```

---

## Python API

```python
from sqlsafe.analyzer import analyze_query, analyze_file

# Analyze a single query
result = analyze_query("SELECT * FROM users WHERE id='1' OR 1=1--")
print(result.score)       # 9
print(result.risk_label)  # CRITICAL
for f in result.findings:
    print(f.pattern_id, f.name, f.severity)

# Analyze a file
results = analyze_file("queries.sql")
for r in results:
    if r.score >= 7:
        print(f"[{r.risk_label}] {r.source}")
```

---

## Development

```bash
git clone https://github.com/alikesk222/sqlsafe
cd sqlsafe
pip install -e ".[dev]"
pytest tests/ -v
```

---

## License

MIT © [Ali Kesik](https://github.com/alikesk222)

---

## Related Projects

- [recon-toolkit](https://github.com/alikesk222/recon-toolkit) — passive recon automation
- [gitclean](https://github.com/alikesk222/gitclean) — scan git history for leaked secrets
- [phishguard-checker](https://github.com/alikesk222/phishguard-checker) — phishing URL detection
