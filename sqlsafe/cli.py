"""
sqlsafe CLI — entry point.
"""

from __future__ import annotations

import sys
from typing import List

import click

from . import __version__
from .analyzer import analyze_file, analyze_string, AnalysisResult
from .reporter import (
    print_results_rich,
    print_results_plain,
    print_results_json,
    print_summary,
    _RICH,
)


# ── Shared options ─────────────────────────────────────────────────────────────

def _common_options(f):
    f = click.option(
        "--format", "-f",
        "output_format",
        type=click.Choice(["rich", "plain", "json"], case_sensitive=False),
        default="rich",
        show_default=True,
        help="Output format.",
    )(f)
    f = click.option(
        "--verbose", "-v",
        is_flag=True,
        default=False,
        help="Show description and remediation for each finding.",
    )(f)
    f = click.option(
        "--min-score",
        type=click.IntRange(0, 10),
        default=0,
        show_default=True,
        help="Only report queries with score >= this value.",
    )(f)
    f = click.option(
        "--exit-code/--no-exit-code",
        default=True,
        show_default=True,
        help="Exit with code 1 if any finding is at or above --fail-on level.",
    )(f)
    f = click.option(
        "--fail-on",
        type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW"], case_sensitive=False),
        default="HIGH",
        show_default=True,
        help="Minimum risk level that triggers a non-zero exit code.",
    )(f)
    return f


# ── Main group ─────────────────────────────────────────────────────────────────

@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, "-V", "--version", prog_name="sqlsafe")
def cli():
    """
    \b
    ███████╗ ██████╗ ██╗      ███████╗ █████╗ ███████╗███████╗
    ██╔════╝██╔═══██╗██║      ██╔════╝██╔══██╗██╔════╝██╔════╝
    ███████╗██║   ██║██║      ███████╗███████║█████╗  █████╗
    ╚════██║██║▄▄ ██║██║      ╚════██║██╔══██║██╔══╝  ██╔══╝
    ███████║╚██████╔╝███████╗ ███████║██║  ██║██║     ███████╗
    ╚══════╝ ╚══▀▀═╝ ╚══════╝ ╚══════╝╚═╝  ╚═╝╚═╝     ╚══════╝

    SQL Injection Risk Analyzer — CI/CD ready.
    """


# ── `scan` subcommand ──────────────────────────────────────────────────────────

@cli.command("scan")
@click.argument("files", nargs=-1, type=click.Path(exists=True), required=True)
@_common_options
def scan(files, output_format, verbose, min_score, exit_code, fail_on):
    """Scan one or more SQL files for injection risks.

    \b
    Examples:
      sqlsafe scan query.sql
      sqlsafe scan queries/*.sql --format json
      sqlsafe scan login.sql --verbose --fail-on MEDIUM
    """
    all_results: List[AnalysisResult] = []
    for filepath in files:
        results = analyze_file(filepath)
        all_results.extend(results)

    _output_and_exit(all_results, output_format, verbose, min_score, exit_code, fail_on)


# ── `check` subcommand (inline / stdin) ───────────────────────────────────────

@cli.command("check")
@click.argument("sql", required=False)
@click.option("--stdin", "-", "from_stdin", is_flag=True, help="Read SQL from stdin.")
@click.option("--label", default="<inline>", help="Label for the query in output.")
@_common_options
def check(sql, from_stdin, label, output_format, verbose, min_score, exit_code, fail_on):
    """Check a single SQL string or stdin for injection risks.

    \b
    Examples:
      sqlsafe check "SELECT * FROM users WHERE id='1' OR 1=1--"
      echo "SELECT * FROM logs" | sqlsafe check --stdin
    """
    if from_stdin or (sql is None):
        if not sys.stdin.isatty():
            sql = sys.stdin.read()
        else:
            click.echo("Error: provide a SQL string as argument or use --stdin.", err=True)
            sys.exit(2)

    result = analyze_string(sql, label=label)
    _output_and_exit([result], output_format, verbose, min_score, exit_code, fail_on)


# ── Helper ─────────────────────────────────────────────────────────────────────

_RISK_ORDER = {"SAFE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _output_and_exit(
    results: List[AnalysisResult],
    output_format: str,
    verbose: bool,
    min_score: int,
    exit_code: bool,
    fail_on: str,
) -> None:
    # Filter by min_score
    filtered = [r for r in results if r.score >= min_score]

    if output_format == "json":
        print_results_json(filtered)
    elif output_format == "plain" or not _RICH:
        print_results_plain(filtered)
        print_summary(filtered)
    else:
        print_results_rich(filtered, verbose=verbose)
        print_summary(filtered)

    # Exit code logic
    if exit_code:
        fail_level = _RISK_ORDER.get(fail_on.upper(), 3)
        for r in filtered:
            if _RISK_ORDER.get(r.risk_label, 0) >= fail_level:
                sys.exit(1)

    sys.exit(0)


def _configure_output_encoding() -> None:
    """
    Stop a legacy console codepage from turning cosmetic glyphs into a crash.

    Windows terminals often run cp1252/cp1254, which cannot encode the box
    drawing characters in the banner or the status icons in reports. Without
    this, `sqlsafe --help` and even a clean scan exit non-zero with a
    UnicodeEncodeError — which would make the pre-commit hook reject every
    commit. Substituting an unrenderable glyph is always better than failing.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):
            pass


def main():
    _configure_output_encoding()
    cli()


if __name__ == "__main__":
    main()
