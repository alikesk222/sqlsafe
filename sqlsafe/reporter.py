"""
Output formatters: terminal (rich), JSON, and plain text.
"""

from __future__ import annotations

import json
import sys
from typing import List

from .analyzer import AnalysisResult

try:
    from rich.console import Console
    from rich.table import Table
    from rich import box
    from rich.panel import Panel
    from rich.text import Text

    _RICH = True
except ImportError:
    _RICH = False


RISK_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "SAFE": "green",
}

_UNICODE_RISK_ICONS = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
    "SAFE": "✅",
}

_ASCII_RISK_ICONS = {
    "CRITICAL": "[!!]",
    "HIGH": "[!]",
    "MEDIUM": "[*]",
    "LOW": "[-]",
    "SAFE": "[ok]",
}


def _stdout_supports(text: str) -> bool:
    """True if the current stdout encoding can represent `text`."""
    encoding = getattr(sys.stdout, "encoding", None)
    if not encoding:
        return False
    try:
        text.encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return False
    return True


# Windows consoles frequently run a legacy codepage (cp1252, cp1254, ...) that
# cannot encode these emoji. Falling back to ASCII keeps the output readable
# instead of mangled — see also _configure_output_encoding() in cli.py, which
# stops any remaining unencodable character from raising.
RISK_ICONS = (
    _UNICODE_RISK_ICONS
    if _stdout_supports("".join(_UNICODE_RISK_ICONS.values()))
    else _ASCII_RISK_ICONS
)


def _color_label(label: str) -> str:
    """Return a rich markup colored risk label."""
    color = RISK_COLORS.get(label, "white")
    icon = RISK_ICONS.get(label, "")
    return f"[{color}]{icon} {label}[/{color}]"


def print_results_rich(results: List[AnalysisResult], verbose: bool = False) -> None:
    console = Console()

    for result in results:
        source_label = result.source or "<query>"
        risk_col = RISK_COLORS.get(result.risk_label, "white")

        header = Text()
        header.append(f"\n  {RISK_ICONS.get(result.risk_label, '')} ", style=risk_col)
        header.append(source_label, style="bold white")
        header.append(f"  Score: ", style="dim")
        header.append(f"{result.score}/10", style=f"bold {risk_col}")
        header.append(f"  Risk: ", style="dim")
        header.append(result.risk_label, style=f"bold {risk_col}")
        header.append(f"  Findings: {len(result.findings)}", style="dim")

        console.print(header)

        if not result.findings:
            console.print("  [green]No vulnerabilities detected.[/green]\n")
            continue

        tbl = Table(
            box=box.ROUNDED,
            show_header=True,
            header_style="bold cyan",
            expand=False,
            padding=(0, 1),
        )
        # No fixed widths: the six columns used to sum to ~120 chars, so on an
        # 80-column terminal rich squeezed them and truncated "CRITICAL" to
        # "C…". Letting rich size them keeps the risk level legible, which is
        # the whole point when this runs as a pre-commit hook.
        tbl.add_column("ID", style="dim", no_wrap=True)
        tbl.add_column("Category")
        tbl.add_column("Name")
        tbl.add_column("Sev", justify="center", no_wrap=True)
        tbl.add_column("Risk", no_wrap=True)
        tbl.add_column("Match", overflow="fold")

        for f in result.findings:
            rc = RISK_COLORS.get(f.risk_label, "white")
            line_info = f" (L{f.line_number})" if f.line_number else ""
            tbl.add_row(
                f.pattern_id,
                f.category,
                f.name,
                f"[{rc}]{f.severity}[/{rc}]",
                f"[{rc}]{f.risk_label}[/{rc}]",
                f.matched_text[:40] + line_info,
            )

        console.print(tbl)

        if verbose:
            for f in result.findings:
                rc = RISK_COLORS.get(f.risk_label, "white")
                panel_content = (
                    f"[bold]Description:[/bold] {f.description}\n"
                    f"[bold]Remediation:[/bold] [green]{f.remediation}[/green]"
                )
                console.print(
                    Panel(
                        panel_content,
                        title=f"[{rc}]{f.pattern_id} - {f.name}[/{rc}]",
                        border_style=rc,
                        expand=False,
                    )
                )
        console.print()


def print_results_plain(results: List[AnalysisResult]) -> None:
    for result in results:
        print(f"{'='*60}")
        print(f"Source : {result.source or '<query>'}")
        print(f"Score  : {result.score}/10")
        print(f"Risk   : {result.risk_label}")
        print(f"Findings: {len(result.findings)}")
        for f in result.findings:
            line_info = f" (line {f.line_number})" if f.line_number else ""
            print(
                f"  [{f.pattern_id}] {f.name} | sev={f.severity} | "
                f"match='{f.matched_text[:40]}'{line_info}"
            )
        print()


def print_results_json(results: List[AnalysisResult]) -> None:
    output = [r.to_dict() for r in results]
    print(json.dumps(output, indent=2, ensure_ascii=False))


def print_summary(results: List[AnalysisResult]) -> None:
    """Print an aggregated summary across all analyzed queries/files."""
    if not _RICH:
        _print_summary_plain(results)
        return

    console = Console()

    total = len(results)
    by_risk: dict = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SAFE": 0}
    total_findings = 0
    for r in results:
        by_risk[r.risk_label] = by_risk.get(r.risk_label, 0) + 1
        total_findings += len(r.findings)

    lines = [f"[bold]Queries analyzed:[/bold] {total}   [bold]Total findings:[/bold] {total_findings}"]
    for label, count in by_risk.items():
        if count:
            rc = RISK_COLORS.get(label, "white")
            icon = RISK_ICONS.get(label, "")
            lines.append(f"  [{rc}]{icon} {label}: {count}[/{rc}]")

    console.print(Panel("\n".join(lines), title="[bold]sqlsafe - Summary[/bold]", border_style="cyan"))


def _print_summary_plain(results: List[AnalysisResult]) -> None:
    total = len(results)
    by_risk: dict = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SAFE": 0}
    for r in results:
        by_risk[r.risk_label] = by_risk.get(r.risk_label, 0) + 1
    print(f"\n=== sqlsafe Summary ===")
    print(f"Queries analyzed: {total}")
    for label, count in by_risk.items():
        if count:
            print(f"  {label}: {count}")
