"""
Core SQL injection analysis engine.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional

from .patterns import SQLI_PATTERNS, get_risk_label


@dataclass
class Finding:
    pattern_id: str
    name: str
    category: str
    severity: int
    matched_text: str
    line_number: Optional[int]
    description: str
    remediation: str

    @property
    def risk_label(self) -> str:
        return get_risk_label(self.severity)


@dataclass
class AnalysisResult:
    query: str
    findings: List[Finding] = field(default_factory=list)
    score: int = 0
    risk_label: str = "SAFE"
    source: Optional[str] = None  # filename or label

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "score": self.score,
            "risk_label": self.risk_label,
            "findings_count": len(self.findings),
            "findings": [
                {
                    "id": f.pattern_id,
                    "name": f.name,
                    "category": f.category,
                    "severity": f.severity,
                    "risk": f.risk_label,
                    "matched": f.matched_text,
                    "line": f.line_number,
                    "description": f.description,
                    "remediation": f.remediation,
                }
                for f in self.findings
            ],
        }


def _calculate_score(findings: List[Finding]) -> int:
    """
    Score = min(10, highest_severity + bonus for multiple findings).
    Bonus: +1 for each additional unique category beyond the first (max +3).
    """
    if not findings:
        return 0
    max_sev = max(f.severity for f in findings)
    unique_cats = len({f.category for f in findings})
    bonus = min(3, unique_cats - 1)
    return min(10, max_sev + bonus)


def analyze_query(query: str, source: Optional[str] = None) -> AnalysisResult:
    """Analyze a single SQL query string and return an AnalysisResult."""
    findings: List[Finding] = []
    lines = query.splitlines()

    seen_ids: set = set()

    for pattern_def in SQLI_PATTERNS:
        regex: re.Pattern = pattern_def["pattern"]

        for line_no, line in enumerate(lines, start=1):
            for match in regex.finditer(line):
                pid = pattern_def["id"]
                matched = match.group(0)

                # De-duplicate by (pattern_id, matched_text) per query
                dedup_key = (pid, matched.lower().strip())
                if dedup_key in seen_ids:
                    continue
                seen_ids.add(dedup_key)

                findings.append(
                    Finding(
                        pattern_id=pid,
                        name=pattern_def["name"],
                        category=pattern_def["category"],
                        severity=pattern_def["severity"],
                        matched_text=matched,
                        line_number=line_no if len(lines) > 1 else None,
                        description=pattern_def["description"],
                        remediation=pattern_def["remediation"],
                    )
                )

    score = _calculate_score(findings)
    return AnalysisResult(
        query=query,
        findings=findings,
        score=score,
        risk_label=get_risk_label(score),
        source=source,
    )


def analyze_file(filepath: str) -> List[AnalysisResult]:
    """
    Parse a file containing SQL queries (separated by semicolons or blank lines)
    and analyze each one.
    """
    with open(filepath, "r", encoding="utf-8", errors="replace") as fh:
        content = fh.read()

    results = []

    # Split on semicolons (common SQL delimiter), keeping empty blocks away
    raw_queries = [q.strip() for q in content.split(";") if q.strip()]

    if not raw_queries:
        # Fallback: treat whole file as one query
        raw_queries = [content.strip()]

    for idx, query in enumerate(raw_queries, start=1):
        label = f"{filepath}:query#{idx}"
        result = analyze_query(query, source=label)
        results.append(result)

    return results


def analyze_string(sql: str, label: str = "<inline>") -> AnalysisResult:
    """Convenience wrapper for single-string analysis."""
    return analyze_query(sql, source=label)
