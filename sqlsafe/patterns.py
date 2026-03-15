"""
SQL Injection pattern definitions with severity weights.
Each pattern has: name, regex, severity (1-10), category, description.
"""

import re

SQLI_PATTERNS = [
    # ── Tautology / Always-True ─────────────────────────────────────────────
    {
        "id": "TAUT_001",
        "name": "Always-True Tautology",
        "pattern": re.compile(
            r"(\bOR\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?|\bOR\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?)",
            re.IGNORECASE,
        ),
        "severity": 9,
        "category": "Tautology",
        "description": "Always-true condition (OR 1=1) used to bypass WHERE clauses.",
        "remediation": "Use parameterized queries / prepared statements.",
    },
    {
        "id": "TAUT_002",
        "name": "Always-True Boolean Short-circuit",
        "pattern": re.compile(
            r"(\bAND\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+['\"]?|\bAND\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?)",
            re.IGNORECASE,
        ),
        "severity": 7,
        "category": "Tautology",
        "description": "AND-based tautology may short-circuit logic.",
        "remediation": "Use parameterized queries / prepared statements.",
    },
    # ── Comment Injection ───────────────────────────────────────────────────
    {
        "id": "CMNT_001",
        "name": "Inline Comment Terminator",
        "pattern": re.compile(r"(--|#|\/\*)", re.IGNORECASE),
        "severity": 8,
        "category": "Comment Injection",
        "description": "SQL comment sequences can truncate the original query.",
        "remediation": "Strip or escape comment characters from user input.",
    },
    # ── UNION-Based ─────────────────────────────────────────────────────────
    {
        "id": "UNION_001",
        "name": "UNION SELECT Injection",
        "pattern": re.compile(r"\bUNION\b.{0,30}\bSELECT\b", re.IGNORECASE | re.DOTALL),
        "severity": 10,
        "category": "UNION-Based",
        "description": "UNION SELECT used to extract data from other tables.",
        "remediation": "Use parameterized queries; validate and whitelist column names.",
    },
    # ── Blind Injection ─────────────────────────────────────────────────────
    {
        "id": "BLIND_001",
        "name": "Time-Based Blind (SLEEP/WAITFOR)",
        "pattern": re.compile(
            r"(\bSLEEP\s*\(|\bWAITFOR\s+DELAY\b|\bPG_SLEEP\s*\(|\bDBMS_PIPE\.RECEIVE_MESSAGE\b)",
            re.IGNORECASE,
        ),
        "severity": 10,
        "category": "Blind Injection",
        "description": "Time-delay functions used for blind SQLi to infer data.",
        "remediation": "Never allow raw SQL functions in user-supplied input.",
    },
    {
        "id": "BLIND_002",
        "name": "Boolean-Based Blind (CASE/IF)",
        "pattern": re.compile(
            r"(\bCASE\b.{0,50}\bWHEN\b|\bIF\s*\(.{0,100}\bSELECT\b)",
            re.IGNORECASE | re.DOTALL,
        ),
        "severity": 8,
        "category": "Blind Injection",
        "description": "Conditional expressions used for boolean-based blind injection.",
        "remediation": "Use parameterized queries; avoid dynamic SQL construction.",
    },
    # ── Stacked Queries ─────────────────────────────────────────────────────
    {
        "id": "STACK_001",
        "name": "Stacked Query (Semicolon)",
        "pattern": re.compile(r";\s*(SELECT|INSERT|UPDATE|DELETE|DROP|EXEC|CALL)", re.IGNORECASE),
        "severity": 10,
        "category": "Stacked Queries",
        "description": "Semicolon terminates query; second query injected.",
        "remediation": "Use parameterized queries; disallow multiple statements.",
    },
    # ── DDL / Destructive ───────────────────────────────────────────────────
    {
        "id": "DDL_001",
        "name": "DROP Statement",
        "pattern": re.compile(r"\bDROP\s+(TABLE|DATABASE|INDEX|VIEW|PROCEDURE)\b", re.IGNORECASE),
        "severity": 10,
        "category": "Destructive DDL",
        "description": "DROP statement can destroy database objects.",
        "remediation": "Never allow DDL statements in user-supplied input.",
    },
    {
        "id": "DDL_002",
        "name": "TRUNCATE Statement",
        "pattern": re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
        "severity": 10,
        "category": "Destructive DDL",
        "description": "TRUNCATE deletes all rows from a table.",
        "remediation": "Never allow DDL statements in user-supplied input.",
    },
    {
        "id": "DDL_003",
        "name": "ALTER Statement",
        "pattern": re.compile(r"\bALTER\s+(TABLE|DATABASE|VIEW)\b", re.IGNORECASE),
        "severity": 8,
        "category": "Destructive DDL",
        "description": "ALTER can modify table structure.",
        "remediation": "Never allow DDL statements in user-supplied input.",
    },
    # ── System / Privilege Escalation ───────────────────────────────────────
    {
        "id": "SYS_001",
        "name": "xp_cmdshell (MSSQL)",
        "pattern": re.compile(r"\bxp_cmdshell\b", re.IGNORECASE),
        "severity": 10,
        "category": "System Execution",
        "description": "xp_cmdshell executes OS commands via SQL Server.",
        "remediation": "Disable xp_cmdshell; never expose to user input.",
    },
    {
        "id": "SYS_002",
        "name": "EXEC / EXECUTE",
        "pattern": re.compile(r"\b(EXEC|EXECUTE)\s*\(", re.IGNORECASE),
        "severity": 9,
        "category": "System Execution",
        "description": "Dynamic EXEC/EXECUTE can run arbitrary SQL.",
        "remediation": "Use sp_executesql with parameters instead of EXEC.",
    },
    {
        "id": "SYS_003",
        "name": "LOAD_FILE / INTO OUTFILE (MySQL)",
        "pattern": re.compile(r"\b(LOAD_FILE|INTO\s+OUTFILE|INTO\s+DUMPFILE)\b", re.IGNORECASE),
        "severity": 10,
        "category": "File System Access",
        "description": "MySQL file read/write functions can access the filesystem.",
        "remediation": "Revoke FILE privilege; never expose to user input.",
    },
    {
        "id": "SYS_004",
        "name": "GRANT / REVOKE",
        "pattern": re.compile(r"\b(GRANT|REVOKE)\b.{0,30}\bON\b", re.IGNORECASE),
        "severity": 9,
        "category": "Privilege Escalation",
        "description": "GRANT/REVOKE can escalate database privileges.",
        "remediation": "Never allow privilege statements in user-supplied input.",
    },
    # ── Information Gathering ────────────────────────────────────────────────
    {
        "id": "INFO_001",
        "name": "Information Schema Access",
        "pattern": re.compile(r"\bINFORMATION_SCHEMA\b", re.IGNORECASE),
        "severity": 7,
        "category": "Information Gathering",
        "description": "INFORMATION_SCHEMA reveals table/column structure.",
        "remediation": "Restrict schema access; use parameterized queries.",
    },
    {
        "id": "INFO_002",
        "name": "System Table Access (sysobjects / pg_tables)",
        "pattern": re.compile(
            r"\b(sysobjects|syscolumns|pg_tables|pg_user|mysql\.user|sqlite_master)\b",
            re.IGNORECASE,
        ),
        "severity": 8,
        "category": "Information Gathering",
        "description": "Direct access to system catalog tables.",
        "remediation": "Restrict access to system tables.",
    },
    {
        "id": "INFO_003",
        "name": "Database Version Functions",
        "pattern": re.compile(
            r"(@@version\b|(?<!\w)version\s*\(\s*\)|(?<!\w)sqlite_version\s*\(\s*\))",
            re.IGNORECASE,
        ),
        "severity": 6,
        "category": "Information Gathering",
        "description": "Version functions reveal DBMS type and version.",
        "remediation": "Never allow function calls in user-supplied input.",
    },
    # ── String Manipulation / Evasion ───────────────────────────────────────
    {
        "id": "EVAD_001",
        "name": "CHAR() Encoding Evasion",
        "pattern": re.compile(r"\bCHAR\s*\(\s*\d+", re.IGNORECASE),
        "severity": 7,
        "category": "Evasion",
        "description": "CHAR() used to bypass string filters.",
        "remediation": "Use parameterized queries; do not rely on keyword blacklists.",
    },
    {
        "id": "EVAD_002",
        "name": "HEX / UNHEX Encoding",
        "pattern": re.compile(r"\b(0x[0-9a-fA-F]+|UNHEX\s*\()", re.IGNORECASE),
        "severity": 6,
        "category": "Evasion",
        "description": "Hex encoding used to bypass string-based filters.",
        "remediation": "Use parameterized queries; do not rely on keyword blacklists.",
    },
    {
        "id": "EVAD_003",
        "name": "String Concatenation Evasion (CONCAT/||)",
        "pattern": re.compile(r"(\bCONCAT\s*\(|'\s*\|\|\s*'|'\s*\+\s*')", re.IGNORECASE),
        "severity": 5,
        "category": "Evasion",
        "description": "String concatenation used to split keywords and evade filters.",
        "remediation": "Use parameterized queries.",
    },
    # ── Quote / Escape Manipulation ─────────────────────────────────────────
    {
        "id": "QUOT_001",
        "name": "Unbalanced Quote",
        "pattern": re.compile(r"(?<![\\])'"),
        "severity": 5,
        "category": "Quote Manipulation",
        "description": "Unescaped single quotes can break query structure.",
        "remediation": "Use parameterized queries; escape quotes properly.",
    },
    # ── Batch / Procedure ───────────────────────────────────────────────────
    {
        "id": "PROC_001",
        "name": "Stored Procedure Call",
        "pattern": re.compile(r"\b(CALL|sp_|xp_)\w+\s*\(", re.IGNORECASE),
        "severity": 7,
        "category": "Stored Procedure",
        "description": "Calls to stored procedures, including dangerous system procs.",
        "remediation": "Validate procedure names; use allowlists.",
    },
]


RISK_LEVELS = {
    "CRITICAL": (9, 10),
    "HIGH":     (7, 8),
    "MEDIUM":   (4, 6),
    "LOW":      (1, 3),
    "SAFE":     (0, 0),
}


def get_risk_label(score: int) -> str:
    for label, (lo, hi) in RISK_LEVELS.items():
        if lo <= score <= hi:
            return label
    return "SAFE"
