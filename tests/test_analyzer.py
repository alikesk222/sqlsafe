"""
Tests for sqlsafe analyzer core.
"""

import pytest
from sqlsafe.analyzer import analyze_query, analyze_string


# ── Safe queries ───────────────────────────────────────────────────────────────

def test_safe_parameterized():
    result = analyze_query("SELECT * FROM users WHERE id = %s")
    assert result.score == 0
    assert result.risk_label == "SAFE"
    assert result.findings == []


def test_safe_simple_select():
    result = analyze_query("SELECT name, email FROM customers ORDER BY name ASC")
    assert result.score == 0
    assert result.risk_label == "SAFE"


# ── Tautology ─────────────────────────────────────────────────────────────────

def test_tautology_or_1_eq_1():
    result = analyze_query("SELECT * FROM users WHERE id='1' OR 1=1")
    assert result.score > 0
    ids = [f.pattern_id for f in result.findings]
    assert "TAUT_001" in ids


def test_tautology_or_quoted():
    result = analyze_query("SELECT * FROM users WHERE name='admin' OR 'a'='a'")
    ids = [f.pattern_id for f in result.findings]
    assert "TAUT_001" in ids


# ── Comment injection ─────────────────────────────────────────────────────────

def test_comment_double_dash():
    result = analyze_query("SELECT * FROM users WHERE id='1'--")
    ids = [f.pattern_id for f in result.findings]
    assert "CMNT_001" in ids


def test_comment_hash():
    result = analyze_query("SELECT * FROM users WHERE id='1'#")
    ids = [f.pattern_id for f in result.findings]
    assert "CMNT_001" in ids


def test_comment_block():
    result = analyze_query("SELECT * FROM users WHERE id='1' /*comment*/")
    ids = [f.pattern_id for f in result.findings]
    assert "CMNT_001" in ids


# ── UNION-based ───────────────────────────────────────────────────────────────

def test_union_select():
    result = analyze_query("SELECT id FROM products WHERE id=1 UNION SELECT username FROM users")
    assert result.score == 10
    ids = [f.pattern_id for f in result.findings]
    assert "UNION_001" in ids


# ── Time-based blind ──────────────────────────────────────────────────────────

def test_sleep_injection():
    result = analyze_query("SELECT * FROM users WHERE id=1 AND SLEEP(5)")
    ids = [f.pattern_id for f in result.findings]
    assert "BLIND_001" in ids


def test_waitfor_delay():
    result = analyze_query("'; WAITFOR DELAY '0:0:5'--")
    ids = [f.pattern_id for f in result.findings]
    assert "BLIND_001" in ids


# ── Stacked queries ───────────────────────────────────────────────────────────

def test_stacked_drop():
    result = analyze_query("SELECT * FROM users; DROP TABLE users--")
    ids = [f.pattern_id for f in result.findings]
    assert "STACK_001" in ids
    assert "DDL_001" in ids


def test_stacked_insert():
    result = analyze_query("SELECT 1; INSERT INTO admins VALUES ('hacker','pass')")
    ids = [f.pattern_id for f in result.findings]
    assert "STACK_001" in ids


# ── DDL / Destructive ─────────────────────────────────────────────────────────

def test_drop_table():
    result = analyze_query("DROP TABLE users")
    assert result.risk_label in ("CRITICAL",)
    ids = [f.pattern_id for f in result.findings]
    assert "DDL_001" in ids


def test_truncate():
    result = analyze_query("TRUNCATE TABLE sessions")
    ids = [f.pattern_id for f in result.findings]
    assert "DDL_002" in ids


# ── System execution ──────────────────────────────────────────────────────────

def test_xp_cmdshell():
    result = analyze_query("EXEC xp_cmdshell('whoami')")
    assert result.score == 10
    ids = [f.pattern_id for f in result.findings]
    assert "SYS_001" in ids


def test_exec_dynamic():
    result = analyze_query("EXECUTE('SELECT * FROM ' + @tbl)")
    ids = [f.pattern_id for f in result.findings]
    assert "SYS_002" in ids


# ── Information gathering ─────────────────────────────────────────────────────

def test_information_schema():
    result = analyze_query("SELECT table_name FROM INFORMATION_SCHEMA.TABLES")
    ids = [f.pattern_id for f in result.findings]
    assert "INFO_001" in ids


def test_version_function():
    result = analyze_query("SELECT @@version")
    ids = [f.pattern_id for f in result.findings]
    assert "INFO_003" in ids


# ── Evasion techniques ────────────────────────────────────────────────────────

def test_char_evasion():
    result = analyze_query("SELECT CHAR(65) + CHAR(68) + CHAR(77) + CHAR(73) + CHAR(78)")
    ids = [f.pattern_id for f in result.findings]
    assert "EVAD_001" in ids


def test_hex_evasion():
    result = analyze_query("SELECT * FROM users WHERE name=0x61646d696e")
    ids = [f.pattern_id for f in result.findings]
    assert "EVAD_002" in ids


# ── Scoring logic ─────────────────────────────────────────────────────────────

def test_score_capped_at_10():
    """Multiple critical patterns should not exceed score of 10."""
    result = analyze_query(
        "SELECT * FROM users WHERE id=1 UNION SELECT 1,2 FROM INFORMATION_SCHEMA.TABLES; DROP TABLE users--"
    )
    assert result.score <= 10


def test_multi_category_bonus():
    """Multiple unique categories should increase score."""
    single = analyze_query("SELECT * FROM users WHERE id=1 OR 1=1")
    multi = analyze_query(
        "SELECT * FROM users WHERE id=1 OR 1=1 UNION SELECT 1 FROM x; DROP TABLE y--"
    )
    assert multi.score >= single.score


# ── analyze_string wrapper ────────────────────────────────────────────────────

def test_analyze_string_label():
    result = analyze_string("SELECT 1", label="my-query")
    assert result.source == "my-query"
    assert result.risk_label == "SAFE"


# ── to_dict ───────────────────────────────────────────────────────────────────

def test_to_dict_keys():
    result = analyze_query("SELECT * FROM users WHERE id=1 OR 1=1")
    d = result.to_dict()
    assert "score" in d
    assert "risk_label" in d
    assert "findings" in d
    assert isinstance(d["findings"], list)
