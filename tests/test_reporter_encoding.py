"""
Regression tests for legacy-console output.

A Windows console running cp1252/cp1254 cannot encode the emoji status icons
or the banner's box-drawing characters. Before these guards, `sqlsafe --help`
and even a clean scan died with UnicodeEncodeError and exited non-zero, which
made the pre-commit hook reject every commit.
"""

import io
import subprocess
import sys

from click.testing import CliRunner

from sqlsafe.cli import _configure_output_encoding, cli
from sqlsafe.reporter import (
    _ASCII_RISK_ICONS,
    _UNICODE_RISK_ICONS,
    _stdout_supports,
)


def test_ascii_fallback_icons_are_pure_ascii():
    for icon in _ASCII_RISK_ICONS.values():
        icon.encode("ascii")  # raises if a non-ASCII glyph sneaks back in


def test_ascii_and_unicode_icon_sets_cover_the_same_labels():
    assert set(_ASCII_RISK_ICONS) == set(_UNICODE_RISK_ICONS)


def test_stdout_supports_rejects_a_legacy_codepage(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="cp1254")
    monkeypatch.setattr(sys, "stdout", stream)
    assert _stdout_supports("".join(_UNICODE_RISK_ICONS.values())) is False


def test_stdout_supports_accepts_utf8(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    monkeypatch.setattr(sys, "stdout", stream)
    assert _stdout_supports("".join(_UNICODE_RISK_ICONS.values())) is True


def test_stdout_supports_handles_a_stream_without_encoding(monkeypatch):
    class NoEncoding:
        encoding = None

    monkeypatch.setattr(sys, "stdout", NoEncoding())
    assert _stdout_supports("x") is False


def test_configure_output_encoding_is_safe_on_odd_streams(monkeypatch):
    class Hostile:
        encoding = "cp1254"

        def reconfigure(self, **kwargs):
            raise ValueError("nope")

    monkeypatch.setattr(sys, "stdout", Hostile())
    monkeypatch.setattr(sys, "stderr", Hostile())
    _configure_output_encoding()  # must swallow the error


def test_help_exits_zero():
    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0


def _run_in_cp1254(args, cwd):
    """Run the real console script with a legacy codepage forced on stdout."""
    return subprocess.run(
        [sys.executable, "-m", "sqlsafe.cli", *args],
        cwd=str(cwd),
        capture_output=True,
        env={"PYTHONIOENCODING": "cp1254", "PATH": ""},
    )


def test_clean_file_exits_zero_under_a_legacy_codepage(tmp_path):
    safe = tmp_path / "safe.sql"
    safe.write_text("SELECT id FROM users WHERE id = %s;\n", encoding="utf-8")

    proc = _run_in_cp1254(["scan", "safe.sql"], tmp_path)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")


def test_risky_file_still_exits_one_under_a_legacy_codepage(tmp_path):
    risky = tmp_path / "risky.sql"
    risky.write_text("SELECT * FROM t WHERE a=1 OR 1=1;\n", encoding="utf-8")

    proc = _run_in_cp1254(["scan", "risky.sql"], tmp_path)
    assert proc.returncode == 1
