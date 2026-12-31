"""Run the real Semgrep CLI against ``rules/agent-security.yml``.

Annotations in ``rules/agent-security.test.py`` are the source of truth: these
tests check ``semgrep test``, compare the exact JSON findings per line, ensure
every rule has positive coverage, and confirm the guarded package is clean.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules"
RULES_FILE = RULES_DIR / "agent-security.yml"
SAMPLE_FILE = RULES_DIR / "agent-security.test.py"
SOURCE_DIR = ROOT / "src" / "redoubt"

ANNOTATION_RE = re.compile(r"#\s*(ruleid|ok):\s*([A-Za-z0-9_-]+)\s*$")
RULE_ID_RE = re.compile(r"^\s*-\s*id:\s*([A-Za-z0-9_-]+)\s*$", re.MULTILINE)


def _semgrep() -> str:
    candidate = shutil.which("semgrep")
    if candidate:
        return candidate
    exe = Path(sys.executable).with_name("semgrep.exe" if os.name == "nt" else "semgrep")
    if exe.exists():
        return str(exe)
    raise AssertionError(
        "semgrep executable not found; install dev dependencies (python -m pip install semgrep)"
    )


def _run_semgrep(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "SEMGREP_SEND_METRICS": "off", "PYTHONIOENCODING": "utf-8"}
    return subprocess.run(
        [_semgrep(), *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=240,
        check=False,
    )


def _json_scan(config: Path, target: Path) -> dict:
    proc = _run_semgrep(
        [
            "scan",
            "--json",
            "--metrics",
            "off",
            "--no-rewrite-rule-ids",
            "--config",
            str(config),
            str(target),
        ]
    )
    # Semgrep exits 1 when findings exist; any other failure is a hard error.
    assert proc.returncode in (0, 1), (
        f"semgrep scan failed with exit {proc.returncode}:\n{proc.stdout}\n{proc.stderr}"
    )
    data = json.loads(proc.stdout)
    assert data.get("errors") == [], f"semgrep reported errors: {data.get('errors')}"
    return data


def test_semgrep_rule_tests_pass() -> None:
    proc = _run_semgrep(["test", str(RULES_DIR)])
    output = proc.stdout + proc.stderr
    assert proc.returncode == 0, f"semgrep test failed:\n{output}"
    assert "All tests passed" in output
    assert "4/4" in output


def test_annotated_expectations_match_semgrep_findings() -> None:
    expected_ruleid: set[tuple[int, str]] = set()
    expected_ok: set[tuple[int, str]] = set()
    lines = SAMPLE_FILE.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, start=1):
        match = ANNOTATION_RE.search(line)
        if not match:
            continue
        kind, rule_id = match.groups()
        target_line = lineno + 1
        if kind == "ruleid":
            expected_ruleid.add((target_line, rule_id))
        else:
            expected_ok.add((target_line, rule_id))

    data = _json_scan(RULES_FILE, SAMPLE_FILE)
    actual = {(int(result["start"]["line"]), result["check_id"]) for result in data["results"]}
    assert actual == expected_ruleid
    assert actual.isdisjoint(expected_ok)

    declared_rules = set(RULE_ID_RE.findall(RULES_FILE.read_text(encoding="utf-8")))
    annotated_rules = {rule_id for _, rule_id in expected_ruleid}
    assert declared_rules == annotated_rules
    assert len(declared_rules) == 4


def test_semgrep_reports_zero_findings_on_guarded_source() -> None:
    data = _json_scan(RULES_FILE, SOURCE_DIR)
    assert data["results"] == []
    assert len(data["paths"]["scanned"]) >= 8
