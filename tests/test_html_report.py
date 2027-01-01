"""Unit tests for the HTML report, the order of findings and the sample ``$MFT``."""

# pylint: disable=missing-function-docstring
# Test function names are self-descriptive; per-test docstrings would
# just restate the name.

from __future__ import annotations

import hashlib
import subprocess
import sys

from corrobora.parsers.sample_mft import generate_sample_mft_bytes
from corrobora.rules.base import CorrelationFinding, Severity
from corrobora.rules.html_report import findings_to_html, sort_for_review


class TestFindingsToHtml:
    """Tests for findings_to_html(), including the Rule weight column."""

    def _make_finding(self, score: int, rule_name: str = "test_rule") -> CorrelationFinding:
        return CorrelationFinding(
            rule_name=rule_name,
            severity=Severity.HIGH,
            description="a test finding",
            evidence=("evidence line",),
            source_paths=("source.evtx",),
            score=score,
        )

    def test_weight_is_not_presented_as_a_score_or_percentage(self) -> None:
        html_doc = findings_to_html([self._make_finding(score=87)])

        assert "<th>Rule weight</th>" in html_doc
        assert "<th>Score</th>" not in html_doc
        assert "87%" not in html_doc
        assert "is not a probability" in html_doc

    def test_renders_each_finding_score_value(self) -> None:
        findings = [
            self._make_finding(score=87, rule_name="rule_a"),
            self._make_finding(score=12, rule_name="rule_b"),
        ]

        html_doc = findings_to_html(findings)

        assert "<td>87</td>" in html_doc
        assert "<td>12</td>" in html_doc

    def test_empty_findings_renders_placeholder_row(self) -> None:
        html_doc = findings_to_html([])

        assert '<tr><td colspan="6">No findings from the rules that ran on' in html_doc
        assert "could not be read" in html_doc

    def test_html_escapes_adversarial_description(self) -> None:
        finding = CorrelationFinding(
            rule_name="test_rule",
            severity=Severity.HIGH,
            description="<script>alert('xss')</script>",
            evidence=(),
            source_paths=(),
            score=50,
        )

        html_doc = findings_to_html([finding])

        assert "<script>" not in html_doc
        assert "&lt;script&gt;" in html_doc


def _finding(name: str, severity: Severity, score: int) -> CorrelationFinding:
    return CorrelationFinding(
        rule_name=name,
        severity=severity,
        description="",
        evidence=(),
        source_paths=(),
        score=score,
    )


def test_findings_are_sorted_by_severity_then_weight_and_ties_keep_their_order() -> None:
    findings = [
        _finding("info", Severity.INFO, 100),
        _finding("high_low_weight", Severity.HIGH, 10),
        _finding("tie_first", Severity.MEDIUM, 50),
        _finding("high_high_weight", Severity.HIGH, 90),
        _finding("tie_second", Severity.MEDIUM, 50),
        _finding("low", Severity.LOW, 100),
    ]

    assert [finding.rule_name for finding in sort_for_review(findings)] == [
        "high_high_weight",
        "high_low_weight",
        "tie_first",
        "tie_second",
        "low",
        "info",
    ]
    assert findings[0].rule_name == "info"  # The list passed in is not changed.


def test_sample_mft_bytes_are_unchanged() -> None:
    assert hashlib.sha256(generate_sample_mft_bytes()).hexdigest() == (
        "63c759d865dc3c493444e21f3d360b74d566866f7b759f05dbcf34e5736470df"
    )


def test_report_and_sample_need_no_gui_framework() -> None:
    # In a new process, since other tests have already loaded Tkinter here.
    code = (
        "import sys\n"
        "for name in ('PyQt5', 'PySide6', 'tkinter'):\n"
        "    sys.modules[name] = None\n"
        "from corrobora.parsers.sample_mft import generate_sample_mft_bytes\n"
        "from corrobora.rules.html_report import findings_to_html\n"
        "assert generate_sample_mft_bytes() and findings_to_html([])\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )

    assert result.returncode == 0, result.stderr
