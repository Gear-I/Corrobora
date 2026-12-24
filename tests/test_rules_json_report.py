"""Tests for the rules engine's JSON output (corrobora.rules.json_report).

The end-to-end output on the reference case is pinned byte for byte in
tests/reference/case-1/expected-rules.json (see test_reference_case.py).
"""

# pylint: disable=missing-function-docstring

from __future__ import annotations

from pathlib import Path

import pytest

from corrobora.correlation.paths import CasePathDisplay
from corrobora.parsers import case_ingest
from corrobora.parsers.case_ingest import DiscoveredArtifacts
from corrobora.parsers.correlation_engine import CorrelationEngine
from corrobora.parsers.source_files import HASH_NOTES, ReadStatus, SourceFile
from corrobora.rules.base import (
    CorrelationContext,
    CorrelationFinding,
    CorrelationRule,
    Severity,
)
from corrobora.rules.json_report import FORMAT_VERSION, REPORT, build_rules_document

_EMPTY_CONTEXT = CorrelationContext(evtx_entries=(), registry_value_entries=(), prefetch_entries=())


class _FindingRule(CorrelationRule):  # pylint: disable=too-few-public-methods
    rule_name = "finds_something"
    category = "integrity"

    def __init__(self, finding: CorrelationFinding | None = None) -> None:
        self.finding = finding

    def evaluate(self, context: CorrelationContext) -> list[CorrelationFinding]:
        return [self.finding] if self.finding else []


class _BrokenRule(CorrelationRule):  # pylint: disable=too-few-public-methods
    rule_name = "always_fails"
    category = "integrity"

    def evaluate(self, context: CorrelationContext) -> list[CorrelationFinding]:
        raise RuntimeError("boom")


def _finding(description: str, evidence: tuple[str, ...], source_paths: tuple[str, ...]):
    return CorrelationFinding(
        rule_name="finds_something",
        severity=Severity.MEDIUM,
        description=description,
        evidence=evidence,
        source_paths=source_paths,
        score=40,
    )


def _artifacts(prefetch: tuple[str, ...] = ()) -> DiscoveredArtifacts:
    return DiscoveredArtifacts(
        evtx_paths=(), registry_paths=(), prefetch_paths=prefetch, mft_paths=(),
        unclassified_count=3,
    )


# --------------------------------------------------------------------------
# Engine: failed rules are recorded, not only logged
# --------------------------------------------------------------------------


def test_engine_records_a_failed_rule_and_runs_the_others():
    finding = _finding("found", (), ())
    engine = CorrelationEngine(rules=[_BrokenRule(), _FindingRule(finding)])

    findings = engine.run(_EMPTY_CONTEXT)

    assert findings == [finding]
    assert engine.rule_errors == [("always_fails", "boom")]


def test_engine_clears_rule_errors_between_runs():
    engine = CorrelationEngine(rules=[_BrokenRule()])
    engine.run(_EMPTY_CONTEXT)
    engine.rules = [_FindingRule()]

    engine.run(_EMPTY_CONTEXT)

    assert not engine.rule_errors


# --------------------------------------------------------------------------
# The document
# --------------------------------------------------------------------------


def test_document_shape_without_relative_paths():
    pf = str(Path("C:/case/Prefetch/A.EXE-12345678.pf"))
    finding = _finding(f"Prefetch '{pf}' ran", (f"Prefetch source: {pf}",), (pf,))
    rule = _FindingRule(finding)

    document = build_rules_document(
        "C:/case",
        _artifacts((pf,)),
        rules=[rule, _BrokenRule()],
        findings=[finding],
        rule_errors=[("always_fails", "boom")],
        source_files=[SourceFile(pf, "prefetch", ReadStatus.FAILED, None, "bad")],
    )

    assert document == {
        "format_version": FORMAT_VERSION,
        "report": REPORT,
        "case": "C:/case",
        "artifacts": {"evtx": [], "registry": [], "prefetch": [pf], "mft": []},
        "unclassified_files": 3,
        "source_files": [
            {"path": pf, "kind": "prefetch", "status": "failed", "sha256": None, "reason": "bad"}
        ],
        "unread_paths": [],
        "hash_note": HASH_NOTES["folder"],
        "rules": [
            {"rule": "finds_something", "category": "integrity"},
            {"rule": "always_fails", "category": "integrity"},
        ],
        "rule_errors": [{"rule": "always_fails", "error": "boom"}],
        "findings": [
            {
                "rule": "finds_something",
                "category": "integrity",
                "severity": "medium",
                "score": 40,
                "description": f"Prefetch '{pf}' ran",
                "evidence": [f"Prefetch source: {pf}"],
                "source_paths": [pf],
            }
        ],
    }


def test_relative_paths_rewrite_paths_inside_text(tmp_path):
    case = tmp_path / "case"
    pf = case / "C" / "Windows" / "Prefetch" / "A.EXE-12345678.pf"
    pf.parent.mkdir(parents=True)
    pf.touch()
    artifacts = _artifacts((str(pf),))
    finding = _finding(
        f"Prefetch '{pf}' ran", (f"Prefetch source: {pf}",), (str(pf),)
    )

    document = build_rules_document(
        "case",
        artifacts,
        rules=[_FindingRule(finding)],
        findings=[finding],
        rule_errors=[("finds_something", f"could not read {pf}")],
        display=CasePathDisplay(case, artifacts),
    )

    relative = "C/Windows/Prefetch/A.EXE-12345678.pf"
    assert document["artifacts"]["prefetch"] == [relative]
    [rendered] = document["findings"]
    assert rendered["description"] == f"Prefetch '{relative}' ran"
    assert rendered["evidence"] == [f"Prefetch source: {relative}"]
    assert rendered["source_paths"] == [relative]
    assert document["rule_errors"] == [
        {"rule": "finds_something", "error": f"could not read {relative}"}
    ]
    assert str(tmp_path) not in repr(document)


# --------------------------------------------------------------------------
# corrobora-case options
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ["--format", "json"],
        ["--relative-paths"],
        ["--analyze", "--output", "out.json"],
    ],
)
def test_json_options_need_analyze_and_json(tmp_path, args):
    with pytest.raises(SystemExit) as exc:
        case_ingest._main([str(tmp_path), *args])  # pylint: disable=protected-access
    assert exc.value.code == 2


def test_json_output_for_a_missing_case_exits_1(tmp_path):
    with pytest.raises(SystemExit) as exc:
        case_ingest._main(  # pylint: disable=protected-access
            [str(tmp_path / "missing"), "--analyze", "--format", "json"]
        )
    assert exc.value.code == 1
