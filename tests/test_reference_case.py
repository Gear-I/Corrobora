"""The reference case is reproducible on every OS and Python version CI runs.

CI runs this on Windows, macOS, and Linux with Python 3.11-3.13, so these
tests are what back the claim in docs/reproducible-testing.md that anyone
gets byte-identical results.
"""

# pylint: disable=missing-function-docstring

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import zipfile
from datetime import timedelta
from pathlib import Path

from corrobora.correlation import cli
from corrobora.correlation.api import corroborate_case
from corrobora.correlation.json_report import dump_json_document
from corrobora.parsers.case_ingest import load_case
from corrobora.parsers.correlation_engine import build_context
from corrobora.rules.program_execution.prefetch_vs_evtx import PrefetchExecutionWithoutEvtxRule

_ROOT = Path(__file__).resolve().parent.parent
_MANIFEST = _ROOT / "tests" / "reference" / "case-1" / "manifest.json"


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, _ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    # Registered before running, since dataclasses look their module up by name.
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


build = _load_script("build_reference_case")
verify = _load_script("verify_reference_case")


def _manifest() -> dict:
    return json.loads(_MANIFEST.read_text(encoding="utf-8"))


def _build(tmp_path: Path) -> Path:
    target = tmp_path / _manifest()["case_file"]
    target.write_bytes(build.build_zip(build.case_files()))
    return target


def test_generator_output_matches_published_hash(tmp_path):
    data = _build(tmp_path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == _manifest()["case_sha256"]


def test_every_case_file_parses_cleanly(tmp_path):
    # Parser error text differs between operating systems, so the case must
    # contain nothing that fails to parse.
    collection = cli.collect_evidence(load_case(_build(tmp_path)))
    for source, info in collection.sources.items():
        assert not info.failed, (source, info.failed)
        assert info.parsed, source


def test_reference_outputs_are_byte_identical(tmp_path, capsys):
    exit_code = verify.main([str(_build(tmp_path)), "--manifest", str(_MANIFEST)])
    out = capsys.readouterr().out
    assert exit_code == 0, out
    assert "PASS: all" in out


def test_expected_outputs_match_manifest_hashes():
    manifest = _manifest()
    for run in manifest["runs"]:
        data = (_MANIFEST.parent / run["expected_output"]).read_bytes()
        assert b"\r" not in data, run["expected_output"]
        assert hashlib.sha256(data).hexdigest() == run["expected_output_sha256"], run["name"]


def test_public_api_matches_pinned_json(tmp_path):
    # corroborate_case() is documented as giving the same document as
    # --format json; json.dumps of it must equal the pinned output.
    run = next(r for r in _manifest()["runs"] if r["name"] == "json")
    assert run["args"] == ["--window", "30", "--relative-paths", "--format", "json"]
    document = corroborate_case(_build(tmp_path), timedelta(seconds=30))
    expected = (_MANIFEST.parent / run["expected_output"]).read_text(encoding="utf-8")
    assert dump_json_document(document) == expected


# The Prefetch-vs-EVTX rule's findings on the reference case, rendered with
# paths relative to the case. Regenerate after an intended change with
# CORROBORA_UPDATE_REFERENCE=1 (see docs/reproducible-testing.md).
_PREFETCH_VS_EVTX = _MANIFEST.parent / "expected-prefetch-vs-evtx.txt"


def _render_findings(findings, case_dir: Path) -> str:
    prefix = str(case_dir) + os.sep

    def relative(text: str) -> str:
        if prefix not in text:
            return text
        head, tail = text.split(prefix, 1)
        return head + tail.replace(os.sep, "/")

    lines = []
    for finding in findings:
        severity = finding.severity.value.upper()
        lines.append(f"[{severity}] {finding.rule_name} (score {finding.score})")
        lines.append(finding.description)
        lines.extend(f"  evidence: {relative(item)}" for item in finding.evidence)
        lines.extend(f"  source: {relative(path)}" for path in finding.source_paths)
        lines.append("")
    return "\n".join(lines)


def test_prefetch_vs_evtx_findings_match_pinned(tmp_path):
    # The case turns process-creation auditing on and off with Event ID
    # 4719, so the rule gives one MEDIUM finding (net.exe, run while
    # auditing was on) and one INFO finding (runs before it was turned on
    # or after it was turned off).
    with zipfile.ZipFile(_build(tmp_path)) as archive:
        archive.extractall(tmp_path / "case")
    case_dir = (tmp_path / "case" / build.CASE_NAME).resolve()
    artifacts = load_case(case_dir)
    context = build_context(
        evtx_paths=list(artifacts.evtx_paths),
        registry_paths=list(artifacts.registry_paths),
        prefetch_paths=list(artifacts.prefetch_paths),
    )
    findings = PrefetchExecutionWithoutEvtxRule().evaluate(context)
    actual = _render_findings(findings, case_dir)
    if os.environ.get("CORROBORA_UPDATE_REFERENCE"):
        _PREFETCH_VS_EVTX.write_bytes(actual.encode("utf-8"))
    expected = _PREFETCH_VS_EVTX.read_bytes().decode("utf-8")
    assert actual == expected
    assert [f.severity.value for f in findings] == ["medium", "info"]
