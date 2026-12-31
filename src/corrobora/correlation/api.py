"""Public API for program-execution corroboration and the correlation rules.

For programs that use Corrobora as a library (for example a
crush-analyze module)::

    from datetime import timedelta
    from corrobora.correlation.api import corroborate_case

    document = corroborate_case("C:/cases/case001", timedelta(seconds=300))
    for finding in document["findings"]:
        print(finding["subject"], finding["status"])

:func:`corroborate_case` returns the same document that
``corrobora-corroborate --format json`` writes (``format_version`` 1,
described in :mod:`corrobora.correlation.json_report`), as Python data,
so ``json.dumps`` of it matches the command's output. It does not print,
write files, exit the process, or configure logging; parser warnings go
to the ``corrobora`` loggers as usual.

The correlation window is required and has no default: there is no
validated value, so the caller has to choose it, and the document
records it as ``window_seconds``.

:func:`analyze_case` runs the correlation rules (Prefetch vs EVTX,
persistence without execution, Prefetch hash mismatch, EVTX record gaps,
MFT timestomping) and returns the same document that
``corrobora-case --analyze --format json`` writes (``report``
``"rule_findings"``, described in :mod:`corrobora.rules.json_report`)::

    from corrobora.correlation.api import analyze_case

    document = analyze_case("C:/cases/case001")
    for finding in document["findings"]:
        print(finding["severity"], finding["rule"], finding["description"])
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from os import PathLike, fspath
from typing import Any

from corrobora.correlation.cli import correlate_downloads, correlate_subjects, load_case_evidence
from corrobora.correlation.json_report import FORMAT_VERSION, build_json_document
from corrobora.parsers.case_ingest import InvalidCasePathError
from corrobora.parsers.extracted_files import extracted_files_removed
from corrobora.rules.json_report import analyze_case_document

__all__ = ["FORMAT_VERSION", "InvalidCasePathError", "analyze_case", "corroborate_case"]


@extracted_files_removed()
def corroborate_case(  # pylint: disable=too-many-arguments  # keyword-only options
    case: str | PathLike[str],
    window: timedelta,
    *,
    subjects: Sequence[str] | None = None,
    all_evtx: bool = False,
    relative_paths: bool = True,
    hindsight: Sequence[str | PathLike[str]] = (),
) -> dict[str, Any]:
    """Assess whether a case's sources corroborate program execution.

    Args:
        case: A case folder, a ``.zip`` of one, or a disk image.
        window: The correlation window: the maximum spread between
            start times counted as agreeing. Must be a positive whole
            number of seconds, as on the command line.
        subjects: Programs to assess (e.g. ``"powershell.exe"`` or a
            full path), or ``None`` for every program with execution
            evidence. Requested programs without evidence are listed in
            ``subjects_without_evidence``.
        all_evtx: Parse every ``.evtx`` file, not only Security and
            Sysmon logs.
        relative_paths: Give every path relative to the case with ``/``
            separators, so the result does not depend on where the case
            is (the command's ``--relative-paths``). On by default here,
            since a library caller often runs on a temporary copy.
            Hindsight files are then given by name only.
        hindsight: Hindsight JSONL files (the command's ``--hindsight``).
            When given, the document also has the download keys
            described in :mod:`corrobora.correlation.json_report`. A file
            that cannot be read is listed in ``hindsight_failed``.

    Returns:
        The JSON document, as Python data made only of JSON types.

    Raises:
        ValueError: If ``window`` is not a positive whole number of
            seconds.
        InvalidCasePathError: If the case cannot be loaded.
    """
    seconds = window.total_seconds()
    if seconds <= 0 or seconds != int(seconds):
        raise ValueError(f"window must be a positive whole number of seconds, got {window}")
    hindsight_paths = [fspath(path) for path in hindsight]
    loaded = load_case_evidence(
        fspath(case),
        relative_paths=relative_paths,
        all_evtx=all_evtx,
        hindsight_paths=hindsight_paths,
    )
    findings, missing = correlate_subjects(loaded.collection, window, subjects)
    downloads = None
    if loaded.collection.hindsight_requested:
        downloads = correlate_downloads(loaded.collection, subjects)
    return build_json_document(
        loaded.label,
        window,
        loaded.collection,
        loaded.mft_count,
        findings=findings,
        subjects_without_evidence=missing,
        downloads=downloads,
    )


@extracted_files_removed()
def analyze_case(case: str | PathLike[str], *, relative_paths: bool = True) -> dict[str, Any]:
    """Run the correlation rules on a case.

    Args:
        case: A case folder, a ``.zip`` of one, or a disk image.
        relative_paths: Give every path, including paths in finding
            text, relative to the case with ``/`` separators (the
            command's ``--relative-paths``). On by default here, as for
            :func:`corroborate_case`.

    Returns:
        The JSON document, as Python data made only of JSON types.

    Raises:
        InvalidCasePathError: If the case cannot be loaded.
    """
    return analyze_case_document(fspath(case), relative_paths=relative_paths)
