"""Public API for program-execution corroboration.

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
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import timedelta
from os import PathLike, fspath
from typing import Any

from corrobora.correlation.cli import correlate_subjects, load_case_evidence
from corrobora.correlation.json_report import FORMAT_VERSION, build_json_document
from corrobora.parsers.case_ingest import InvalidCasePathError

__all__ = ["FORMAT_VERSION", "InvalidCasePathError", "corroborate_case"]


def corroborate_case(
    case: str | PathLike[str],
    window: timedelta,
    *,
    subjects: Sequence[str] | None = None,
    all_evtx: bool = False,
    relative_paths: bool = True,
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
    loaded = load_case_evidence(fspath(case), relative_paths=relative_paths, all_evtx=all_evtx)
    findings, missing = correlate_subjects(loaded.collection, window, subjects)
    return build_json_document(
        loaded.label,
        window,
        loaded.collection,
        loaded.mft_count,
        findings=findings,
        subjects_without_evidence=missing,
    )
