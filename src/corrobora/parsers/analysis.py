"""One run of the analysis, as the GUI starts it.

No window toolkit is needed here, so the analysis can be tested and used
without one.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from ..correlation.context import evidence_from_context
from ..correlation.program_execution import (
    ProgramExecutionFinding,
    correlate_all_program_execution,
)
from ..models.evidence import EvidenceRecord
from ..rules.app_corroboration import AppCorroboration, build_app_corroboration
from ..rules.base import CorrelationRule
from .correlation_engine import (
    CorrelationContext,
    CorrelationEngine,
    CorrelationFinding,
    build_context,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AnalysisOutcome:  # pylint: disable=too-many-instance-attributes
    """The result of a background analysis run.

    Attributes:
        findings: The correlation findings produced, if the run
            succeeded.
        context: The parsed artifact context the findings were
            generated from, if the run succeeded.
        app_corroboration: Per-application cross-artifact
            corroboration summaries, if the run succeeded.
        error: A description of what went wrong, if the run failed.
            ``None`` on success.
        execution_findings: Program-execution corroboration results, one
            per program with execution evidence. Empty if no correlation
            window was given.
        execution_evidence: The evidence records those results were
            computed from, for the per-program evidence listing.
        execution_window: The correlation window used, or ``None`` if
            program-execution corroboration was not run.
        rule_errors: ``(rule, error)`` for each rule that failed.
    """

    findings: tuple[CorrelationFinding, ...]
    context: CorrelationContext | None
    app_corroboration: tuple[AppCorroboration, ...]
    error: str | None
    execution_findings: tuple[ProgramExecutionFinding, ...] = ()
    execution_evidence: tuple[EvidenceRecord, ...] = ()
    execution_window: timedelta | None = None
    rule_errors: tuple[tuple[str, str], ...] = ()


def parse_window(text: str) -> timedelta | None | bool:
    """Parse the correlation-window field.

    Args:
        text: The field's contents.

    Returns:
        ``None`` if empty (skip program-execution corroboration), a
        positive :class:`timedelta` for a positive whole number of
        seconds, or ``False`` if the text is not valid.
    """
    text = text.strip()
    if not text:
        return None
    try:
        seconds = int(text)
    except ValueError:
        return False
    if seconds <= 0:
        return False
    return timedelta(seconds=seconds)


def run_analysis(  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
    evtx_paths: list[str | Path],
    registry_paths: list[str | Path],
    prefetch_paths: list[str | Path],
    mft_paths: list[str | Path],
    rules: list[CorrelationRule] | None = None,
    execution_window: timedelta | None = None,
    zip_paths: Sequence[str | Path] = (),
) -> AnalysisOutcome:
    """Parse the given artifact sources and run the correlation engine.

    This function has no GUI-framework dependency, so it can be unit
    tested directly with synthetic file paths. Delegates entirely to
    ``correlation_engine.build_context`` and
    ``correlation_engine.CorrelationEngine``, which handle all four
    artifact types (including MFT) as first-class citizens.

    Args:
        evtx_paths: Paths to ``.evtx`` files.
        registry_paths: Paths to registry hive files.
        prefetch_paths: Paths to ``.pf`` files and/or folders.
        mft_paths: Paths to raw ``$MFT`` files.
        rules: The correlation rules to run. Defaults to
            :data:`corrobora.rules.rule_registry.DEFAULT_RULES` (via
            :class:`CorrelationEngine`'s own default) if not provided.
        execution_window: The correlation window for program-execution
            corroboration. If ``None``, that analysis is skipped: the
            window has no validated default, so it runs only when the
            examiner chooses one. Evidence is extracted from the context
            already parsed for the rules, so no file is parsed twice.
        zip_paths: Paths to ZIP archives that may explain older creation
            times in the ``$MFT``.

    Returns:
        An :class:`AnalysisOutcome` describing the result.
    """
    try:
        context = build_context(
            evtx_paths=evtx_paths,
            registry_paths=registry_paths,
            prefetch_paths=prefetch_paths,
            mft_paths=mft_paths,
            zip_paths=zip_paths,
        )
        engine = CorrelationEngine(rules=rules)
        findings = tuple(engine.run(context))
        app_corroboration = tuple(build_app_corroboration(context))
        execution_findings: tuple[ProgramExecutionFinding, ...] = ()
        execution_evidence: tuple[EvidenceRecord, ...] = ()
        if execution_window is not None:
            records, examined = evidence_from_context(context)
            execution_evidence = tuple(records)
            execution_findings = tuple(
                correlate_all_program_execution(records, examined, execution_window)
            )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        # Deliberately broad: this is the top-level boundary between the
        # background worker thread and the GUI; any failure here must be
        # reported to the user rather than silently killing the thread.
        logger.exception("Analysis failed")
        return AnalysisOutcome(findings=(), context=None, app_corroboration=(), error=str(exc))

    return AnalysisOutcome(
        findings=findings,
        context=context,
        app_corroboration=app_corroboration,
        error=None,
        execution_findings=execution_findings,
        execution_evidence=execution_evidence,
        execution_window=execution_window,
        rule_errors=tuple(engine.rule_errors),
    )
