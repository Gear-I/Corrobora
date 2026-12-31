"""Which rules run and which artifact types are read, as chosen by the examiner.

Used by ``corrobora-case``. Reads and writes the module selection profiles
of the desktop GUI. Needs no GUI framework.

A profile is one JSON object::

    {
      "artifact_categories": {"evtx_paths": true, "registry_paths": true,
                              "prefetch_paths": true, "mft_paths": false},
      "rules": {"evtx_record_number_gap": true, ...}
    }

What a profile doesn't name is included, as when the GUI loads it right
after starting. Unlike the GUI, which ignores a name it doesn't know, this
module refuses the profile: otherwise a rule could be on or off without the
examiner noticing.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from corrobora.parsers.case_ingest import ARTIFACT_TYPES, DiscoveredArtifacts
from corrobora.parsers.source_files import RunCoverage

from .base import CorrelationRule
from .rule_registry import RENAMED_RULES, RULE_REGISTRY

logger = logging.getLogger(__name__)

# What each rule reports, for ``--list-rules``. A finding is a lead for review.
RULE_DESCRIPTIONS: dict[str, str] = {
    "prefetch_execution_without_evtx": (
        "Prefetch run times without a matching process-creation event in the event "
        "logs. Uses: prefetch, evtx"
    ),
    "persistence_without_execution": (
        "Programs in registry autostart keys without a Prefetch file that shows a run. "
        "Uses: registry, prefetch"
    ),
    "prefetch_filename_hash_mismatch": (
        "Prefetch files whose name has another hash than their content. Uses: prefetch"
    ),
    "evtx_record_number_gap": (
        "Gaps in the record numbers within one event log. Uses: evtx"
    ),
    "mft_si_older_than_fn": (
        "$MFT records with a $STANDARD_INFORMATION time older than the $FILE_NAME "
        "creation time. Uses: mft, and registry to check ZIP files as an explanation"
    ),
}

CHOICE_NOTE = (
    "Leaving something out can change the findings: a rule can only compare what was "
    "read, and a rule that was not run reports nothing. That there is no finding, or no "
    "matching entry, does not mean that there is none in what was left out."
)

_CATEGORIES_KEY = "artifact_categories"
_RULES_KEY = "rules"


@dataclass(frozen=True, slots=True)
class Selection:
    """The artifact types to read and the rules to run. By default all of them.

    Attributes:
        artifact_types: Names from :data:`ARTIFACT_TYPES`.
        rule_names: Names from :data:`RULE_REGISTRY`.
    """

    artifact_types: frozenset[str] = frozenset(ARTIFACT_TYPES)
    rule_names: frozenset[str] = frozenset(RULE_REGISTRY)

    @property
    def everything(self) -> bool:
        """Whether nothing is left out."""
        return self == Selection()

    def rules(self) -> list[CorrelationRule]:
        """Return the rules to run, in the order they always run in."""
        return [rule() for name, rule in RULE_REGISTRY.items() if name in self.rule_names]

    def chosen(self, artifacts: DiscoveredArtifacts) -> DiscoveredArtifacts:
        """Return the artifacts without the files of the types left out.

        ZIP files only serve to explain times in an ``$MFT``, so they are
        left out with it. Files and folders that could not be opened stay in
        ``unread``: what they would have held is not known.
        """
        nothing: dict[str, tuple[()]] = {
            ARTIFACT_TYPES[kind][0]: () for kind in self._types_left_out()
        }
        if "mft" not in self.artifact_types:
            nothing |= {"zip_paths": (), "zip_sources": ()}
        if "prefetch" not in self.artifact_types:
            nothing["stream_sources"] = ()  # Only Prefetch files come from streams.
        chosen = replace(artifacts, **nothing)
        if artifacts.total_count and not chosen.total_count:
            logger.warning(
                "The case has none of the chosen types of artifacts, so no file is examined."
            )
        return chosen

    def files_left_out(self, artifacts: DiscoveredArtifacts) -> dict[str, tuple[str, ...]]:
        """Return the files that were found but are not read, by artifact type.

        Every type left out is included, also if no file of it was found.
        """
        return {
            kind: getattr(artifacts, ARTIFACT_TYPES[kind][0]) for kind in self._types_left_out()
        }

    def note_in(self, coverage: RunCoverage, artifacts: DiscoveredArtifacts) -> RunCoverage:
        """Return the coverage with what was left out.

        Args:
            coverage: What the run could and could not examine.
            artifacts: Everything that was found.
        """
        if self.everything:
            return coverage
        return replace(
            coverage,
            skipped=tuple(
                f"{len(paths)} {ARTIFACT_TYPES[kind][1]} file(s)"
                for kind, paths in self.files_left_out(artifacts).items()
            ),
            rules_not_run=tuple(name for name in RULE_REGISTRY if name not in self.rule_names),
            choice_note=CHOICE_NOTE,
        )

    def profile(self) -> dict[str, dict[str, bool]]:
        """Return the selection as the content of a GUI profile."""
        return {
            _CATEGORIES_KEY: {
                field: kind in self.artifact_types for kind, (field, _) in ARTIFACT_TYPES.items()
            },
            _RULES_KEY: {name: name in self.rule_names for name in RULE_REGISTRY},
        }

    def _types_left_out(self) -> list[str]:
        return [kind for kind in ARTIFACT_TYPES if kind not in self.artifact_types]


def list_rules() -> str:
    """Return one line for each rule: name, group and description."""
    names = max(map(len, RULE_REGISTRY))
    groups = max(len(rule.category) for rule in RULE_REGISTRY.values())
    return "".join(
        f"{name:<{names}}  {rule.category:<{groups}}  {RULE_DESCRIPTIONS[name]}\n"
        for name, rule in RULE_REGISTRY.items()
    )


def select(rule_names: Iterable[str] = (), artifact_types: Iterable[str] = ()) -> Selection:
    """Select rules and artifact types by name.

    Args:
        rule_names: The rules to run; none given means all. Names from
            earlier versions are accepted.
        artifact_types: The artifact types to read; none given means all.

    Returns:
        The selection.

    Raises:
        ValueError: If a name is unknown, with the valid ones.
    """
    rules = frozenset(map(_rule_name, rule_names))
    types = frozenset(artifact_types)
    for kind in sorted(types - set(ARTIFACT_TYPES)):
        raise ValueError(_unknown("artifact type", kind, ARTIFACT_TYPES))
    return Selection(types or Selection().artifact_types, rules or Selection().rule_names)


def read_profile(path: str | Path) -> Selection:
    """Read a profile saved by the GUI or by ``--save-profile``.

    Args:
        path: The profile file.

    Returns:
        The selection.

    Raises:
        OSError: If the file can't be read.
        ValueError: If it is not a profile, names something unknown, or
            leaves no rule or no artifact type.
    """
    text = Path(path).read_text(encoding="utf-8-sig")
    try:
        profile = json.loads(text, object_pairs_hook=_fields_once)
    except RecursionError as exc:
        raise ValueError("it is nested too deeply") from exc
    if not isinstance(profile, dict):
        raise ValueError("it must be one JSON object")
    for name in profile:
        if name not in (_CATEGORIES_KEY, _RULES_KEY):
            raise ValueError(_unknown("entry", name, (_CATEGORIES_KEY, _RULES_KEY)))

    fields = {field: kind for kind, (field, _label) in ARTIFACT_TYPES.items()}
    types = set(ARTIFACT_TYPES)
    for field, included in _switches(profile, _CATEGORIES_KEY).items():
        if field not in fields:
            raise ValueError(_unknown("artifact category", field, fields))
        if not included:
            types.remove(fields[field])
    rules = set(RULE_REGISTRY)
    seen = set()
    for name, included in _switches(profile, _RULES_KEY).items():
        current = _rule_name(name)
        if current in seen:
            raise ValueError(f"the rule {current!r} is given twice, once by an earlier name")
        seen.add(current)
        if not included:
            rules.remove(current)
    if not types:
        raise ValueError("it leaves out every artifact category")
    if not rules:
        raise ValueError("it leaves out every rule")
    return Selection(frozenset(types), frozenset(rules))


def _switches(profile: Mapping[str, Any], key: str) -> dict[str, bool]:
    """Return one part of a profile, checked to be names with true or false."""
    part = profile.get(key, {})
    if not isinstance(part, dict):
        raise ValueError(f"{key!r} must be a JSON object")
    for name, value in part.items():
        if not isinstance(value, bool):
            raise ValueError(f"the value of {name!r} must be true or false")
    return part


def _rule_name(name: str) -> str:
    """Return a rule's current name, or raise :class:`ValueError`."""
    current = RENAMED_RULES.get(name, name)
    if current not in RULE_REGISTRY:
        raise ValueError(_unknown("rule", name, RULE_REGISTRY))
    return current


def _unknown(what: str, name: str, valid: Iterable[str]) -> str:
    return f"unknown {what} {name!r}; valid are: {', '.join(valid)}"


def _fields_once(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Build a JSON object, but don't let a repeated name replace the first."""
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("a name is given twice")
    return fields
