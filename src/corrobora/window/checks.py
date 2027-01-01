"""What an examiner saw in the source, beside what Corrobora reported. Needs no window toolkit.

A check never changes a finding. Each saved check is one line at the end of a JSON Lines file.
No line is changed later: a correction is a new line that names the one it replaces.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from importlib import metadata
from pathlib import Path
from typing import Any, NamedTuple

from ..rules.base import CorrelationFinding
from .session import Results, SessionError
from .source_bytes import RECORD_SIZE

DISCREPANCY = "Discrepancy Detected"
VALIDATED = "Validated"
OUTCOMES = {
    VALIDATED: "The source shows what Corrobora reported. This counts for this value only.",
    "Partially Validated": "Part of it is confirmed. The rest is not, or could not be checked.",
    DISCREPANCY: "The source shows something else than Corrobora reported. It is saved as open, "
                 "and this program can't close it.",
    "Contradicted by Evidence": "Other evidence speaks against it.",
    "Unable to Validate": "The source could not be read, or does not answer the question.",
}
WHOLE = "Whole finding"
_ALL = ""  # instead of the name of one value

_RECORD = re.compile(r"MFT record #(\d+) \('.*?'\)")
_REGISTRY_VALUE = re.compile(r"Registry value '.*?'(?= is under a )", re.DOTALL)
_GAP = re.compile(r"(\d+)-(\d+)(?: \(\d+ not read\))?$")
_COUNT = re.compile(r"\d{1,7}")  # The hash of a Prefetch file has 8 characters.
_TIME = re.compile(
    r"(\d{4}-\d\d-\d\d)[T ]+(\d\d:\d\d:\d\d)(?:[.,](\d+))? *(Z|UTC|[+-]\d\d:?\d\d)?",
    re.ASCII | re.IGNORECASE,
)
_NOTE = re.compile(r" \(fractional seconds: [a-z ]+\)$")
_PLACES = ("EVTX source", "Prefetch source", "Registry source", "Key path")
_LONGEST_NAME = 90  # A longer text before a colon is a sentence, and can tell the value.


class Point(NamedTuple):
    """One value that can be checked. The name does not tell the value."""

    name: str
    value: str
    position: str  # where to look in the file, if that is known
    record: int | None = None  # the number of the $MFT record


@dataclass(frozen=True)
class Observation:  # pylint: disable=too-many-instance-attributes
    """What the examiner entered. Nothing is filled in for them."""

    observed: str
    checked_with: str
    seen_before: bool | None
    outcome: str = ""
    reason: str = ""
    examiner: str = ""
    how_to_repeat: str = ""
    bytes_shown: dict[str, Any] | None = None  # by the window, when it was locked

    def missing_to_compare(self) -> list[str]:
        """What must be written down before Corrobora's value is shown."""
        return [
            text for given, text in (
                (self.observed.strip(), "Enter your observation."),
                (self.checked_with.strip(), "Enter the tool you used."),
                (self.seen_before is not None, "Say if you knew Corrobora's value before."),
            ) if not given
        ]

    def missing(self) -> list[str]:
        """What must be entered before it can be saved."""
        repeat = self.outcome != DISCREPANCY or self.how_to_repeat.strip()
        return self.missing_to_compare() + [
            text for given, text in (
                (self.outcome in OUTCOMES, "Choose your result."),
                (self.reason.strip(), "Enter a reason."),
                (self.examiner.strip(), "Enter your name."),
                (repeat, "Describe how to repeat the discrepancy."),
            ) if not given
        ]


def points(finding: CorrelationFinding) -> list[Point]:
    """The values of a finding, one for each line of its evidence, and then all of it."""
    found: list[Point] = []
    names: dict[str, int] = {}
    subject = _RECORD.match(finding.description)
    for number, line in enumerate(finding.evidence, 1):
        name, colon, value = line.partition(": ")
        if name in _PLACES:
            continue
        if not colon or len(name) > _LONGEST_NAME:
            name, value = f"Statement {number}", line
        names[name] = names.get(name, 0) + 1
        # A sentence can be about another file than the one with the record.
        record = _RECORD.match(line) or (None if name.startswith("Statement") else subject)
        found.append(Point(
            name if names[name] == 1 else f"{name} ({names[name]})", value,
            *_position(record),
        ))
    return [*found, Point(WHOLE, finding.description, *_position(subject))]


def _position(record: re.Match[str] | None) -> tuple[str, int | None]:
    if record is None:
        return "", None
    number = int(record[1])
    return (
        f"Record {number:,} starts at byte {number * RECORD_SIZE:,} "
        f"(hexadecimal {number * RECORD_SIZE:X}) of the $MFT."
    ), number


def _tells(text: str, value: str) -> bool:
    """Whether someone who read the text also knows the value."""
    gap = _GAP.match(value)
    if gap:  # The description names the records on both sides of it.
        sides = (int(gap[1]) - 1, int(gap[2]) + 1)
        return all(re.search(rf"#{side}(?!\d)", text) for side in sides)
    if _COUNT.fullmatch(value):  # The same number can be a count of something else.
        return False
    return bool(re.search(rf"(?<![\w:.+/\\-]){re.escape(value)}(?![\w:+/\\-]|\.\w)", text))


def places(finding: CorrelationFinding) -> list[str]:
    """What the finding is about, without any value that could be checked."""
    text = finding.description
    subject = _RECORD.match(text) or _REGISTRY_VALUE.match(text)
    return ([subject[0]] if subject else []) + [
        line for line in finding.evidence if line.partition(": ")[0] in _PLACES
    ]


def same_time(observed: str, reported: str) -> bool | None:
    """Whether two texts mean the same time, or ``None`` if one is not a time.

    Corrobora's times have microseconds. An observation can have fewer digits, or one more, and
    then only the digits that both have are compared. Without a time zone, it is read as UTC.
    """
    seen, known = _read_time(observed), _read_time(_NOTE.sub("", reported))
    if seen is None or known is None:
        return None
    digits = min(len(seen[1]), 6)
    return seen[0] == known[0] and seen[1][:digits] == known[1].ljust(6, "0")[:digits]


def _read_time(text: str) -> tuple[datetime, str] | None:
    """The whole second in UTC, and the digits after it."""
    found = _TIME.fullmatch(text.strip())
    if not found:
        return None
    try:
        second = datetime.fromisoformat(f"{found[1]}T{found[2]}")
        if found[4] and found[4][0] in "+-":
            hours, minutes = int(found[4][1:3]), int(found[4][-2:])
            if hours > 23 or minutes > 59:
                return None
            offset = timedelta(hours=hours, minutes=minutes)
            second += offset if found[4][0] == "-" else -offset
    except (ValueError, OverflowError):
        return None
    return second, found[3] or ""


class Checks:  # pylint: disable=too-many-instance-attributes
    """The checks of one analysis, and which values the examiner could already see.

    Args:
        allow: Is called with the name of a new file. Raises
            :class:`~.session.SessionError` if it must not be written.
    """

    def __init__(self, allow: Callable[[str | Path], None]) -> None:
        self._allow = allow
        self.cover = False
        self.forget()

    def forget(self) -> None:
        """For another analysis. The choice to cover values stays."""
        self.results: Results | None = None
        self.entries: list[dict[str, Any]] = []
        self.path: Path | None = None
        self._content = b""
        self._all_seen = False
        self._seen: set[tuple[int, str]] = set()
        self._texts: list[str] = []

    def start(self, results: Results) -> None:
        """Begins with new results. Checks of others are not continued."""
        self.forget()
        self.results = results

    # -- values can stay covered until the examiner has looked at the source ----------------

    def shown(self) -> None:
        """To be called when the results are on screen. It can't be undone."""
        if self.results and not self.cover:
            self._all_seen = True

    def covered(self, finding: CorrelationFinding) -> bool:
        """Whether the list of results must not show this finding's values."""
        return self.cover and (id(finding), _ALL) not in self._seen

    def uncover(self, finding: CorrelationFinding, point: Point | None = None) -> None:
        """Remembers that the examiner saw one value, or all of them."""
        if point is None:
            self._seen.add((id(finding), _ALL))
            self._texts += [one.value for one in points(finding)]
            return
        self._texts.append(point.value)
        # The description can tell some of the other values, such as a time.
        self._seen.update(
            (id(finding), one.name) for one in points(finding)
            if one.name == point.name or _tells(point.value, one.value)
        )

    def was_visible(self, finding: CorrelationFinding, name: str) -> bool:
        """Whether this window had already shown the value, also with another finding.

        Files that were copied together often have the same time. The examiner can't know that
        from a covered finding, but the record must not claim more than is certain.
        """
        if self._all_seen or not self._seen.isdisjoint(
            {(id(finding), name), (id(finding), _ALL)}
        ):
            return True
        value = _NOTE.sub("", next(one.value for one in points(finding) if one.name == name))
        # The range of a gap is told by record numbers, and they can be of another log.
        return not _GAP.match(value) and any(_tells(text, value) for text in self._texts)

    # -- saving -----------------------------------------------------------------------------

    def of(self, finding: CorrelationFinding) -> list[dict[str, Any]]:
        """The saved checks of a finding."""
        number = self.number(finding)
        return [entry for entry in self.entries if entry["finding"]["number"] == number]

    def number(self, finding: CorrelationFinding) -> int:
        """The place of a finding in the results, which begin with 1."""
        assert self.results is not None
        return next(n for n, one in enumerate(self.results.findings, 1) if one is finding)

    def save(  # pylint: disable=too-many-arguments
        self, finding: CorrelationFinding, point: Point, observation: Observation, *,
        visible: bool, report: Path | None = None, new_file: str | Path | None = None,
    ) -> dict[str, Any]:
        """Adds a check to the end of the file.

        Args:
            finding: What was checked.
            point: Which value of it.
            observation: What the examiner entered.
            visible: Whether the window had shown the value before the observation.
            report: The saved report of this analysis.
            new_file: Where to save. Needed for the first check only.

        Raises:
            SessionError: If something is missing, or the file must not be written.
            OSError: If it can't be written. Then the file is as it was before.
        """
        missing = observation.missing()
        if missing:
            raise SessionError(" ".join(missing))
        entry = self._entry(finding, point, observation, visible)
        entry["report"] = str(report) if report else None
        # A name of a file that is not valid Unicode is written as a JSON escape.
        line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8", "backslashreplace")
        if self.path is None:
            if new_file is None:
                raise SessionError("Choose a file for the checks.")
            self._allow(new_file)
            _create(Path(new_file), line)
            self.path = Path(new_file)
        else:
            _append(self.path, self._content, line)
        self._content += line
        self.entries.append(entry)
        return entry

    def _entry(
        self, finding: CorrelationFinding, point: Point, seen: Observation, visible: bool
    ) -> dict[str, Any]:
        assert self.results is not None
        hashes = {file.path: file.sha256 for file in self.results.coverage.source_files}
        number = self.number(finding)
        earlier = [
            entry["number"] for entry in self.entries
            if (entry["finding"]["number"], entry["value_name"]) == (number, point.name)
        ]
        entry: dict[str, Any] = {
            "number": len(self.entries) + 1,
            "saved_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "corrobora": version(),
            "source": str(self.results.source),
            "finding": {
                "number": number, "rule": finding.rule_name, "description": finding.description,
            },
            "files": [
                {"path": path, "sha256": hashes.get(path)} for path in finding.source_paths
            ],
            "value_name": point.name,
            "position": point.position or None,
            "observed": seen.observed.strip(),
            "checked_with": seen.checked_with.strip(),
            "bytes_shown": seen.bytes_shown,
            "value_known_before": seen.seen_before,
            "value_visible_in_window_before": visible,
            "reported": point.value,
            "same_text": seen.observed.strip() == point.value,
            "same_time": same_time(seen.observed, point.value),
            "outcome": seen.outcome,
            "reason": seen.reason.strip(),
            "examiner": seen.examiner.strip(),
            "replaces": earlier[-1] if earlier else None,
        }
        if seen.outcome == DISCREPANCY:
            before = sum("discrepancy" in one for one in self.entries)
            entry["discrepancy"] = {
                "number": f"D-{before + 1}", "status": "open",
                "how_to_repeat": seen.how_to_repeat.strip(),
            }
        return entry


def describe(entry: dict[str, Any]) -> str:
    """One saved check in full."""
    def yes(value: object) -> str:
        return "yes" if value else "no"

    lines = [
        f"{entry['number']}. {entry['saved_utc']}  Finding {entry['finding']['number']:,} "
        f"({entry['finding']['rule']}), {entry['value_name']}: {entry['outcome']}",
        f"   Observed: {entry['observed']}",
        f"   Corrobora: {entry['reported']}",
        f"   With: {entry['checked_with']}. Knew the value before: "
        f"{yes(entry['value_known_before'])}. Corrobora's value was shown before: "
        f"{yes(entry['value_visible_in_window_before'])}.",
        *([_told(entry["bytes_shown"])] if entry["bytes_shown"] else []),
        f"   Reason: {entry['reason']}",
        f"   By: {entry['examiner']}",
    ]
    if "discrepancy" in entry:
        found = entry["discrepancy"]
        lines.append(
            f"   Discrepancy {found['number']}, {found['status']}. "
            f"How to repeat it: {found['how_to_repeat']}"
        )
    if entry["replaces"]:
        lines.append(f"   Replaces check {entry['replaces']}")
    return "\n".join(lines)


def _told(shown: dict[str, Any]) -> str:
    how = "with “Go to this value”" if shown["went_to_value"] else "without “Go to this value”"
    time = f", read as {shown['read_as_time']}" if shown["read_as_time"] else ""
    return f"   The byte view showed: {shown['bytes']} at {shown['position_hex']}{time}, {how}"


def version() -> str:
    """The installed version."""
    try:
        return metadata.version("corrobora")
    except metadata.PackageNotFoundError:  # It runs from its source files.
        return "unknown"


def _create(path: Path, line: bytes) -> None:
    handle = open(path, "xb", buffering=0)  # pylint: disable=consider-using-with
    try:
        with handle:
            _write(handle, line)
    except OSError:
        path.unlink(missing_ok=True)  # It was made just now, and is incomplete.
        raise


def _append(path: Path, before: bytes, line: bytes) -> None:
    with open(path, "r+b", buffering=0) as handle:
        if handle.read() != before:
            raise SessionError(
                f"'{path}' was changed by something else. The check was not added to it."
            )
        try:
            _write(handle, line)
        except OSError:
            handle.truncate(len(before))
            raise


def _write(handle: Any, line: bytes) -> None:
    while line:
        line = line[handle.write(line):]
    os.fsync(handle.fileno())  # A full disk may only be noticed here.
