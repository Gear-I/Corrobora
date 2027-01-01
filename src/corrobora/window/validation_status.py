"""What was checked about Corrobora itself, in words. Keep it in step with the README."""

from __future__ import annotations

from .checks import version


def status_text() -> str:
    """No total and no percentage: they would say more than is known."""
    return f"""Corrobora {version()}

Corrobora is not validated for evidentiary use. Its findings are leads for review, not \
conclusions. Confirm each result that you rely on in the source, with another tool.


Independent review: none.

Validation plan: a draft. None of its tests have been run.

Checks by the maintainer: some results of the commands and the HTML report were compared by \
hand with the bytes of public test files. Each of these checks counts for one version and a \
few records. They are not independent.

This window: the maintainer checked two values of one record by hand, on the page "Manual \
check". Nothing else was checked by hand, and nothing with a screen reader.

Automated tests: they run for every change. They show that the program does what was \
intended with known input. They don't show that a finding is right.


Known limits
  - There is no validated time window for program execution.
  - A rule's weight is a fixed number, not a probability.
  - Most work was done on Windows 11. Other versions of Windows are untested.
  - More is in the README, under "Status and limitations".


Your own checks
  A check that you save on the page "Manual check" is about one value in one case. It does \
not validate Corrobora, a rule, or other findings. Only the examiner decides its result.
"""
