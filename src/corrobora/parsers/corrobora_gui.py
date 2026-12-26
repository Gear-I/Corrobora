"""Corrobora GUI -- single-file desktop application.

A PyQt5-based desktop interface for Corrobora, styled after the
*LEAPP family's GUI conventions: an analyst points it at one evidence
source (a folder or ``.zip``, auto-classified via ``case_ingest.py``),
picks which artifact categories and validation rule categories to
run, and gets back a browsable set of findings for examiner review
-- without needing to use several separate command-line tools.

This module depends on Corrobora's other single-file modules
(``evtx.py``, ``registry.py``, ``prefetch.py``, ``mft.py``,
``correlation_engine.py``) and on ``corrobora.rules`` being importable
from the same location.

Requires the ``PyQt5`` package (see ``pyproject.toml``).

Run:
    python corrobora_gui.py
"""

# pylint: disable=too-many-lines
# This module's line count is inflated by embedded base64 logo image
# data (see "Embedded brand assets" below), not by code complexity.

from __future__ import annotations

import base64
import html
import json
import logging
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from PyQt5.QtCore import QModelIndex, QObject, QRect, Qt, QThread, QUrl, pyqtSignal
from PyQt5.QtGui import QColor, QDesktopServices, QIcon, QPainter, QPixmap
from PyQt5.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

# Ensure the current module's own directory is on sys.path before
# importing Corrobora's other local modules below. This is normally
# redundant (Python already does this for a directly-run script) but
# some IDE debug launchers (e.g. certain VS Code configurations) can
# start the interpreter with a different sys.path[0], so this makes
# the local imports robust regardless of how the script is launched.
sys.path.insert(0, str(Path(__file__).parent))

from .case_ingest import (  # pylint: disable=wrong-import-position
    DiscoveredArtifacts,
    InvalidCasePathError,
    load_case,
)
from .correlation_engine import (  # pylint: disable=wrong-import-position
    NO_FINDINGS_TEXT,
    CorrelationContext,
    CorrelationEngine,
    CorrelationFinding,
    Severity,
    build_context,
)
from .source_files import (  # pylint: disable=wrong-import-position
    HASH_NOTES,
    RunCoverage,
    is_inside,
    mark_partial_copies,
    not_fully_read,
)
from ..correlation.context import (  # pylint: disable=wrong-import-position
    evidence_from_context,
)
from ..correlation.paths import CasePathDisplay  # pylint: disable=wrong-import-position
from ..correlation.program_execution import (  # pylint: disable=wrong-import-position
    CorroborationStatus,
    ProgramExecutionFinding,
    correlate_all_program_execution,
)
from ..correlation.report import (  # pylint: disable=wrong-import-position
    STATUS_LABELS,
    render_evidence_list,
    render_program_execution_report,
)
from ..models.evidence import EvidenceRecord  # pylint: disable=wrong-import-position
from ..rules.app_corroboration import (  # pylint: disable=wrong-import-position
    DISCLAIMER,
    AppCorroboration,
    ArtifactPresence,
    build_app_corroboration,
)
from ..rules.base import CorrelationRule  # pylint: disable=wrong-import-position
from ..rules.rule_registry import RENAMED_RULES, RULE_REGISTRY  # pylint: disable=wrong-import-position

logger = logging.getLogger(__name__)

_SEVERITY_COLORS: dict[Severity, str] = {
    Severity.HIGH: "#c0392b",
    Severity.MEDIUM: "#d68910",
    Severity.LOW: "#2471a3",
    Severity.INFO: "#566573",
}

_WINDOW_TITLE = "Corrobora -- Cross-Artifact Validation Framework"
_WINDOW_SIZE = (1150, 870)

# Maps each DiscoveredArtifacts path-tuple field to the display label
# shown in the "Artifact Categories" checklist. Only artifact types
# Corrobora actually parses today are listed -- no placeholders for
# types that don't exist yet (e.g. Amcache, Jump Lists, SRUM).
_ARTIFACT_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("evtx_paths", "Event Logs (EVTX)"),
    ("registry_paths", "Registry"),
    ("prefetch_paths", "Prefetch"),
    ("mft_paths", "MFT"),
)

# Program Execution Corroboration display order (attention first) and
# result colors. Neutral colors on purpose: no result is an accusation.
_EXECUTION_STATUS_ORDER: dict[CorroborationStatus, int] = {
    CorroborationStatus.PARTIALLY_CORROBORATED: 0,
    CorroborationStatus.NEEDS_REVIEW: 1,
    CorroborationStatus.CORROBORATED: 2,
}
_EXECUTION_STATUS_COLORS: dict[CorroborationStatus, str] = {
    CorroborationStatus.CORROBORATED: "#2e7d32",
    CorroborationStatus.PARTIALLY_CORROBORATED: "#d68910",
    CorroborationStatus.NEEDS_REVIEW: "#566573",
}
_EXECUTION_NOT_RUN_NOTE = (
    "Not run. Enter a correlation window (seconds) next to Process to check whether "
    "Prefetch, Security 4688 / Sysmon 1, Registry BAM, and UserAssist agree on each program's "
    "execution. There is no validated default window."
)

# Display labels for known rule categories. A category not listed here
# (e.g. a future addition to corrobora.rules) still gets a checkbox --
# _rule_category_label() falls back to a title-cased version of the
# raw category name, so new categories appear automatically.
_RULE_CATEGORY_LABELS: dict[str, str] = {
    "program_execution": "Program Execution",
    "persistence": "Persistence",
    "integrity": "Integrity",
}


def _rule_category_label(category: str) -> str:
    """Return the display label for a rule category.

    Args:
        category: A :attr:`CorrelationRule.category` value.

    Returns:
        The configured label, or a title-cased fallback derived from
        the raw category name if none is configured.
    """
    return _RULE_CATEGORY_LABELS.get(category, category.replace("_", " ").title())


# Display labels for individual rules, shown as the checkable leaf nodes
# under each category in the Validation Rules tree. A rule not listed
# here still gets a leaf node -- _rule_display_name() falls back to a
# title-cased version of the raw rule name, so a new rule appears
# automatically without a code change.
_RULE_DISPLAY_NAMES: dict[str, str] = {
    "prefetch_execution_without_evtx": "Prefetch Execution Without EVTX",
    "persistence_without_execution": "Persistence Without Execution",
    "prefetch_filename_hash_mismatch": "Prefetch Filename Hash Mismatch",
    "evtx_record_number_gap": "EVTX Record Number Gap",
    "mft_si_older_than_fn": "MFT $SI Time Older Than $FN Creation",
}


def _rule_display_name(rule_name: str) -> str:
    """Return the display label for an individual rule.

    Args:
        rule_name: A :attr:`CorrelationRule.rule_name` value.

    Returns:
        The configured label, or a title-cased fallback derived from
        the raw rule name if none is configured.
    """
    return _RULE_DISPLAY_NAMES.get(rule_name, rule_name.replace("_", " ").title())


# --------------------------------------------------------------------------
# Embedded brand assets
# --------------------------------------------------------------------------
#
# The Corrobora logo is embedded here as base64-encoded PNG data rather
# than shipped as a separate image file, so the GUI has no external asset
# to lose track of or resolve a path to -- it works regardless of the
# working directory the script is launched from.
#
# To regenerate these constants from a new source logo image:
#   from PIL import Image
#   import base64, textwrap
#   img = Image.open("new_logo.png").convert("RGBA")
#   banner = Image.new("RGBA", img.size, "white")
#   banner.alpha_composite(img)                  # flatten onto white
#   banner.convert("RGB").resize((192, 192)).save("banner.png")  # header
#   emblem = img.crop(...)                       # the emblem, no wordmark
#   emblem.resize((64, 64)).save("icon.png")     # window/taskbar icon
#   for name, path in [("_LOGO_BANNER_PNG_B64", "banner.png"),
#                       ("_LOGO_ICON_PNG_B64", "icon.png")]:
#       b64 = base64.b64encode(open(path, "rb").read()).decode("ascii")
#       print(name, "=", repr(textwrap.wrap(b64, 96)))
#

_LOGO_BANNER_PNG_B64 = (
    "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"
    "gg=="
)

_LOGO_ICON_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAhfElEQVR42u17d3xVVdb2s/be55bc3DRCgAChNwFBKQKO"
    "hi4iKiIBdVSkKIqoM4KAFWMZBTuKjh3HsREQ64jjKAQLCoQqXZrU9HrbOWfv9f1xb0KxzMw3832/37zvHP7hJjnnnr32"
    "s9Z61lrPBv57/e++6KRPzPSP30n8P8cMzITFLP/JewSYxX/60hXAlNhNjV1/8TYJnqFQDBQDQGPDQDaAI0BpKQFA40pF"
    "pe1SNIgiDcb7/4MGAsD/T1wg8LfNTZyWXR43ZVX9EQpbAAEEMNejHZCkQARoxyH2WJqaNfsepYdud85tuRlzWSCfzH8k"
    "Alq9+qrvSFrbd7lg6QDz5+cBaUEIASIGMeBqA3ZduDEbsG0gkAQhCWLgiBxcNbWPb/nuXtHzcAiYK5Cf/x9nBJKbeSRt"
    "LPpYXzvG5rRGAhCESASwbYYgIMmLpo0z0KVdDs7u05O+WrsFK79cA1lTbtO8F/0YdN5dbh/fg1jBCoPI/begMi9PoOS0"
    "eEDO2nYc9iUlBAxEw88LCsy/6hZK2U5rc/QQs8dH5AsIixhdu3VAz+5dyCcF2rZuhqnXXIZgcgAAcNPtD2HlqrWgtMYS"
    "B39ksqklVqxQaA6JFSuA0lLGuHH6n4zChNx7JQphgHyDgoJfub/w5I95efHg/X9pDAXHAaQkKQR0JIwOndtg3fI/QyiJ"
    "jZu3Yt+PhxBMDiAciSLJ74Nt2/E7jQsoi2DHohg0yAXgnpRV/qHAOFcgbxuhgDQK4/c3GTY3y7GrT9fa7m6M3ZZdkwXW"
    "PiLhkpS1SsqjEHK3x/JvyWrWY9vmP18dOskYBYsN8I8HZQUpTkxtkEpAqLhRKyorEQlH4DgOqqqq4dhRhEJ1gBAAMSEW"
    "Awc9p3m+Ongp+5MULLDcv/9glGg1iOp5Bf8izAvyNQqAxrkzm7o6fKG2o5fUlO3uy9ppZLSGMRqGNcAGAIGIIIQESQlB"
    "ArXVx35M7X/tt6R8H2R4m3+0t2BONUAJQxTof8wAHA/2zAxIgerqOry1+F24joPN2/eiuKQUJcXFqIva8EjCzh8OAF4v"
    "2I5KioUNszNMV8aGxZOigdu6C7zfFb8956wmv81nJhBO2ZG5oh7mjftNbm+TuDkUOna5G4tmajsM48TAzG7cLwgsiCi+"
    "OcwgaOZE7mIJEjnC8uYoyz/OVuU/pg647k3pCzxTUfDE4ZO+69d5AJhIQAgBw0BSkg9DB+fC6/WiSbMNKCkpxZWXjYFt"
    "O/B4LOw9Wol1a7dBCAanpIDe+bPRTz9IlJFFbEchW7aDfm7RZQ+vOnoMRL+PB8eEe+TlSRTka5yW50kJJs+ui4Vuc+1I"
    "0I3UAsw2SBIRCQgpGyBZn5MTQCIigMDx5MyGnai2Y2HYQuaoWN0cyxeYlDrg+keHNx/8eEHBOP330CDgGtHwZMPk8XjR"
    "OLMRUoLJyMpMR3JyEgBAaw1tDOxYFCACgzWEFNT33GVson1MkjibvWKAu/Gbp3n6JJj0rN/53y0ag0HkYu4KVf8iKb2v"
    "6ZPk934TCVXfF60uCbrhWptIGhLKIiIVXzAnFkz1i+e43yS4OjPAhsEgglAklCKQ1tGQHakuyQrXFM9ffuDjlY2G39oZ"
    "BQUaubnqlxGgjARrNq7LSE3ifYeO4cobb0fXTu1QV1uDzIw0lFVUwuOx4Bc+eP1+QApAuwxXG2rRpgROWRH2VQJGA1Ks"
    "NhvWtKEF80c5s+Y875373PrY/UP2wxik9JvyWzsWftEOVfrZjtoklQLBaogUFMdj3CET0D8hQB3/u3oYcMK5CEwk4vAx"
    "2g1V6VAs/BsnVvd12oCpk6oKn38fubkKhYU/SdPk/WDvcCPMp3pynm1qaglEQDgEQAOQgN+D1IAPTTIz0KFNS+zadwi7"
    "9x6CFHBo0XtJSEqd5V7U9jHMXayQv9AAhQa9cjPElh++k8++1Ra9+3zp9PTn+n9z3XRdV73AqS0zYGgioRIJsCFKxne3"
    "oUSLw7yejoIZgkAg4oQDgMFxwxDFI0T8zwgEZu0yG483OQNJgZTrK79d9PzPxQQCINXyvYstocfQh0shhIS0FJgZbBja"
    "uHBcDeNqaFdDeix4lYDJHQonrdnW5FcePKf6jWerjleIeRIo0EhudrZMabaKlvxV0IaiL/kPD52tAx6Q1gyQaFgl1b8G"
    "AdBcbwBBxASKAz1hBBKCCEwGnDBCHCzMTBASFHeNEzBjDNgweVOsVK+YVbXpvUe4/v0aDECECcy+1947cA2yc/rDwAuG"
    "AYyC1gTL0mAAEgQBwAEgoFFTvKPNU1c8v+/DL4p/mvdzFWiVC06+WQ0d8zi9sEiayRO12bETSE4maAMikYB6wtXjQAaR"
    "NNp1DWxbgUjAsiAEYAwDrga0AZRyhMcCiCUMJwxJIAaYTeJxcazoSExnZwU9Y4b0uWfhY/fdP3Zsniw4ISgqNkxEiLKn"
    "1UeoxAGEoeBBAkeJfxISMQAi8XPAxTdYSx+ilHmuIDq1EMpiMMM3YPRaZ/1mxqsv2eLxJyVfOprYcQCpAJgT9xBCEGvH"
    "GNhRK7NxOto1b4nm2Y1/yEhN2ZVkUZ3ruv6KmnDOkZLyDj8WVyUdOFIG1uxKnw8MI4gZzHEyyEwQQrCOxrhF42TPDZef"
    "f3v+nb9/+J575or8/Hx9igswlRc2fay2zv79rh8AUgJaaxhtoJSEUgrGGNgxG16fF0YbCBDat3O1V1r5Tc8rv5+ZBRHM"
    "8WfOJbT9Omj5AhtcJ9KGKo654o23BCqrYKbfDM7IABlTn+EIJLQJhUSTrHRx7pmdDo0fOfDZSy8d9WZWMOlATV0ErlLx"
    "ssSjUFUXSd64puj8Rcv+eu3KNd8P27TrIGB5HCFJsjEgEIQU7EZi3LJJsrr5ypG3zL51+gLDkInAdvJ15C/BCXsLgtwi"
    "p52LpO42ZHsbaT1t1ayfDaujDTS1gTa2aNrfBlrZ8HS04esW69ihlT60LJl/KAieDwC8GPJEbu7pevEzsssopnaDbWo+"
    "QKuuw7Ta52rr1gWaMnpp0Wm4Fu0Ga9F2qI3mZ3P/8yfo199adi8zC/Sdm4KmI6eKe15ZZu06ts0z+nf7rI4XbvX2+u0y"
    "dMibDgxukuSRKD16cPDl1962KaXTMEZOri3aDdGywzAXLQc6Lc88nx9+bMHUuEf+ShrMFJFxM5dlmkPFGcbbxJHZweaY"
    "NOW3sMO16NShPbZt2YmWbXPgOjF88tdV2L7/MA4dOYxd+xo7iz6PWjMvrBg9dy4+3QrI3NxcGnhagXmky5AzbO1cb+yI"
    "C0AgKQn6SDHk7FnAk49BbtoAvW0HEEg2ZEetS8/rd2jJy4/mEdG3Vz2Q95DfL27SViygfR7odk0gYhHounKQcE+zLGu0"
    "6pn+GIvxbzRu9ptbm2TW9LjhprtfWfTu5xOLK2pjYJY5TVPUTZePmHTbjJtezc3NVYU/k/4aDODE4A0bnyATNh1btcMr"
    "T+ajrKQUW3buQZucpujULgdgRtHGzbhhYh7SUtMw7rqZKC6rpTrXI4w2lJ8Pkw/YQCEKCwFqb82VUksCHAZJaMPIzIL5"
    "yycQZ/UDPfkYxOg8Q7GwGj1iwN6CF+b/hqiHz3/muG1OLNYlUlUH1FXYIlxLXAuCNgAbsOOwo6NwI7CEL3mi/8x+o4pj"
    "0clP3j9j0t0PLSx/YtF7MwNeiVmTLpk8fdqUV3v16mUVFhY6v0qFSYKlANhxkN20EX74YS8WL/4AwYx0rF6zAYYZzIxg"
    "cjIiNTUYe+koNGqUjqPbK0kQIWJU2qRpp7dq2TjiravzON9u83fedJBG1ZXEDPwslUWsDRGMYc5sAjPvIci+fdncO1d0"
    "e2p+ecEL8/sRdQ74T+++Nlpb3YidmE2WJSGEIkMN5CDBf4ikAojYRMNOJBZu7E0KfmA6XnxF/u3Tb5v2u7spPTV5+/Rp"
    "U17p1auXVTRqlEZR0a+20hSzoXqi6TougQQTCUS1ASkPFAFSWoi5Glq7ICGhXRdQkBW1bDJamtEvT949AoIJhsmxvUla"
    "BfiZT3Nw18sBxGptqBRiYwisJFh5wTfeAPnBh9h9YLyXqMU5qnvve6LhmkbQtk1CWgDXl2gn0JUEL2QAxERCWjCua4er"
    "QdL7BjU/5+hTj+bPrKf4RUVFDoqK/n41SCS4/skBv48/Xbkauw8eQ/9+LfDN+u+Rk90YrVtmYe++fSgvrcaGrbvh83kB"
    "zfBZjA0blfXuimTLm0xgAK42pmlqGDPHF2HMb1rjmnk5+PI7DaRoKMXQScnQh46QnDED7h+fTPbu3LU0tnw5KC1Fg0jF"
    "iT4BRPGMS8eTRQNPZAAwTELA2DHVxM8VXTtlxz7P7GW1Su4mDxS2thsNOBg0lJzuUG2k7qtXS38ZAabh4WAwvB4LuYMG"
    "AJox/ZpLsX7zDlSUl6FjuzZo1L8vykrKIIQAmDjgh9hzQOx6YFFWIXwS0MhGMPV8aPBzy0vo5dv2YdXzZXjqzc644/kk"
    "hGtiUCkudGYW9GefQz7xR2Mev4+tI4fhbNpMlJEOOG68JykEDDEZAnuEABTBEJCgewBIGztmtW7sr7p+3OCL58yZs5oA"
    "HECRAwBVxYNmkCc4h2M1awCc+0tdZQWYBCVhKGnBcV18+dlKNMluhm/WbcLeAz+iUaPGSE85DB2qo5EXjAAzsyBorYUc"
    "2z+8QonN1ysbUG36TIkp6wJox95S0kz1/V0qZl68H4/MWI/R57bFpIdb4ouvbSA5BtWkCczCZyBymhP+9Dysyyaxs3Ur"
    "yaxM6HAUqK6CjzVbxqC2rgaorIbMDsRJKqBNLGq1bRqovuXykaNvmXHLV7169bJ26VathSejJTvRH2uLd3rgai/cSDKO"
    "O89PESCFMF6lDbOfjxw7gqvzRiJJEJQ/CTHbxtl9e8YjMBMQC/OZ3dvjraXLYIzgJI82tRFpueZO5eRtY7nmyMVxdBJJ"
    "nyH2+fnRdzvj4zWleHHmPnz+XBkWvt0Fs5/1IVQTg8psDHH3XaCAB+LdReS57maEPluFLr27Yc78O9A/9xx4kwT2LXgI"
    "f/zji3h72WdQwaBxY1GrfXZa9W0TLrp46o1TCwlAUVGRo9qkPkB+HmfCFW+yMTvi7i11fS1JQnBDZZ0wiJw4XKT17iYv"
    "WLohg3dsLtZrdx7gOofMwaMVpqQiZI4UV5rDxVXmSEkVl9Y65o2ln/GPO0pMmy5CLphaLn/cF3n4heUrtwDbrEKnzd1M"
    "ohERwBAEw6QCjJLqZLzycSaqDtfgnqv34KoLFLbsy8APewjataALPoCbkgXnlpkYmOXH54/cjr69s9BIvIPUo4vQOoUw"
    "9vKbEQj4+NMPP1cd2zWpmXXN2NHXTZtS2Ozsq3K4Rb9m/vROOhIqHWK0Ph1OeIMgVEH5BsE4O6z0dvL+F99/U6Q0H2wq"
    "9y2JLz5PAttYtbvmkud2vP7RmV8/eXTinqMBhCJr4bjO8QKlIfgSWGt4h3sRDCShfbM61B0LL+x9iykQBOSXtUmnJM46"
    "3sgAmARcDZJ+Bvt8eOr9TvzJmjK8MHMfPnu2HIuWtcW6HQrSSgNvmwO9cy9mz5qFlNjXiFQ+CyVcSGcLyjY9gxrvx3zb"
    "tNdxeP/eSr9HXnHtDRNX5uXlyWUbjr1Aln+YCdf8gYjqIKWASzAsiOLTHUfboaZMqjPsOiMAo3muIMrX8fqVmYiI+Xx0"
    "xCicAQsKAoABIBoihYGd+BQvjzTexHpahd15i/NkwbgC7WnatYvjzdgCoQRI/GTuCmZIqdmNCCASw42jD2PuNRXwWxYY"
    "EjB18PuGQ3Vbgui2IfAEygGVDre8BJWl1di77Zh7+vg1nkCLPm8R0RVKCrjagFr0/wKewCBEq+eztALkCdyIaM1rxGYP"
    "e4L3wQl/xmx/RlbwYeLY98YNrIbwDfSk6tvsrcs/VETErV96phVddON4hNABLkS8kQmGgEikHQ0XAhKAAUOCcSFa91zy"
    "h1cKxt1ZCgC2Zi+BJOKVIaG+To3nMQIB2hBEAg0L38zESx8FYXkYkgRi5aWY/vt+eOTMCIp3b0UwaCBlCUJhGxVVLmqq"
    "pSw/sJ5/COeMtNoNW2kFUxVFaxe6dTU1IGIhPaTr+4dEAlzfc2ACC0sKFm6NOO30bji9W9sI3lkeeye5fd/eyvfSklZH"
    "eg8t9Hz0t1ZY8QWgJACCEALRUBiI2oDXA19yEoyOfwUMA8POx7bc6VekPpQ+sPqOGystEsZtaGKeFHHjxiAAUsLUhiBd"
    "F/6JF8G+ehJs5YViA8cwDmd4APhQGc5Abc1uCCsZ0aiLcJ1BTZWmtBY9ePPuvammsjRXexRkpOpdUlRrJEhJp05BCS0B"
    "IU1UCB1xJaBtxDxeE7IjjKxM0l88V8X7d9Xw2+8n+10dSVWm55CZ5uu1rfSNv40gJU0hUaWbmlr06HM6xl84GO8v/xLf"
    "fbMGIpgGU9+d/dPLrnz9vdMj51x6LXjafJGaVkcxE2ESSfE+h0j4gGZICXYcUFU1/N27gO6YgdiZPcF/WgLavgOuzwth"
    "XHxYWY7yZ+9Hdp/52PDWaBhTC9cFaiuB7F7jkdKqH565fabW1cLVypYwyRdAO9mgKLsIDAUbLyjKMKo3jOoAb4x9QauT"
    "63q9SR7mla9GZW3ZUTN0WqoHbujeWMWu1Yod6kKrVzHSGlnIaCwEM7i2Dg8+NRt9e3XDnFnzMOf2W3CspAw33z4fIikJ"
    "LES8i/Hdd8a07dwZAGLZzUrEniMlAFon2rYEIRiQ4MoqeNJSoe6cCT3lMrhrt4JHXw7eshWkFAQM3GoLt0wohvp+Pxqd"
    "vQS5N67D9sIXEAlVo0fXC5Bz1lV49bXFZJd/ht9OSrecqAYpNZi1BEEbEnQOSADGGMPWGcqS2HfQMavXmvbSx+3/8qJt"
    "spOOma5jUj1VFXhRxHblM/Kkgm0YUhEbA9I6PgJ3bQQswoovCjF5Uh6K1m9Ey2aZICVAWje068mSgskwmCWAMLfO3QUp"
    "W8PAgEAcDkO4LvwXjQDdPgNRjxc8+0FgyTIYqUBZTSDIwK0UmDVTY94dJXg6fzkK7s7DfffPRu8LFsIShEOlpZh114N4"
    "ZMESvnAosHDqHvgsAQK7ICJmIkHsggjGkCBil8CwsgJ0zZxUd8gAh3O7HubTLg56Dh/BBxzZPpUoTwIFRsXJZbzwYO3C"
    "La9Aj/5nIKd5M/xu9gN4KH8G5i18DYuevA9nduuEdavWAFmZ8eYjAcLVLoh03NlTP+VG7YfDMBMbeLp1hpwzE845vWDe"
    "/hD8xNPgkjIgPSOuOdAO3GrCrCkO5s3cjVeecnHLn04H40cMGjwGWePy4B9xIY7M/wOcnfshW7TEh9+4aDpGwefRYAMR"
    "T9DgmO3GAxcbFgShwwbXX1JLix6OEKpcc+6EZLF9B76ee/n28fH2JRkArFjGfZ6MRsAjMfu+WxGxbaz8Zj2WvPEs2Gi8"
    "/swDWFX4NUYN7oth5/TFEy++jZiQkkK1rDNTRlobyt5jy2vk0UPN5P4DmrWRSPLCjBiM2M494LETwWvWASnpQKNMwHWg"
    "iOFUC8yaZGPejN3488vA5CfbQQR9LH2KmDWXNO9AOG8g5KI3oCpC0EQQyQJRNw3RhiqfGI4tG6UnI941TQwIUole+KRW"
    "l1QU2xXVir9cL/f07xUdk/8aovGudJxTq3i7ncDhCM7o2RXjLhqMJ19agvLKajTJSEHbNjnYsXM3yiprkJSahhuvycMn"
    "hauxsfBonPC5Tgt9pLwFvF4Y6YfTrj1A0FAAzX8S/Kc34h6T1RSsNeA6sATDqSLMmOBg3qzdeOd1YybMbydEMAmQTFrH"
    "J8zKkoAn/rqONiAIYgaEihdEQkjjhsOyR6fs0F3Txk4MVZXv9Hl9JIQmqZSIuJXOPU8fi7occRfnv3ds3IxDkUSWMicU"
    "QxRPUUYjMyMNs+5fAMcOI3fAWRh/3W0o+lsBRk+4GfPvnYV3ln2Cex4uRuPG6YATBYIpkO+/W+PeNa0M6c0JjgOQCMCT"
    "lAWQMYaAtFSGsghag5ihBMOpBG660sGjs3fhnUU2LvtDe4Vkr1YWoPVxCsqJKZg4cXBClBglSO3WhlTXTs3N3TdeNWHs"
    "2IuW/lrdP27Nz+uMFAlIdm0mnx979uzDjRMuxfc79yNia0y6ejy+W7MO10+5GqXl1ejRowe6dczBw8++DvL5XI7GLIwa"
    "875p1eg69LjIwvovXcSOppLHsw7+1GYADIwR0DpReQFOBWHqeBcL5uzAu285uOWlnnTbTRd++8bHK/sdOVIFkeS3iSCZ"
    "QTDm5JZIfAJm3JhtoKOe3qe3Dt06Zdw1Y8detDS912UXaEintuiNv3bJm+vJOw0n9QHz8/P5Z8thYl1q2nciRCPu5qIt"
    "Vv6+/bjlhquQmZaEZ158Cw+s34KzzuqJaddeCeVEcddd81FcGwVFw5rbt/OA6BgOHIhi/3w7MbWNUJbvAfhSnmPDbmKc"
    "AiUMnApgwiUu/njHdnzxsaOvmNfFGj7i7DdeeeqeK2ff//S173y86qlNuw76XUcztHYFCYYAMYjZMHTMEdCuapKZgnPO"
    "6Lj5zlumXHvGGd3WBHqMGVQXCS9hCOk/ffyYbQX5H+X/wizwJ7NB39Of9Tdn9ljJixd58O03cLQBamvibuL1wxsMIlZT"
    "A7h23H7BVFgCEEOGwVw0Pkpfruhlz8zbjnEFAgXjDJAngAISzXqt4qT0/tCuoxRLp5JwxSgbb+Rvx1ef2xh5Vyeu86SB"
    "vJ5iQ/4bsHPZB8zRDjfMmPfAmq27Ljq866CveuJEODOvgRp7PXw7diCrWSa6tGm+57yB/f84bfJljxORCXTPu9zWzotu"
    "rDYJYFaeoJEeNTG6aemf8Q8YgQAg5fkPhsd69b/XCTutheMqIgkmMIMpMbUBkWAQ4nRYCWMlW/vll6vuDt089m+nyOQE"
    "AGMFWnbVGdlrpT/J65QzjxsRo3fu24Zvv3Iw4s5OqEYapNewYSGVLxmWN/nJ8IaVd0ocDbvMTV967qXztvozzqrNbt4o"
    "aWNRpDmbnUOH9v/y/OFDviqtqAYyBjcPtGl6bywanqKjdQywIQiANYQvIIXH9zt7Y8FTCSPoX2qI0GJeLMdRXNQ0es6Q"
    "jjBeCdgQUjDggWu7Iv5/wGJtIoqJQ0Z/vOBvuwGgvho8RbkkgQKd2qL95OpQk+fHDHd56f3bxZrVDkbc1RmVnAbpZdYG"
    "8UqUDaQnIC2v/whJ+afIj1WvofyvO342arUZ1Sc5Pe0qxwlf6bp2uo6GNMWFFfWFu2E2LH0BJaUnP7Zl6b04ZSD6EwSs"
    "ez8nr2tW7Z11peEmIj63S0w6CcwMISXYGDJGM5hYKRh/etKB1TuS7x488cfPeS4E5eOk+eC653tZvacWObdOaffpYzPK"
    "hm9YG7WH3tlFVZhUlj6QYXFCt9cAzJoBS3r8UMqCkHI/SO01JEqEYUGCmgJo7bqxHK1d6FgYxOyApDpVSQCwYaON9Act"
    "KaxHYt8vnfVLchla+0rKsNaNnU/nvBKklVuT4egYjGFYSjbIFGzbhjaMlJQUGNcBGcLoASHcMS4U3bTX2zd3euX3uBdU"
    "bwReAUWD4K56qclN55xbOW/jd1INvaOjVa5TXeUXpLm+UKrf34ZYb5iZAVYgSSREvLJt+K0BG9cAcEFSHc+MhBMkNfVy"
    "CoBdR/pTveQ6Lzi7PrkemEunGkF1zY5Mf+L9IL28rHkMwYjq0K0nJo+/EHV1dSApYVwXWVmZePvDL7D6ky+AjEaAdvDI"
    "a6l255yD/rw+tZMLCjCj51lQixfDzWsLQb3hrFjY6Ppz+lYvWPeVMOfdkSMqXE+pSpeNtcM2BBSROLVfAsRFQgkVFGsY"
    "zcxunAnU/4KkAGCdvPATFUT1RmADoaQOVYBiNbt/eS7AJnVncYBlCqSxQzTy3B5YW7QGf11eCH9GGiJl5bjp5sm4bfKF"
    "NC9Uxt99twm+jCCcKMnth/3sOas6OG4c9AmTV/23p7OmDOxf89zmjRwdcU8HX0Ut57fI3vPi4XDH9+AL9ga7doKEJSAQ"
    "lxecJBaoF1GQ4RPbbCeo9bmh9XbS7jMAuBDCAydqKFQ+xZRtfzkenH/qAoqZjaVA2sS/IxKNUmlVmGvDNqLeGJxQDFW1"
    "YVq/dRc//tDduP2+x/Dl19+BKYWYmcJa5rz3VItBab6Yr86V0aCwe517ZtUj339PsSF3dPCV15hHZGTbvYd2A8jYNYTQ"
    "YRH5gpcw2BBDM4wABCghFTgukqp3EUGnBvD4zh83yAmWMcxgktIDO3RU1JZP0BU7PgNyFfDz6VCBxQmdYkBIGbd4NAon"
    "rAAh8Pb7n3L3VtmoLK9A/369sOqLrwheklUhMunN3aEXZx0eCpHQuwQ0tq5X0cF3dfCV1fATsnbbLM15EigAKipqGN+N"
    "oezeM+Hx3w/l88HABTM4vuN0si8TnbrE4zvf0HxiMGsmAkhYMA44VLuUI+W/15V7Dv7a4huEkida3HE0ZWdlcJ9z+sET"
    "8KJNi2YIhyOw2GD7vqPoLH2AEAwNBP2MVd/68eyydHiDDM0ESGD5pgxfeQWelZHNtyYWb47LnxjmCD2K9E6fIintQXj8"
    "F0JaiVhonMS7UByy3KAQPWnB8VGOiYc6VhBkwTBg120Q0boHdenmpSek418lQio+tTyOJa01kgMB3HfndERCEdi2jcXv"
    "fYSMJk1RWncQUopEwwfG54WsraMt73ye8T4sR8IhDbIkUs1hEd6yUDPohMXXK7/iL1ZZsIUrcZHM6j6EPYFpEGokWz5f"
    "vFLl+uSgkVD+xG82IjG9JZCUYAM4YRfaXUFO7CVTvGGJBtxEyuNfyv2nFEPipFmJUhIHDx/FvQ88AeW14LUUvvhmEzq0"
    "bQnl8aB75/b1lYkxRqgLeke+VWLz3ZIBXd8FrALMr57wKNDxHZ4LXZL/OYDP0ahTJ+Hxn8fCGgxh9QCJbAjpAYlEy4MT"
    "aDc2WB+B0VvZ1SsQrf4MVbs280kkLF//43J5AWEMG2IDKQ2kYD67T3esWLEanpQg2GhceP45iNWF0bfvGQiFQlCC4RqG"
    "1saEwuR3Ta6686r9Kv+11ifA7e8WIgbIT7zwaYzy/J0G2AlgAQAfUtq1UF5vU2ZKgyFLC3YAUw3bPoqaPYcBRE6S22Oc"
    "iKOt4J+S6tOxt+XTG0vSp4+4tUUEHJNIDWLk+YPgsSzEy1FOECIBbTQ+Wl4IVNYBXqHXPnvY30xU39biavfRevLzL5xd"
    "EECuAAaavydwPi6EXimAQnNig+OfPp3xwCVJzaZOEJ9uq0jt/tX3QWgwamrrEmN6ArNOzOnjoSI1mAJJAsP6VCNHla6b"
    "/bR/2KKV1dX1x4z+jWeZCMj7mWN8BXwKffzXD00NPy0l4537wxOSUlQnOwbhtSQMC4IEJBnDBjAGAhDkGJclaVNZ6W7t"
    "fkXaogpU1CQYM/+HHhkE/VsPX/4nnhxlBq1cCTnwn7hxJYCBg6AJ+B90gvS/13+v/3XX/wGmKOc9YawArgAAAABJRU5E"
    "rkJggg=="
)

# --------------------------------------------------------------------------
# Pure helper logic (no GUI-framework dependency -- independently testable)
# --------------------------------------------------------------------------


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


def _parse_window(text: str) -> timedelta | None | bool:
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


RULE_WEIGHT_NOTE = (
    "Severity and rule weight (0-100) are fixed for each kind of finding, to set the "
    "order of review. They are not calculated from the evidence, and the weight is not a "
    "probability."
)


NO_COVERAGE_NOTE = (
    "This report was made without a list of the files examined, so it does not say "
    "whether any file could not be read or any rule failed."
)


def _coverage_html(coverage: RunCoverage | None) -> str:
    """Render what could not be examined, then every source file's hash."""
    if coverage is None:
        return f'<p class="subtitle">{html.escape(NO_COVERAGE_NOTE)}</p>'
    problems = [
        f"{file.status.value.capitalize()}: {file.path}: {file.reason}"
        for file in not_fully_read(coverage.source_files)
    ]
    problems += [f"Not read: {path}: {reason}" for path, reason in coverage.unread]
    problems += [f"Rule failed: {rule}: {error}" for rule, error in coverage.rule_errors]
    problems += [f"Not examined, by choice: {text}" for text in coverage.skipped]
    items = "".join(f"<li>{html.escape(problem)}</li>" for problem in problems)
    rows = "".join(
        f"<tr><td>{html.escape(file.path)}</td><td>{file.status.value}</td>"
        f"<td>{file.sha256 or 'not available'}</td></tr>"
        for file in coverage.source_files
    )
    listed = f"<ul>{items}</ul>" if items else "<p>Nothing to report.</p>"
    return (
        f"<h2>Not examined, or only in part</h2>{listed}"
        "<h2>Source files</h2><table><thead><tr><th>File</th><th>Read</th><th>SHA-256</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
        f'<p class="subtitle">{html.escape(coverage.hash_note)}</p>'
    )


def findings_to_html(
    findings: list[CorrelationFinding],
    title: str = "Corrobora Findings",
    case_data: dict[str, str] | None = None,
    coverage: RunCoverage | None = None,
) -> str:
    """Render correlation findings as a self-contained HTML report.

    All text is HTML-escaped to prevent malformed/malicious artifact
    content (e.g. a crafted filename) from breaking the report.

    Args:
        findings: The findings to render, in display order.
        title: A title for the report.
        case_data: Optional case metadata (examiner, case number, etc.,
            as entered via the GUI's "Case Data" dialog) to render as
            a header block above the findings table. Blank values are
            omitted; no block is rendered if ``case_data`` is ``None``
            or every value is blank.
        coverage: What the run could and could not examine. Without it,
            the report says that this is not known.

    Returns:
        A complete, self-contained HTML document as a string.
    """
    case_data_rows = [
        f"<tr><th>{html.escape(key)}</th><td>{html.escape(value)}</td></tr>"
        for key, value in (case_data or {}).items()
        if value.strip()
    ]
    case_data_html = (
        f'<table class="case-data">{"".join(case_data_rows)}</table>' if case_data_rows else ""
    )
    rows = []
    for finding in findings:
        evidence_html = "<br>".join(html.escape(e) for e in finding.evidence)
        sources_html = "<br>".join(html.escape(s) for s in finding.source_paths)
        rows.append(
            f'<tr class="sev-{finding.severity.value}">'
            f"<td>{html.escape(finding.severity.value.upper())}</td>"
            f"<td>{finding.score}</td>"
            f"<td>{html.escape(finding.rule_name)}</td>"
            f"<td>{html.escape(finding.description)}</td>"
            f"<td>{evidence_html}</td>"
            f"<td>{sources_html}</td>"
            f"</tr>"
        )
    table_rows = "\n".join(rows) if rows else (
        f'<tr><td colspan="6">{html.escape(NO_FINDINGS_TEXT)}</td></tr>'
    )
    generated_at = datetime.now(UTC).isoformat()

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; margin: 1.5rem;
          background: #fafafa; color: #1a1a1a; }}
  h1 {{ font-size: 1.4rem; margin-bottom: 0.2rem; }}
  .subtitle {{ color: #555; margin-bottom: 1rem; font-size: 0.85rem; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff;
           box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
  th, td {{ border: 1px solid #e0e0e0; padding: 6px 10px; font-size: 0.85rem;
            text-align: left; vertical-align: top; }}
  th {{ background: #2d2d2d; color: #fff; }}
  tr.sev-high {{ background: #fdecea; }}
  tr.sev-medium {{ background: #fff8e1; }}
  tr.sev-low {{ background: #eaf2f8; }}
  tr.sev-info {{ background: #f4f4f4; }}
  table.case-data {{ width: auto; margin-bottom: 1rem; }}
  table.case-data th {{ background: #eee; color: #1a1a1a; text-align: right; }}
</style>
</head>
<body>
<h1>{html.escape(title)}</h1>
<div class="subtitle">
Generated {html.escape(generated_at)} &middot; {len(findings)} finding(s)
</div>
{case_data_html}
<table>
<thead><tr>
<th>Severity</th><th>Rule weight</th><th>Rule</th><th>Description</th><th>Evidence</th><th>Sources</th>
</tr></thead>
<tbody>
{table_rows}
</tbody>
</table>
<p class="subtitle">{html.escape(RULE_WEIGHT_NOTE)}</p>
{_coverage_html(coverage)}
</body>
</html>
"""


def generate_sample_mft_bytes() -> bytes:  # pylint: disable=too-many-statements
    """Build a small, real, parseable synthetic ``$MFT`` file for demo/testing.

    Note:
        ``too-many-statements`` is intentionally suppressed: this
        function hand-assembles real, spec-correct NTFS binary
        records (including a valid fixup/update-sequence-array), the
        same category of justified complexity as the equivalent
        binary-construction code in ``mft.py``'s own test fixtures.

    ``evtx.py``, ``registry.py``, and ``prefetch.py`` all wrap
    read-only third-party parsing libraries, so Corrobora cannot
    generate valid sample files for those formats. The MFT parser,
    however, is a from-scratch binary implementation (see
    ``mft.py``), so this function can build genuinely valid,
    spec-correct sample records -- including one with real
    timestomping -- to let a user try the GUI's MFT analysis without
    needing a real disk image.

    Returns:
        Bytes for a 3-record synthetic ``$MFT`` file: one ordinary
        file, one directory, and one file with backdated
        ``$STANDARD_INFORMATION`` timestamps (i.e. timestomped).
    """

    def _build_resident_attribute(attr_type: int, content: bytes) -> bytes:
        content_offset = 24
        total_len = content_offset + len(content)
        padding = (8 - total_len % 8) % 8
        total_len += padding
        attr = bytearray(total_len)
        attr[0:4] = attr_type.to_bytes(4, "little")
        attr[4:8] = total_len.to_bytes(4, "little")
        attr[16:20] = len(content).to_bytes(4, "little")
        attr[20:22] = content_offset.to_bytes(2, "little")
        attr[content_offset : content_offset + len(content)] = content
        return bytes(attr)

    def _filetime(dt: datetime) -> bytes:
        epoch = datetime(1601, 1, 1, tzinfo=UTC)
        ticks = int((dt - epoch).total_seconds() * 10_000_000)
        return ticks.to_bytes(8, "little")

    def _build_record(  # pylint: disable=too-many-arguments,too-many-locals
        *,
        filename: str,
        si_creation: datetime,
        si_modification: datetime,
        si_mft_modification: datetime,
        si_access: datetime,
        fn_creation: datetime,
        is_directory: bool = False,
    ) -> bytes:
        # Argument/local count intentionally suppressed: each parameter
        # is one distinct timestamp field in the real NTFS record being
        # constructed, and each local is one distinct byte-offset value
        # in that binary layout -- the same justified complexity as the
        # equivalent construction code in mft.py's test fixtures.
        record = bytearray(1024)
        record[0:4] = b"FILE"
        usa_offset = 48
        usa_count = 3
        record[4:6] = usa_offset.to_bytes(2, "little")
        record[6:8] = usa_count.to_bytes(2, "little")
        record[16:18] = (1).to_bytes(2, "little")
        record[18:20] = (1).to_bytes(2, "little")
        first_attr_offset = 56
        record[20:22] = first_attr_offset.to_bytes(2, "little")
        flags = 0x0001 | (0x0002 if is_directory else 0)
        record[22:24] = flags.to_bytes(2, "little")

        usn = b"\x01\x00"
        record[usa_offset : usa_offset + 2] = usn
        record[usa_offset + 2 : usa_offset + 4] = b"\xAB\xCD"
        record[usa_offset + 4 : usa_offset + 6] = b"\xEF\x01"
        record[510:512] = usn
        record[1022:1024] = usn

        si_content = (
            _filetime(si_creation)
            + _filetime(si_modification)
            + _filetime(si_mft_modification)
            + _filetime(si_access)
            + b"\x00" * 24
        )
        si_attr = _build_resident_attribute(0x10, si_content)
        offset = first_attr_offset
        record[offset : offset + len(si_attr)] = si_attr
        offset += len(si_attr)

        name_utf16 = filename.encode("utf-16-le")
        fn_content = (
            (5).to_bytes(8, "little")  # parent record number
            + _filetime(fn_creation) * 4  # FN creation/mod/mft-mod/access all = creation
            + (1024).to_bytes(8, "little")
            + (1024).to_bytes(8, "little")
            + (0).to_bytes(4, "little")
            + (0).to_bytes(4, "little")
            + bytes([len(filename)])
            + bytes([1])
            + name_utf16
        )
        fn_attr = _build_resident_attribute(0x30, fn_content)
        record[offset : offset + len(fn_attr)] = fn_attr
        offset += len(fn_attr)

        record[offset : offset + 4] = (0xFFFFFFFF).to_bytes(4, "little")
        used_size = offset + 4
        record[24:28] = used_size.to_bytes(4, "little")
        record[28:32] = (1024).to_bytes(4, "little")
        return bytes(record)

    ordinary_time = datetime(2024, 1, 10, 9, 0, 0, tzinfo=UTC)
    later_time = datetime(2024, 5, 2, 14, 30, 0, tzinfo=UTC)
    real_creation = datetime(2024, 6, 20, 3, 0, 0, tzinfo=UTC)
    backdated = datetime(2011, 3, 1, 0, 0, 0, tzinfo=UTC)

    ordinary_file = _build_record(
        filename="report.docx",
        si_creation=ordinary_time,
        si_modification=later_time,
        si_mft_modification=later_time,
        si_access=later_time,
        fn_creation=ordinary_time,
    )
    directory = _build_record(
        filename="Documents",
        si_creation=ordinary_time,
        si_modification=ordinary_time,
        si_mft_modification=ordinary_time,
        si_access=ordinary_time,
        fn_creation=ordinary_time,
        is_directory=True,
    )
    timestomped_file = _build_record(
        filename="svchost_updater.exe",
        si_creation=backdated,
        si_modification=backdated,
        si_mft_modification=real_creation,  # tool forgot to fake this one
        si_access=backdated,
        fn_creation=real_creation,
    )

    return ordinary_file + directory + timestomped_file


# --------------------------------------------------------------------------
# Logging bridge: root logger -> GUI text widget (thread-safe via Qt signals)
# --------------------------------------------------------------------------


class QtLogHandler(QObject, logging.Handler):
    """A logging handler that emits formatted records as a Qt signal.

    Log records can originate on a background worker thread, but Qt
    widgets may only be safely updated from the GUI thread. Qt's
    signal/slot mechanism auto-queues delivery when the emitting
    thread differs from the receiving (slot-owning) object's thread,
    so this handler needs no manual queue or polling loop -- it just
    emits, and Qt handles getting the call onto the GUI thread safely.

    Note:
        ``QObject`` must be the first base class: PyQt5's ``sip``
        metaclass requires it for this style of multiple inheritance.
    """

    log_emitted = pyqtSignal(str)

    def __init__(self) -> None:
        """Initialize the handler."""
        QObject.__init__(self)
        logging.Handler.__init__(self)
        self.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))

    def emit(self, record: logging.LogRecord) -> None:
        """Format a log record and emit it.

        Args:
            record: The log record to handle.
        """
        try:
            self.log_emitted.emit(self.format(record))
        except Exception:  # noqa: BLE001 pylint: disable=broad-exception-caught
            # Deliberately broad: logging.Handler.emit must never raise,
            # per the standard library's own handler contract.
            self.handleError(record)


# --------------------------------------------------------------------------
# Background analysis worker
# --------------------------------------------------------------------------


class AnalysisWorker(QObject):  # pylint: disable=too-few-public-methods
    """Runs :func:`run_analysis` on a background ``QThread``.

    Note:
        ``too-few-public-methods`` is intentionally suppressed: this
        is a minimal QThread worker with a single ``run`` entry
        point, the standard PyQt5 pattern for offloading work off
        the GUI thread.

    Attributes:
        finished: Emitted with the resulting :class:`AnalysisOutcome`
            once the run completes.
    """

    finished = pyqtSignal(object)

    def __init__(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        evtx_paths: list[str | Path],
        registry_paths: list[str | Path],
        prefetch_paths: list[str | Path],
        mft_paths: list[str | Path],
        rules: list[CorrelationRule] | None,
        execution_window: timedelta | None = None,
        zip_paths: Sequence[str | Path] = (),
    ) -> None:
        """Initialize the worker with the arguments to pass to :func:`run_analysis`."""
        super().__init__()
        self._args = (evtx_paths, registry_paths, prefetch_paths, mft_paths, rules)
        self._options = {"execution_window": execution_window, "zip_paths": zip_paths}

    def run(self) -> None:
        """Run the analysis and emit :attr:`finished` with the outcome."""
        self.finished.emit(run_analysis(*self._args, **self._options))


# Corroboration-score fill colors, bucketed by strength. Deliberately the
# same palette as _SEVERITY_COLORS for visual consistency, but keyed by
# score magnitude rather than the Severity enum. The score is an
# application's share of examined artifact types that mention it (see
# AppCorroboration.score); rule findings' fixed weights are not drawn.
_SCORE_BAR_COLORS: tuple[tuple[int, str], ...] = (
    (75, "#c0392b"),
    (50, "#d68910"),
    (25, "#2471a3"),
    (0, "#566573"),
)


def _score_bar_color(score: int) -> QColor:
    """Return the fill color for a given corroboration score.

    Args:
        score: A 0-100 corroboration score.

    Returns:
        The color for the highest threshold ``score`` meets or exceeds.
    """
    for threshold, color in _SCORE_BAR_COLORS:
        if score >= threshold:
            return QColor(color)
    return QColor(_SCORE_BAR_COLORS[-1][1])


def _share_cell(app: AppCorroboration) -> str:
    """The panel's cell for one application: a number is drawn as a bar.

    The score is set to 0 when fewer than two artifact types were
    examined, which is not the share that has the name, so the counts are
    shown as text instead.
    """
    if app.examined_count < 2:
        return f"{app.found_count} of {app.examined_count} examined"
    return str(app.score)


def _presence_status(presence: ArtifactPresence) -> tuple[tuple[str, str], str]:
    """Return the display symbol, label, and color for one artifact presence.

    An artifact type with no data loaded is shown as "Not Examined" in
    grey rather than "Not Found" in red: it says nothing about the
    application either way.

    Args:
        presence: The presence entry to describe.

    Returns:
        ``((symbol, label), color)``.
    """
    if not presence.examined:
        return ("–", "Not Examined"), "#808b96"
    if presence.found:
        return ("✓", "Found"), "#2e7d32"
    return ("✗", "Not Found"), "#c0392b"


class _ScoreBarDelegate(QStyledItemDelegate):
    """Paints a tree/table cell as a filled bar followed by a percentage label.

    Renders a corroboration score visually (e.g. a mostly filled bar
    for a strong score) rather than as a bare number. Falls back to
    plain-text rendering for any cell whose text isn't a bare integer
    (see :meth:`paint`), so it's safe to reuse across every column
    it's attached to -- including tree columns that mix numeric score
    rows with non-numeric "Found"/"Not Found" rows.
    """

    _BAR_HEIGHT = 14
    _EMPTY_COLOR = QColor("#e5e8ec")

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: QModelIndex) -> None:
        """Paint the score bar and label for one cell.

        Args:
            painter: The active painter.
            option: Style options for this cell (position, size, etc.).
            index: The model index being painted.
        """
        try:
            score = int(index.data())
        except (TypeError, ValueError):
            super().paint(painter, option, index)
            return

        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)

        label = f"{score}%"
        label_width = painter.fontMetrics().horizontalAdvance(label)
        cell = option.rect
        bar_width = max(cell.width() - label_width - 16, 10)
        bar_rect = QRect(
            cell.left() + 4,
            cell.top() + (cell.height() - self._BAR_HEIGHT) // 2,
            bar_width,
            self._BAR_HEIGHT,
        )

        painter.setPen(Qt.NoPen)
        painter.setBrush(self._EMPTY_COLOR)
        painter.drawRoundedRect(bar_rect, 3, 3)

        fill_width = int(bar_rect.width() * min(max(score, 0), 100) / 100)
        if fill_width > 0:
            fill_rect = QRect(bar_rect.x(), bar_rect.y(), fill_width, bar_rect.height())
            painter.setBrush(_score_bar_color(score))
            painter.drawRoundedRect(fill_rect, 3, 3)

        painter.setPen(QColor("#1a1a1a"))
        label_rect = QRect(bar_rect.right() + 8, cell.top(), label_width + 4, cell.height())
        painter.drawText(label_rect, Qt.AlignVCenter | Qt.AlignLeft, label)

        painter.restore()


# --------------------------------------------------------------------------
# Styling
# --------------------------------------------------------------------------

# A sage/olive green base with white input surfaces and plain,
# neutral-toned buttons -- matching the *LEAPP family's actual GUI
# convention (a muted green canvas, white fields, unadorned gray
# buttons) rather than Corrobora's earlier plum/blue palette.
_THEME_BG = "#5C6E4E"
_THEME_PANEL = "#64775A"
_THEME_BORDER = "#374029"
_THEME_INPUT_BG = "#FFFFFF"
_THEME_INPUT_FG = "#1A1A1A"
_THEME_ACCENT = "#3D7A34"
_THEME_ACCENT_HOVER = "#336429"
_THEME_FG = "#1A1A1A"
_THEME_BUTTON_BG = "#E6E3D6"
_THEME_BUTTON_BORDER = "#8B8B78"
_THEME_BUTTON_HOVER = "#D6D2C0"

_STYLESHEET = f"""
QMainWindow {{
    background-color: {_THEME_BG};
}}
QWidget {{
    color: {_THEME_FG};
}}
QGroupBox {{
    font-weight: bold;
    border: 1px solid {_THEME_BORDER};
    border-radius: 6px;
    margin-top: 10px;
    padding-top: 10px;
    background-color: {_THEME_PANEL};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 4px;
    color: {_THEME_FG};
    background-color: {_THEME_BG};
}}
QLineEdit, QPlainTextEdit, QTextEdit, QTreeWidget, QListWidget {{
    background-color: {_THEME_INPUT_BG};
    color: {_THEME_INPUT_FG};
    border: 1px solid {_THEME_BORDER};
    border-radius: 4px;
}}
QPlainTextEdit#detailText {{
    font-family: Consolas, "Courier New", monospace;
}}
QListWidget::item:selected, QTreeWidget::item:selected {{
    background-color: {_THEME_ACCENT};
    color: #ffffff;
}}
/* Checkbox indicators are drawn explicitly with plain colors rather
   than left to Qt's native theme rendering: without this, the
   indicator's checkmark glyph and box come from the OS's native
   widget style, which can render with poor (sometimes invisible)
   contrast against custom QSS colors depending on the user's Windows
   light/dark theme -- explicit colors here make visibility consistent
   regardless of the host OS theme. */
QTreeWidget::indicator, QListWidget::indicator, QCheckBox::indicator {{
    width: 14px;
    height: 14px;
    border: 1px solid {_THEME_BORDER};
    border-radius: 2px;
    background-color: {_THEME_INPUT_BG};
}}
QTreeWidget::indicator:checked, QListWidget::indicator:checked, QCheckBox::indicator:checked {{
    background-color: {_THEME_ACCENT};
}}
QPushButton {{
    padding: 6px 14px;
    border: 1px solid {_THEME_BUTTON_BORDER};
    border-radius: 2px;
    background-color: {_THEME_BUTTON_BG};
    color: {_THEME_INPUT_FG};
}}
QPushButton:hover {{
    background-color: {_THEME_BUTTON_HOVER};
}}
QPushButton:disabled {{
    background-color: #c9c7bb;
    color: #8a8a80;
}}
QPushButton#runButton {{
    background-color: {_THEME_BUTTON_BG};
    color: {_THEME_INPUT_FG};
    font-weight: bold;
    font-size: 11pt;
    padding: 10px 24px;
    border: 1px solid {_THEME_BUTTON_BORDER};
}}
QPushButton#runButton:hover {{
    background-color: {_THEME_BUTTON_HOVER};
}}
QPushButton#runButton:disabled {{
    background-color: #c9c7bb;
    color: #8a8a80;
}}
QHeaderView::section {{
    background-color: {_THEME_BORDER};
    color: #ffffff;
    padding: 4px;
    border: none;
}}
QProgressBar {{
    border: 1px solid {_THEME_BORDER};
    border-radius: 4px;
    background-color: {_THEME_INPUT_BG};
    color: {_THEME_INPUT_FG};
    text-align: center;
}}
QProgressBar::chunk {{
    background-color: {_THEME_ACCENT};
}}
"""


# --------------------------------------------------------------------------
# Main application
# --------------------------------------------------------------------------


class CorroboraMainWindow(  # pylint: disable=too-many-instance-attributes,too-few-public-methods
    QMainWindow
):
    """The main Corrobora GUI window.

    Note:
        ``too-many-instance-attributes`` is intentionally suppressed:
        each attribute is a distinct widget or piece of state this
        window owns, which is inherent to a GUI class of this size,
        not incidental complexity. ``too-few-public-methods`` is also
        suppressed: this is a window class driven entirely by
        widget-bound callbacks (buttons, selection events), all
        intentionally private (leading underscore) since none are
        meant to be called from outside the class, not a library
        class meant to expose a broader public API.

    An analyst points this window at one evidence source (a folder or
    ``.zip``), picks which artifact categories and validation rule
    categories to run, and runs the analysis on a background
    ``QThread`` (see :meth:`_start_analysis`) so the UI never freezes.
    The thread communicates back to the GUI thread exclusively via Qt
    signals (see :class:`AnalysisWorker`, :class:`QtLogHandler`).
    """

    def __init__(self) -> None:
        """Initialize the window and build all widgets."""
        super().__init__()
        self.setWindowTitle(_WINDOW_TITLE)
        self.resize(*_WINDOW_SIZE)
        self._set_window_icon()

        self._discovered: DiscoveredArtifacts | None = None
        self._last_findings: list[CorrelationFinding] = []
        # What the last run examined; None until a run has completed.
        self._last_coverage: RunCoverage | None = None
        # The case, and the categories left out, of the current run.
        self._run_artifacts: DiscoveredArtifacts | None = None
        self._run_skipped: tuple[str, ...] = ()
        self._last_app_corroboration: list[AppCorroboration] = []
        self._last_execution_findings: list[ProgramExecutionFinding] = []
        self._last_execution_evidence: tuple[EvidenceRecord, ...] = ()
        self._last_report_path: Path | None = None
        self._analysis_running = False
        self._artifact_items: dict[str, QListWidgetItem] = {}
        self._rule_items: dict[str, QListWidgetItem] = {}
        self._case_data: dict[str, str] = {}
        self._worker: AnalysisWorker | None = None
        self._thread: QThread | None = None
        self._log_handler: QtLogHandler | None = None
        self._case_path: str | None = None
        self._path_display: CasePathDisplay | None = None
        self._detail_raw = ""

        scroll_area = QScrollArea()
        scroll_area.setWidgetResizable(True)
        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(8, 0, 8, 8)
        layout.setSpacing(10)

        self._build_header(layout)
        self._build_evidence_section(layout)
        self._build_output_section(layout)
        self._build_available_modules_section(layout)
        self._build_run_controls(layout)
        self._build_execution_corroboration_panel(layout)
        self._build_app_corroboration_panel(layout)
        self._build_rule_findings_panel(layout)
        self._build_finding_detail_panel(layout)
        self._build_log_panel(layout)
        layout.addStretch(1)

        scroll_area.setWidget(content)
        self.setCentralWidget(scroll_area)

        self._attach_logging()
        self.setStyleSheet(_STYLESHEET)
        self.showMaximized()

    def _set_window_icon(self) -> None:
        """Set the window/taskbar icon from the embedded logo badge."""
        try:
            pixmap = QPixmap()
            pixmap.loadFromData(base64.b64decode(_LOGO_ICON_PNG_B64))
        except ValueError as exc:
            logger.warning("Could not set window icon: %s", exc)
            return
        if not pixmap.isNull():
            self.setWindowIcon(QIcon(pixmap))

    # -- widget construction -------------------------------------------------

    _HEADER_BANNER_HEIGHT = 64
    """Fixed display height for the header banner.

    The embedded artwork's native size is much taller than a header
    needs; left unscaled, it ate a large share of vertical space and
    pushed the checkboxes/results below the fold on common laptop and
    1080p-class screens, forcing more scrolling than the content
    otherwise requires.
    """

    def _build_header(self, layout: QVBoxLayout) -> None:
        """Build the branded header banner at the top of the window.

        Falls back to a plain text title (no crash) if the embedded
        logo image data can't be decoded for any reason -- branding
        is cosmetic and must never prevent the application from
        starting.

        Args:
            layout: The top-level content layout to add the header to.
        """
        header = QWidget()
        header.setStyleSheet("background-color: #ffffff;")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 8, 0, 8)
        try:
            pixmap = QPixmap()
            pixmap.loadFromData(base64.b64decode(_LOGO_BANNER_PNG_B64))
            if pixmap.isNull():
                raise ValueError("banner image data decoded to an empty pixmap")
        except ValueError as exc:
            logger.warning("Could not load header banner image: %s", exc)
            fallback = QLabel("Corrobora")
            fallback.setStyleSheet("color: #4a90d9; font-size: 18pt; font-weight: bold;")
            header_layout.addWidget(fallback, alignment=Qt.AlignCenter)
        else:
            scaled = pixmap.scaledToHeight(
                self._HEADER_BANNER_HEIGHT, Qt.SmoothTransformation
            )
            banner_label = QLabel()
            banner_label.setPixmap(scaled)
            header_layout.addWidget(banner_label, alignment=Qt.AlignCenter)
        layout.addWidget(header)

    def _build_evidence_section(self, layout: QVBoxLayout) -> None:
        """Build the "Evidence Source" section: one field + browse buttons.

        Accepts a folder, a case ``.zip``, or a disk image (E01/EWF,
        VHD/VHDX, VMDK, raw/dd) -- all three feed the same
        :meth:`_scan_evidence`, since :func:`case_ingest.load_case`
        already dispatches on what it's given.
        """
        group = QGroupBox("Evidence Source")
        group_layout = QHBoxLayout(group)
        self._evidence_path_edit = QLineEdit()
        self._evidence_path_edit.setReadOnly(True)
        self._evidence_path_edit.setPlaceholderText(
            "Select an evidence folder, a case .zip archive, or a disk image..."
        )
        group_layout.addWidget(self._evidence_path_edit, stretch=1)
        browse_folder_button = QPushButton("Browse Folder...")
        browse_folder_button.clicked.connect(self._browse_evidence_folder)
        group_layout.addWidget(browse_folder_button)
        browse_zip_button = QPushButton("...or a ZIP")
        browse_zip_button.clicked.connect(self._browse_evidence_zip)
        group_layout.addWidget(browse_zip_button)
        browse_image_button = QPushButton("...or a Disk Image")
        browse_image_button.clicked.connect(self._browse_evidence_image)
        group_layout.addWidget(browse_image_button)
        layout.addWidget(group)

    def _build_output_section(self, layout: QVBoxLayout) -> None:
        """Build the "Output Path" section: where reports auto-save to.

        Mirrors the *LEAPP family's convention of a base output path
        plus a separate, editable "Folder name" field for the specific
        run's subfolder (pre-filled with a timestamped default) rather
        than saving reports directly into the base path.
        """
        group = QGroupBox("Select Output Path")
        group_layout = QVBoxLayout(group)

        path_row = QWidget()
        path_row_layout = QHBoxLayout(path_row)
        path_row_layout.setContentsMargins(0, 0, 0, 0)
        self._output_dir_edit = QLineEdit()
        self._output_dir_edit.setReadOnly(True)
        self._output_dir_edit.setPlaceholderText(
            "Optional -- select a folder to auto-save each report to..."
        )
        path_row_layout.addWidget(self._output_dir_edit, stretch=1)
        browse_button = QPushButton("Browse Folder")
        browse_button.clicked.connect(self._browse_output_dir)
        path_row_layout.addWidget(browse_button)
        group_layout.addWidget(path_row)

        folder_name_row = QWidget()
        folder_name_layout = QHBoxLayout(folder_name_row)
        folder_name_layout.setContentsMargins(0, 0, 0, 0)
        folder_name_layout.addWidget(QLabel("Folder name:"))
        self._output_folder_name_edit = QLineEdit()
        self._output_folder_name_edit.setText(
            f"Corrobora_Output_{datetime.now():%Y-%m-%d_%A_%H%M%S}"
        )
        folder_name_layout.addWidget(self._output_folder_name_edit, stretch=1)
        group_layout.addWidget(folder_name_row)

        layout.addWidget(group)

    def _effective_output_dir(self) -> Path | None:
        """Return the actual per-run output directory, if a base path is set.

        Returns:
            ``<output dir>/<folder name>`` if both fields are set (the
            folder name is treated as optional and the base path used
            as-is if it's blank), or ``None`` if no base output
            directory has been chosen at all.
        """
        base = self._output_dir_edit.text().strip()
        if not base:
            return None
        folder_name = self._output_folder_name_edit.text().strip()
        return Path(base) / folder_name if folder_name else Path(base)

    def _build_available_modules_section(self, layout: QVBoxLayout) -> None:
        """Build the "Available Modules" checklist: a single flat, filterable list.

        Mirrors the *LEAPP family's actual "Available Modules" widget:
        one flat, alphabetically-sorted, searchable list of checkable
        entries -- rather than a category-grouped tree -- mixing both
        the artifact categories Corrobora can discover (see
        :data:`_ARTIFACT_CATEGORIES`) and the individual validation
        rules it can run (built from
        :data:`~corrobora.rules.rule_registry.RULE_REGISTRY`, so a new
        rule or category appears here automatically without a code
        change). Each entry's label follows the same
        ``Category [Description | source_file]``-style convention.
        """
        group = QGroupBox("Available Modules")
        group_layout = QVBoxLayout(group)

        self._modules_list = QListWidget()
        self._modules_list.setMinimumHeight(260)

        entries: list[tuple[str, QListWidgetItem]] = []
        for field, label in _ARTIFACT_CATEGORIES:
            item = QListWidgetItem(f"Artifact Category [{label}]")
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(Qt.Checked)
            self._artifact_items[field] = item
            entries.append((item.text(), item))

        for rule_name, rule_cls in RULE_REGISTRY.items():
            source_file = rule_cls.__module__.rsplit(".", maxsplit=1)[-1] + ".py"
            item = QListWidgetItem(
                f"{_rule_category_label(rule_cls.category)} "
                f"[{_rule_display_name(rule_name)} | {source_file}]"
            )
            item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
            item.setCheckState(Qt.Checked)
            self._rule_items[rule_name] = item
            entries.append((item.text(), item))

        for _text, item in sorted(entries, key=lambda pair: pair[0]):
            self._modules_list.addItem(item)
        self._modules_list.itemChanged.connect(lambda _item: self._update_module_count())

        group_layout.addWidget(self._build_modules_controls())
        group_layout.addWidget(self._modules_list)
        self._module_count_label = QLabel()
        group_layout.addWidget(self._module_count_label, alignment=Qt.AlignRight)
        layout.addWidget(group)
        self._update_module_count()

    def _build_modules_controls(self) -> QWidget:
        """Build the search box + Select All/Deselect All/Load/Save Profile row.

        Returns:
            The container widget to place above the modules list.
        """
        row = QWidget()
        row_layout = QHBoxLayout(row)
        row_layout.setContentsMargins(0, 0, 0, 0)

        filter_edit = QLineEdit()
        filter_edit.setPlaceholderText("Search modules...")
        filter_edit.textChanged.connect(self._filter_modules_list)
        row_layout.addWidget(filter_edit, stretch=1)

        select_all_button = QPushButton("Select All")
        select_all_button.clicked.connect(lambda: self._set_all_modules_checked(True))
        row_layout.addWidget(select_all_button)

        deselect_all_button = QPushButton("Deselect All")
        deselect_all_button.clicked.connect(lambda: self._set_all_modules_checked(False))
        row_layout.addWidget(deselect_all_button)

        load_profile_button = QPushButton("Load Profile")
        load_profile_button.clicked.connect(self._load_profile)
        row_layout.addWidget(load_profile_button)

        save_profile_button = QPushButton("Save Profile")
        save_profile_button.clicked.connect(self._save_profile)
        row_layout.addWidget(save_profile_button)

        return row

    def _filter_modules_list(self, text: str) -> None:
        """Show only module entries whose label contains ``text``.

        Args:
            text: The filter text; empty shows everything.
        """
        query = text.strip().lower()
        for i in range(self._modules_list.count()):
            item = self._modules_list.item(i)
            item.setHidden(bool(query) and query not in item.text().lower())

    def _set_all_modules_checked(self, checked: bool) -> None:
        """Check or uncheck every entry in the modules list.

        Args:
            checked: ``True`` to check every entry, ``False`` to
                uncheck.
        """
        state = Qt.Checked if checked else Qt.Unchecked
        self._modules_list.blockSignals(True)
        try:
            for i in range(self._modules_list.count()):
                self._modules_list.item(i).setCheckState(state)
        finally:
            self._modules_list.blockSignals(False)
        self._update_module_count()

    def _update_module_count(self) -> None:
        """Refresh the "Number of selected modules" counter label."""
        total = self._modules_list.count()
        selected = sum(
            1
            for i in range(total)
            if self._modules_list.item(i).checkState() == Qt.Checked
        )
        self._module_count_label.setText(f"Number of selected modules: {selected} / {total}")

    def _save_profile(self) -> None:
        """Save the current module selection to a JSON profile file."""
        target, _selected_filter = QFileDialog.getSaveFileName(
            self, "Save module selection profile", "corrobora_profile.json",
            "JSON files (*.json)",
        )
        if not target:
            return
        profile = {
            "artifact_categories": {
                field: item.checkState() == Qt.Checked
                for field, item in self._artifact_items.items()
            },
            "rules": {
                rule_name: item.checkState() == Qt.Checked
                for rule_name, item in self._rule_items.items()
            },
        }
        try:
            Path(target).write_text(json.dumps(profile, indent=2), encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Save profile failed", str(exc))

    def _load_profile(self) -> None:
        """Load a module selection from a previously saved JSON profile file."""
        source, _selected_filter = QFileDialog.getOpenFileName(
            self, "Load module selection profile", filter="JSON files (*.json)"
        )
        if not source:
            return
        try:
            profile = json.loads(Path(source).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            QMessageBox.critical(self, "Load profile failed", str(exc))
            return

        self._modules_list.blockSignals(True)
        try:
            for field, checked in profile.get("artifact_categories", {}).items():
                if field in self._artifact_items:
                    self._artifact_items[field].setCheckState(
                        Qt.Checked if checked else Qt.Unchecked
                    )
            for rule_name, checked in profile.get("rules", {}).items():
                rule_name = RENAMED_RULES.get(rule_name, rule_name)
                if rule_name in self._rule_items:
                    self._rule_items[rule_name].setCheckState(
                        Qt.Checked if checked else Qt.Unchecked
                    )
        finally:
            self._modules_list.blockSignals(False)
        self._update_module_count()

    def _add_relative_paths_check(self, row: QHBoxLayout) -> QCheckBox:
        """Add the "Relative paths" checkbox (off by default, like the CLI)
        to ``row`` and return it."""
        check = QCheckBox("Relative paths")
        check.setToolTip(
            "Show file paths relative to the case, hiding the folder it was "
            "loaded from (which often includes your user name). Applies to the "
            "evidence source field, the detail pane and the log."
        )
        check.toggled.connect(self._refresh_path_display)
        row.addSpacing(16)
        row.addWidget(check)
        return check

    def _build_run_controls(self, layout: QVBoxLayout) -> None:
        """Build the secondary-actions row and the Process/Close/Case Data bar."""
        secondary_bar = QWidget()
        secondary_layout = QHBoxLayout(secondary_bar)
        secondary_layout.setContentsMargins(0, 0, 0, 0)

        self._export_button = QPushButton("Export a Copy...")
        self._export_button.clicked.connect(self._export_html)
        self._export_button.setEnabled(False)
        secondary_layout.addWidget(self._export_button)

        self._open_report_button = QPushButton("Open Report in Browser")
        self._open_report_button.clicked.connect(self._open_report)
        self._open_report_button.setEnabled(False)
        secondary_layout.addWidget(self._open_report_button)

        self._open_output_folder_button = QPushButton("Open Output Folder")
        self._open_output_folder_button.clicked.connect(self._open_output_folder)
        self._open_output_folder_button.setEnabled(False)
        secondary_layout.addWidget(self._open_output_folder_button)

        sample_button = QPushButton("Generate Sample $MFT Data...")
        sample_button.clicked.connect(self._generate_sample_mft)
        secondary_layout.addWidget(sample_button)

        self._status_label = QLabel("Ready.")
        secondary_layout.addWidget(self._status_label, stretch=1)

        self._progress = QProgressBar()
        self._progress.setRange(0, 1)
        self._progress.setValue(0)
        self._progress.setFixedWidth(150)
        secondary_layout.addWidget(self._progress)

        layout.addWidget(secondary_bar)

        # A separate bottom bar for the primary Process/Close/Case Data
        # actions, matching the *LEAPP family's convention of keeping
        # those three controls visually distinct from the secondary
        # export/report actions above.
        primary_bar = QWidget()
        primary_layout = QHBoxLayout(primary_bar)
        primary_layout.setContentsMargins(0, 0, 0, 0)

        self._run_button = QPushButton("Process")
        self._run_button.setObjectName("runButton")
        self._run_button.clicked.connect(self._start_analysis)
        primary_layout.addWidget(self._run_button)

        close_button = QPushButton("Close")
        close_button.clicked.connect(self.close)
        primary_layout.addWidget(close_button)

        primary_layout.addSpacing(16)
        primary_layout.addWidget(QLabel("Correlation window (seconds):"))
        # Deliberately empty by default: there is no validated window, so
        # program-execution corroboration only runs when the examiner
        # chooses one (see run_analysis).
        self._window_edit = QLineEdit()
        self._window_edit.setPlaceholderText("required for Program Execution")
        self._window_edit.setFixedWidth(220)
        self._window_edit.setToolTip(
            "Maximum spread between process-start timestamps from different "
            "sources. Exit times (BAM/DAM) are not limited by it. Not a validated "
            "forensic threshold. Leave empty to skip Program Execution Corroboration."
        )
        primary_layout.addWidget(self._window_edit)

        self._relative_paths_check = self._add_relative_paths_check(primary_layout)

        primary_layout.addStretch(1)

        case_data_button = QPushButton("Case Data")
        case_data_button.clicked.connect(self._open_case_data_dialog)
        primary_layout.addWidget(case_data_button)

        layout.addWidget(primary_bar)

    def _build_execution_corroboration_panel(self, layout: QVBoxLayout) -> None:
        """Build the program-execution corroboration results tree.

        One row per program with execution evidence: its result and the
        sources that agree. Selecting a row shows the full report and
        every evidence record in the detail pane. Rows are ordered
        Partially Corroborated, then Needs Review, then Corroborated, so
        results that need attention come first; the filter box narrows
        the list by program name.
        """
        group = QGroupBox("Program Execution Corroboration")
        group_layout = QVBoxLayout(group)

        self._execution_filter = QLineEdit()
        self._execution_filter.setPlaceholderText("Filter programs...")
        self._execution_filter.textChanged.connect(self._filter_execution_rows)
        group_layout.addWidget(self._execution_filter)

        self._execution_tree = QTreeWidget()
        self._execution_tree.setHeaderLabels(["Program", "Result", "Sources agreeing"])
        self._execution_tree.setColumnWidth(0, 260)
        self._execution_tree.setColumnWidth(1, 200)
        self._execution_tree.setRootIsDecorated(False)
        self._execution_tree.setMaximumHeight(200)
        self._execution_tree.itemSelectionChanged.connect(self._on_execution_selected)
        group_layout.addWidget(self._execution_tree)

        self._execution_note = QLabel(_EXECUTION_NOT_RUN_NOTE)
        self._execution_note.setWordWrap(True)
        group_layout.addWidget(self._execution_note)
        layout.addWidget(group)

    def _build_app_corroboration_panel(self, layout: QVBoxLayout) -> None:
        """Build the per-application corroboration tree.

        Read-only results, not a selection tree: top-level rows are
        one per detected application (name, corroboration score);
        children are one per artifact type, showing whether that type
        corroborates the application's presence.
        """
        group = QGroupBox("Application Corroboration")
        group_layout = QVBoxLayout(group)

        self._corroboration_tree = QTreeWidget()
        self._corroboration_tree.setHeaderLabels(["Application", "Artifact types with name"])
        self._corroboration_tree.setMaximumHeight(180)
        # The delegate falls back to plain-text rendering for non-numeric
        # cell text (see _ScoreBarDelegate.paint), so it renders a bar for
        # the numeric app-level score rows and plain "Found"/"Not Found"
        # text for the child rows safely.
        self._score_delegate = _ScoreBarDelegate(self._corroboration_tree)
        self._corroboration_tree.setItemDelegateForColumn(1, self._score_delegate)
        self._corroboration_tree.itemSelectionChanged.connect(
            self._on_app_corroboration_selected
        )
        group_layout.addWidget(self._corroboration_tree)
        layout.addWidget(group)

    def _build_rule_findings_panel(self, layout: QVBoxLayout) -> None:
        """Build the rule-based findings tree.

        Surfaces detections that aren't inherently about one specific
        application -- filename/hash mismatches, EVTX record-number
        gaps, timestomping -- alongside the program-execution/
        persistence rules that are. Grouped by rule category (top-level
        rows) with each individual finding as a child, matching the
        Validation Rules tree's category-then-item structure for
        visual and structural consistency across the redesigned GUI.
        """
        group = QGroupBox("Rule-Based Findings")
        group_layout = QVBoxLayout(group)

        self._findings_tree = QTreeWidget()
        self._findings_tree.setHeaderLabels(["Severity", "Rule weight", "Rule", "Description"])
        # Plain numbers, not the bar used above: these are fixed weights,
        # not percentages of anything.
        self._findings_tree.headerItem().setToolTip(1, RULE_WEIGHT_NOTE)
        self._findings_tree.setColumnWidth(1, 100)
        self._findings_tree.setColumnWidth(2, 220)
        self._findings_tree.header().setStretchLastSection(True)
        self._findings_tree.itemSelectionChanged.connect(self._on_finding_selected)
        group_layout.addWidget(self._findings_tree)

        layout.addWidget(group)

    def _build_finding_detail_panel(self, layout: QVBoxLayout) -> None:
        """Build the detail pane shared by both results views above.

        "Application Corroboration" and "Rule-Based Findings" answer
        different questions -- the former "how many independent
        artifacts corroborate this program's presence," the latter
        "what specific rule-based anomaly was detected" -- so they're
        kept as separate views rather than forced into one shape, but
        both drive this same detail pane.
        """
        detail_group = QGroupBox("Finding Detail")
        detail_layout = QVBoxLayout(detail_group)
        self._detail_text = QPlainTextEdit()
        self._detail_text.setReadOnly(True)
        self._detail_text.setFixedHeight(220)
        # Fixed-width so the Program Execution evidence table's columns line up.
        self._detail_text.setObjectName("detailText")
        detail_layout.addWidget(self._detail_text)
        layout.addWidget(detail_group)

    def _build_log_panel(self, layout: QVBoxLayout) -> None:
        """Build the scrolling log output panel."""
        group = QGroupBox("Log")
        group_layout = QVBoxLayout(group)
        self._log_text = QPlainTextEdit()
        self._log_text.setReadOnly(True)
        self._log_text.setFixedHeight(150)
        group_layout.addWidget(self._log_text)
        layout.addWidget(group)

    def _attach_logging(self) -> None:
        """Attach a Qt-signal-backed logging handler to the root logger."""
        self._log_handler = QtLogHandler()
        self._log_handler.log_emitted.connect(self._append_log)
        logging.getLogger().addHandler(self._log_handler)
        logging.getLogger().setLevel(logging.INFO)

    # -- evidence source / case ingest ----------------------------------------

    def _browse_evidence_folder(self) -> None:
        """Prompt for an evidence folder and scan it."""
        folder = QFileDialog.getExistingDirectory(self, "Select case folder")
        if not folder:
            return
        self._evidence_path_edit.setText(folder)
        self._scan_evidence(folder)

    def _browse_evidence_zip(self) -> None:
        """Prompt for an evidence .zip archive and scan it."""
        zip_path, _selected_filter = QFileDialog.getOpenFileName(
            self, "Select case .zip archive", filter="Zip archives (*.zip)"
        )
        if not zip_path:
            return
        self._evidence_path_edit.setText(zip_path)
        self._scan_evidence(zip_path)

    def _browse_evidence_image(self) -> None:
        """Prompt for a disk image and scan it.

        Extraction (via :mod:`corrobora.parsers.disk_image`, an
        optional dependency -- see ``pip install corrobora[images]``)
        happens inside :func:`case_ingest.load_case`, called from
        :meth:`_scan_evidence` exactly like the folder/zip cases; a
        missing optional dependency surfaces as a normal
        :class:`InvalidCasePathError` dialog there, not a crash here.
        """
        image_path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            "Select a disk image",
            filter="Disk images (*.E01 *.Ex01 *.vhd *.vhdx *.vmdk *.raw *.img *.dd)",
        )
        if not image_path:
            return
        self._evidence_path_edit.setText(image_path)
        self._scan_evidence(image_path)

    def _scan_evidence(self, path: str) -> None:
        """Discover artifacts at a path and update the category checklist.

        Args:
            path: A case folder, ``.zip`` archive, or disk image path,
                as chosen by the user.
        """
        self._status_label.setText("Scanning case...")
        QApplication.processEvents()
        try:
            artifacts = load_case(path)
        except InvalidCasePathError as exc:
            self._status_label.setText("Case scan failed.")
            QMessageBox.critical(self, "Case scan failed", str(exc))
            return

        self._discovered = artifacts
        self._case_path = path
        self._path_display = CasePathDisplay(path, artifacts)
        self._refresh_path_display()
        self._update_category_labels()
        status = f"Loaded case: {artifacts.total_count} artifact(s) found."
        if artifacts.unread:
            status += f" {len(artifacts.unread)} path(s) could not be read; see the log."
        self._status_label.setText(status)
        logger.info(
            "Case loaded: %d EVTX, %d registry, %d Prefetch, %d MFT "
            "(%d file(s) unclassified).",
            len(artifacts.evtx_paths),
            len(artifacts.registry_paths),
            len(artifacts.prefetch_paths),
            len(artifacts.mft_paths),
            artifacts.unclassified_count,
        )
        if artifacts.total_count == 0:
            QMessageBox.warning(
                self,
                "No artifacts found",
                f"No recognized EVTX, registry, Prefetch, or MFT files were found "
                f"in:\n{path}\n\n"
                f"({artifacts.unclassified_count} other file(s) were present but "
                f"not recognized.)",
            )

    def _update_category_labels(self) -> None:
        """Refresh each artifact-category list entry's label with its discovered count."""
        for field, label in _ARTIFACT_CATEGORIES:
            count = len(getattr(self._discovered, field)) if self._discovered else 0
            self._artifact_items[field].setText(f"Artifact Category [{label} — {count} found]")

    def _browse_output_dir(self) -> None:
        """Prompt for an output directory for auto-saved reports."""
        folder = QFileDialog.getExistingDirectory(self, "Select output directory")
        if folder:
            self._output_dir_edit.setText(folder)
            self._open_output_folder_button.setEnabled(True)

    # -- checkbox-driven filtering ---------------------------------------------

    def _filtered_artifact_paths(
        self,
    ) -> tuple[list[str], list[str], list[str], list[str]]:
        """Return discovered artifact paths, gated by the category checkboxes.

        Returns:
            A ``(evtx_paths, registry_paths, prefetch_paths,
            mft_paths)`` tuple, in the same order as
            :data:`_ARTIFACT_CATEGORIES`. Any category whose tree item
            is unchecked -- or before any evidence source has been
            scanned -- contributes an empty list.
        """
        filtered: list[list[str]] = []
        for field, _label in _ARTIFACT_CATEGORIES:
            is_checked = self._artifact_items[field].checkState() == Qt.Checked
            if self._discovered is not None and is_checked:
                filtered.append(list(getattr(self._discovered, field)))
            else:
                filtered.append([])
        return filtered[0], filtered[1], filtered[2], filtered[3]

    def _skipped_categories(self) -> tuple[str, ...]:
        """Describe the files found but left out by an unchecked category."""
        counts = [
            (len(getattr(self._discovered, field)), label)
            for field, label in _ARTIFACT_CATEGORIES
            if self._artifact_items[field].checkState() != Qt.Checked
        ]
        return tuple(f"{count} {label} file(s)" for count, label in counts if count)

    def _selected_rules(self) -> list[CorrelationRule]:
        """Return one instance of every individually checked rule.

        Returns:
            Freshly instantiated rules from
            :data:`~corrobora.rules.rule_registry.RULE_REGISTRY`.
        """
        return [
            rule_cls()
            for rule_name, rule_cls in RULE_REGISTRY.items()
            if self._rule_items[rule_name].checkState() == Qt.Checked
        ]

    # -- analysis lifecycle ---------------------------------------------------

    def _start_analysis(self) -> None:
        """Validate inputs and start a background analysis run."""
        if self._analysis_running:
            return
        if self._discovered is None:
            QMessageBox.warning(
                self,
                "No evidence source",
                "Select an evidence source (folder or ZIP) before running analysis.",
            )
            return

        evtx_paths, registry_paths, prefetch_paths, mft_paths = self._filtered_artifact_paths()
        if not (evtx_paths or registry_paths or prefetch_paths or mft_paths):
            QMessageBox.warning(
                self,
                "No sources selected",
                "Enable at least one Artifact Category module that has discovered "
                "files before running analysis.",
            )
            return

        execution_window = _parse_window(self._window_edit.text())
        if execution_window is False:
            QMessageBox.warning(
                self,
                "Invalid correlation window",
                "The correlation window must be a whole number of seconds greater than "
                "zero, or empty to skip Program Execution Corroboration.",
            )
            return

        self._analysis_running = True
        self._run_artifacts = self._discovered
        self._run_skipped = self._skipped_categories()
        self._last_coverage = None
        self._run_button.setEnabled(False)
        self._export_button.setEnabled(False)
        self._status_label.setText("Running analysis...")
        self._progress.setRange(0, 0)
        self._clear_results()

        self._thread = QThread(self)
        self._worker = AnalysisWorker(
            evtx_paths,
            registry_paths,
            prefetch_paths,
            mft_paths,
            self._selected_rules(),
            execution_window=execution_window,
            zip_paths=self._discovered.zip_paths if mft_paths else (),
        )
        self._worker.moveToThread(self._thread)
        self._thread.started.connect(self._worker.run)
        self._worker.finished.connect(self._handle_analysis_result)
        self._worker.finished.connect(self._thread.quit)
        self._worker.finished.connect(self._worker.deleteLater)
        self._thread.finished.connect(self._thread.deleteLater)
        self._thread.start()

    def _handle_analysis_result(self, outcome: AnalysisOutcome) -> None:
        """Apply a completed analysis outcome to the UI.

        Args:
            outcome: The result from :func:`run_analysis`.
        """
        self._progress.setRange(0, 1)
        self._progress.setValue(0)
        self._run_button.setEnabled(True)
        self._analysis_running = False

        if outcome.error is not None or outcome.context is None:
            self._status_label.setText("Analysis failed.")
            QMessageBox.critical(self, "Analysis failed", outcome.error or "")
            return

        all_findings = list(outcome.findings)
        all_findings.sort(
            key=lambda f: (list(Severity).index(f.severity), f.score), reverse=True
        )
        self._last_findings = all_findings
        artifacts = self._run_artifacts
        self._last_coverage = RunCoverage(
            source_files=mark_partial_copies(
                outcome.context.source_files, artifacts.partial_copies if artifacts else ()
            ),
            unread=artifacts.unread if artifacts else (),
            rule_errors=outcome.rule_errors,
            hash_note=artifacts.hash_note if artifacts else HASH_NOTES["files"],
            skipped=self._run_skipped,
        )

        # Worst-corroborated applications (most forensically interesting)
        # surface first, mirroring the severity-descending sort above.
        self._last_app_corroboration = sorted(
            outcome.app_corroboration, key=lambda a: a.score
        )

        self._last_execution_findings = sorted(
            outcome.execution_findings,
            key=lambda f: (_EXECUTION_STATUS_ORDER[f.status], f.subject),
        )
        self._last_execution_evidence = outcome.execution_evidence

        self._populate_results(all_findings)
        self._populate_app_corroboration(self._last_app_corroboration)
        self._populate_execution(outcome.execution_window)
        self._export_button.setEnabled(True)
        status = f"Done. {len(all_findings)} finding(s)"
        if outcome.execution_window is not None:
            status += f", {len(self._last_execution_findings)} program(s) assessed"
        status += "."
        if not self._last_coverage.complete:
            status += " Not everything could be read, or a rule failed; see the report or log."
        self._status_label.setText(status)
        self._auto_export(all_findings)

    def _auto_export(self, findings: list[CorrelationFinding]) -> None:
        """Auto-save a report to the configured output directory, if any.

        Saved even without findings, since the report also lists what
        could not be read.

        Args:
            findings: The findings from the just-completed run.
        """
        output_dir = self._effective_output_dir()
        if output_dir is None:
            logger.info(
                "No output directory set; skipping auto-export. "
                "Use 'Export a Copy...' to save a report manually."
            )
            return
        if self._refuse_evidence_target(output_dir):
            return
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.error("Could not create output folder %s: %s", output_dir, exc)
            return
        target = output_dir / f"corrobora_report_{datetime.now(UTC):%Y%m%dT%H%M%SZ}.html"
        try:
            target.write_text(
                findings_to_html(
                    findings,
                    title="Corrobora Findings Report",
                    case_data=self._case_data,
                    coverage=self._last_coverage,
                ),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.error("Auto-export to %s failed: %s", target, exc)
            return
        logger.info("Report saved to %s", target)
        self._last_report_path = target
        self._open_report_button.setEnabled(True)

    # -- results display --------------------------------------------------

    def _clear_results(self) -> None:
        """Clear both results views and the detail pane."""
        self._findings_tree.clear()
        self._corroboration_tree.clear()
        self._execution_tree.clear()
        self._execution_note.setText(_EXECUTION_NOT_RUN_NOTE)
        self._set_detail_text("")

    def _populate_app_corroboration(self, app_corroboration: list[AppCorroboration]) -> None:
        """Populate the Application Corroboration tree.

        Args:
            app_corroboration: The corroboration summaries to display,
                already in display order (see :meth:`_handle_analysis_result`).
        """
        self._corroboration_tree.clear()
        for index, app in enumerate(app_corroboration):
            top_item = QTreeWidgetItem(
                self._corroboration_tree, [app.application, _share_cell(app)]
            )
            top_item.setData(0, Qt.UserRole, index)
            for presence in app.presence:
                (symbol, label), color = _presence_status(presence)
                child = QTreeWidgetItem(top_item, [presence.artifact_type, f"{symbol} {label}"])
                child.setForeground(1, QColor(color))
            top_item.setExpanded(True)

    def _populate_execution(self, window: timedelta | None) -> None:
        """Populate the Program Execution Corroboration tree.

        Args:
            window: The window the results were computed with, or
                ``None`` if the analysis was skipped.
        """
        self._execution_tree.clear()
        if window is None:
            self._execution_note.setText(_EXECUTION_NOT_RUN_NOTE)
            return
        for index, finding in enumerate(self._last_execution_findings):
            agreeing = ", ".join(s.label for s in finding.sources if s.in_window) or "-"
            item = QTreeWidgetItem(
                self._execution_tree,
                [finding.subject, STATUS_LABELS[finding.status], agreeing],
            )
            item.setForeground(1, QColor(_EXECUTION_STATUS_COLORS[finding.status]))
            item.setData(0, Qt.UserRole, index)
        seconds = int(window.total_seconds())
        self._execution_note.setText(
            f"{len(self._last_execution_findings)} program(s) with execution evidence. "
            f"Correlation window: {seconds} second(s) (configured; not a validated "
            "forensic threshold). Results short of Corroborated do not establish "
            "deletion or anti-forensic activity; examiner review is required."
        )
        self._filter_execution_rows(self._execution_filter.text())

    def _filter_execution_rows(self, text: str) -> None:
        """Hide program rows whose name does not contain ``text``."""
        needle = text.strip().lower()
        for row in range(self._execution_tree.topLevelItemCount()):
            item = self._execution_tree.topLevelItem(row)
            item.setHidden(bool(needle) and needle not in item.text(0).lower())

    def _on_execution_selected(self) -> None:
        """Show the selected program's report and full evidence list."""
        items = self._execution_tree.selectedItems()
        if not items:
            return
        index = items[0].data(0, Qt.UserRole)
        if index is None:
            return
        finding = self._last_execution_findings[index]
        self._set_detail_text(
            render_program_execution_report(finding)
            + "\n"
            + render_evidence_list(self._last_execution_evidence, finding)
        )

    def _on_app_corroboration_selected(self) -> None:
        """Show the selected application's full corroboration detail."""
        items = self._corroboration_tree.selectedItems()
        if not items:
            return
        item = items[0]
        top_item = item if item.parent() is None else item.parent()
        index = top_item.data(0, Qt.UserRole)
        if index is None:
            return
        app = self._last_app_corroboration[index]
        detail = (
            f"Application: {app.application}\n"
            f"Artifact types with this name: {app.found_count} of {app.examined_count} examined\n\n"
            f"{app.assessment}\n\n"
            + "\n".join(
                f"  - {p.artifact_type}: {_presence_status(p)[0][1]} ({p.detail})"
                for p in app.presence
            )
            + f"\n\n{DISCLAIMER}"
        )
        self._set_detail_text(detail)

    def _populate_results(self, findings: list[CorrelationFinding]) -> None:
        """Populate the rule-based findings tree, grouped by rule category.

        Args:
            findings: The findings to display, already in display
                order (severity/score descending; see
                :meth:`_handle_analysis_result`).
        """
        self._findings_tree.clear()
        findings_by_category: dict[str, list[tuple[int, CorrelationFinding]]] = {}
        for index, finding in enumerate(findings):
            rule_cls = RULE_REGISTRY.get(finding.rule_name)
            category = rule_cls.category if rule_cls is not None else "other"
            findings_by_category.setdefault(category, []).append((index, finding))

        for category in sorted(findings_by_category):
            category_findings = findings_by_category[category]
            category_item = QTreeWidgetItem(
                self._findings_tree,
                ["", "", _rule_category_label(category), f"{len(category_findings)} finding(s)"],
            )
            for index, finding in category_findings:
                child = QTreeWidgetItem(
                    category_item,
                    [
                        finding.severity.value.upper(),
                        str(finding.score),
                        finding.rule_name,
                        finding.description,
                    ],
                )
                child.setForeground(0, QColor(_SEVERITY_COLORS[finding.severity]))
                child.setData(0, Qt.UserRole, index)
            category_item.setExpanded(True)

    def _on_finding_selected(self) -> None:
        """Show full detail for the selected finding in the detail pane."""
        items = self._findings_tree.selectedItems()
        if not items:
            return
        index = items[0].data(0, Qt.UserRole)
        if index is None:
            # A category header row (no finding of its own) was selected.
            return
        finding = self._last_findings[index]
        detail = (
            f"Rule: {finding.rule_name}\n"
            f"Severity: {finding.severity.value.upper()}\n"
            f"Rule weight: {finding.score} (0-100, fixed for this kind of finding; "
            "not a probability)\n\n"
            f"{finding.description}\n\n"
            f"Evidence:\n"
            + "\n".join(f"  - {e}" for e in finding.evidence)
            + "\n\nSources:\n"
            + "\n".join(f"  - {s}" for s in finding.source_paths)
        )
        self._set_detail_text(detail)

    def _set_detail_text(self, text: str) -> None:
        """Replace the contents of the detail pane.

        Args:
            text: The text to display, with full paths; they are shown
                relative to the case if "Relative paths" is checked.
        """
        self._detail_raw = text
        self._detail_text.setPlainText(self._display_paths(text))

    def _display_paths(self, text: str) -> str:
        """Return ``text`` with the case folder removed from its paths, if
        "Relative paths" is checked and a case is loaded."""
        if self._path_display is None or not self._relative_paths_check.isChecked():
            return text
        return self._path_display.scrub(text)

    def _refresh_path_display(self) -> None:
        """Re-show the evidence source and detail pane after the
        "Relative paths" setting or the loaded case changes."""
        if self._case_path is not None:
            shown = self._case_path
            if self._relative_paths_check.isChecked():
                shown = Path(self._case_path).name
            self._evidence_path_edit.setText(shown)
        self._detail_text.setPlainText(self._display_paths(self._detail_raw))

    # -- log panel ----------------------------------------------------------

    def _append_log(self, message: str) -> None:
        """Append a line to the log panel.

        Args:
            message: The formatted log line to append.
        """
        self._log_text.appendPlainText(self._display_paths(message))

    # -- export / sample data -------------------------------------------------

    def _export_html(self) -> None:
        """Save a copy of the current findings to an HTML report file."""
        if self._last_coverage is None:
            return
        target, _selected_filter = QFileDialog.getSaveFileName(
            self, "Save findings report", "corrobora_report.html", "HTML files (*.html)"
        )
        if not target or self._refuse_evidence_target(target):
            return
        try:
            document = findings_to_html(
                self._last_findings,
                title="Corrobora Findings Report",
                case_data=self._case_data,
                coverage=self._last_coverage,
            )
            Path(target).write_text(document, encoding="utf-8")
        except OSError as exc:
            QMessageBox.critical(self, "Export failed", str(exc))
            return
        self._last_report_path = Path(target)
        self._open_report_button.setEnabled(True)
        QMessageBox.information(self, "Export complete", f"Report saved to:\n{target}")

    def _refuse_evidence_target(self, target: str | Path) -> bool:
        """Refuse, with a message, to write into the loaded evidence source."""
        if self._case_path is None or not is_inside(self._case_path, target):
            return False
        logger.error("Not saved: %s is inside the evidence source.", target)
        QMessageBox.critical(
            self,
            "Not saved",
            "That location is inside the evidence source, which Corrobora does not "
            f"write to. Choose another folder.\n\n{target}",
        )
        return True

    def _open_report(self) -> None:
        """Open the most recently saved report in the default browser.

        Unlike some other forensic triage tools' equivalent action,
        this does not close the application afterward, so findings
        stay browsable in the results views.
        """
        if self._last_report_path is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._last_report_path)))

    def _open_output_folder(self) -> None:
        """Open the configured output directory in the system file browser."""
        output_dir = self._effective_output_dir()
        if output_dir is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(output_dir)))

    def _open_case_data_dialog(self) -> None:
        """Open the "Case Data" dialog for optional case metadata.

        Mirrors the *LEAPP family's "Case Data" button: an examiner
        can record case metadata that gets embedded into the header of
        every exported report (see :func:`findings_to_html`), without
        being required to run an analysis.
        """
        dialog = QDialog(self)
        dialog.setWindowTitle("Case Data")
        form = QFormLayout(dialog)

        examiner_edit = QLineEdit(self._case_data.get("Examiner", ""))
        case_number_edit = QLineEdit(self._case_data.get("Case Number", ""))
        evidence_edit = QLineEdit(self._case_data.get("Evidence Number", ""))
        notes_edit = QTextEdit(self._case_data.get("Notes", ""))
        notes_edit.setFixedHeight(80)
        form.addRow("Examiner:", examiner_edit)
        form.addRow("Case Number:", case_number_edit)
        form.addRow("Evidence Number:", evidence_edit)
        form.addRow("Notes:", notes_edit)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        form.addRow(buttons)

        if dialog.exec_() == QDialog.Accepted:
            self._case_data = {
                "Examiner": examiner_edit.text().strip(),
                "Case Number": case_number_edit.text().strip(),
                "Evidence Number": evidence_edit.text().strip(),
                "Notes": notes_edit.toPlainText().strip(),
            }

    def _generate_sample_mft(self) -> None:
        """Save a synthetic sample $MFT file, outside the evidence source."""
        folders = [self._effective_output_dir(), Path.home()]
        if self._case_path is not None:
            folders.append(Path(self._case_path).resolve().parent)
        initial_path = "sample_MFT"
        for folder in folders:
            if folder is not None and not (
                self._case_path is not None and is_inside(self._case_path, folder)
            ):
                initial_path = str(folder / "sample_MFT")
                break
        target, _selected_filter = QFileDialog.getSaveFileName(
            self, "Save sample $MFT file as", initial_path
        )
        if not target or self._refuse_evidence_target(target):
            return
        try:
            Path(target).write_bytes(generate_sample_mft_bytes())
        except OSError as exc:
            QMessageBox.critical(self, "Failed to write sample file", str(exc))
            return

        message = (
            "A synthetic $MFT file was created with one ordinary file, one "
            "directory, and one deliberately timestomped file.\n\nTo try it, load the "
            "folder it is in as the evidence source."
        )
        QMessageBox.information(self, "Sample data generated", message)


def _configure_logging() -> None:
    """Configure baseline logging before the GUI attaches its own handler."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def main() -> None:
    """Launch the Corrobora GUI application."""
    _configure_logging()
    app = QApplication(sys.argv)
    # Windows' native style ("windowsvista") only partially honors custom
    # QSS for certain native-drawn controls -- checkbox indicators in
    # particular can silently ignore ::indicator color rules and fall
    # back to native (theme-dependent, sometimes low-contrast) rendering.
    # Fusion is Qt's cross-platform style and fully respects stylesheet
    # sub-control rules, so _STYLESHEET's checkbox colors actually apply.
    app.setStyle("Fusion")
    window = CorroboraMainWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
