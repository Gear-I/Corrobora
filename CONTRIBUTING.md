# Contributing to Corrobora

Thank you for your interest in contributing to **Corrobora**!

Corrobora is an open-source Windows digital forensics framework that checks whether independent artifacts (Prefetch, EVTX, Registry, MFT) corroborate each other. The goal of the project is to support investigators by improving confidence in digital evidence through transparent, explainable, and repeatable forensic analysis. Missing or disagreeing artifacts are reported as discrepancies for examiner review, not as proof of tampering.

Contributions are welcome as the project matures.

---

## Code of Conduct

Please be respectful, constructive, and professional in all interactions.

We welcome contributors from all backgrounds who are interested in digital forensics, DFIR, cybersecurity, software engineering, and open-source development.

---

## Before Contributing

Please:

- Search existing Issues before creating a new one.
- Open an Issue to discuss significant feature requests before beginning implementation.
- Keep pull requests focused on a single change whenever possible.
- Follow the project's coding standards.

New to the project? Issues labelled
[good first issue](https://github.com/Gear-I/Corrobora/labels/good%20first%20issue)
are small, well-scoped changes with the relevant files and tests named.

---

## Development Environment

Recommended environment:

- Python 3.11+ (see `pyproject.toml`'s `requires-python`; the desktop GUI and disk-image
  support depend on packages with prebuilt wheels for 3.11-3.13)
- Visual Studio Code
- Git
- GitHub

Clone the repository:

```bash
git clone https://github.com/Gear-I/Corrobora.git
cd Corrobora
```

Install in editable mode, with the development extras:

```bash
pip install -e ".[dev]"
```

The `dev` extra includes the test runner, the linters, PyQt5 (for the GUI tests), and
Chronoscope (for the Chronoscope plugin tests). Without Chronoscope, those tests are
skipped rather than failed, so a change that affects them can pass locally and fail in CI.
Install `dev` before running the full suite.

The other extras, for capabilities you may not need for every change:

| Extra | For |
|---|---|
| `gui` | The desktop GUI (`corrobora-gui`). PyQt5 is not a required dependency, so the command-line tools and the library don't need Qt. |
| `chronoscope` | The Chronoscope plugin (`src/corrobora/chronoscope_plugin.py`). |
| `progress` | Progress bars for large EVTX parses. |
| `images` | Disk image ingestion (E01/EWF, VHD/VHDX, VMDK, raw/dd). |

Install one with, for example, `pip install -e ".[gui]"`. See the README's Installation
section for details.

---

## Coding Standards

Corrobora follows the following standards:

- PEP 8
- Type hints
- Google-style docstrings
- Meaningful variable and function names
- Small, modular functions
- Robust exception handling
- Logging instead of print statements. Pass a caught exception as an argument
  (`logger.warning("Skipping %s: %s", path, exc)`), so `--debug` can show where it was raised

Please avoid unnecessary complexity.

---

## Adding Evidence Sources and Rules

Cross-artifact corroboration is built in layers, so each part only knows what it needs to:

1. **Parsers** (`src/corrobora/parsers/`) read an artifact format into native records. They stay
   generic and make no claims about what a record means.
2. **Extractors** (`src/corrobora/extractors/`) decide which native records are evidence of
   something and turn them into `EvidenceRecord`s (`src/corrobora/models/evidence.py`).
3. **Correlation** (`src/corrobora/correlation/`) compares `EvidenceRecord`s only; it never reads
   an artifact format directly.

To add a new evidence source (for example Amcache), write an extractor that produces
`EvidenceRecord`s (`src/corrobora/extractors/userassist.py` is a recent example) and give each one a `TimestampSemantics` value stating what its timestamp
actually records. If the timestamp's meaning isn't a match for an existing value, add a new one
and document what is known and what still needs verifying. A new parser is most useful when it
supplies another source to an existing correlation rule.

### Wording findings

Findings are read by examiners and may end up in reports, so they should describe what was
compared and what was found, not conclusions the evidence can't support:

- Don't describe a missing artifact as deletion, log clearing, or anti-forensic activity.
  Artifacts are routinely absent for ordinary reasons (auditing off by default, log rollover,
  Prefetch eviction, an incomplete collection). Say what was not found and that examiner review
  is required.
- Distinguish "not found" from "not examined". If a source wasn't loaded, don't count it as
  missing.
- Don't present a configurable threshold (such as a correlation time window) as a validated
  forensic value.

---

## Running Tests

Run all unit tests before submitting a pull request.

```bash
pytest
```

Run Pylint exactly as CI does (the project currently holds a 10.00/10 score --
please keep it there, adding a documented `# pylint: disable=...` with a
rationale comment for any genuine false positive rather than a blanket
suppression):

```bash
pylint $(git ls-files '*.py')
```

Pull requests should pass all GitHub Actions workflows. CI runs the tests on Windows,
macOS, and Linux with Python 3.11-3.13.

### Test data

- New tests use **public test images** only, such as those from
  [NIST CFReDS](https://cfreds.nist.gov/) and [Digital Corpora](https://digitalcorpora.org/),
  not synthetic data. The synthetic tests that already exist stay.
- Name the image by link and SHA-256, and check the hash before the test uses it.
- Never commit an image, files from it, or output that shows its contents.
- The test gets the image's path from a setting. Where the image is missing, the test must
  be reported as skipped. CI has only the small public `$MFT` that
  `.github/workflows/pytest.yml` downloads. Say in the pull request where the test was run
  and with what result.

### The reference case

`tests/reference/case-1/` pins Corrobora's output on a synthetic case byte for byte, and
`tests/reference/image-1/` does the same for a disk image, which needs the `images` extra
(see [docs/reproducible-testing.md](docs/reproducible-testing.md)). If your change alters
any output on purpose (wording, ordering, a new field, a new finding), regenerate the
pinned outputs, review the diff, and commit them with your change:

```bash
python scripts/build_reference_case.py build
python scripts/verify_reference_case.py build/corrobora-reference-case-1.zip --update
python scripts/build_reference_image.py build
python scripts/verify_reference_case.py build/corrobora-reference-image-1.dd --manifest tests/reference/image-1/manifest.json --update
git diff tests/reference/
```

If you change the scenario in `scripts/build_reference_case.py`, also update
`case_sha256` in both `manifest.json` files, and check tests that count the
case's files or records (such as `tests/test_chronoscope_plugin.py`).

An unexpected diff here means your change affected output you didn't intend to change.

---

## Changelog

Add an entry under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md) for any change a user
would notice: new features, changed output or behaviour, and bug fixes. Say what changed
and what it means for the user, not how the code changed. Internal refactors and
test-only changes don't need an entry.

---

## Branch Naming

Please use short, descriptive branch names that say what the change does.

Examples, matching this project's history:

```
corroborate-json-output
corrobora-public-api
reference-case-audit-policy
```

---

## Commit Messages

This project does not use Conventional Commits (`feat:`/`fix:`/`docs:` prefixes) --
write a plain, imperative-mood summary line instead, followed by a blank line and a
body explaining *why* the change was made (not just what changed; the diff already
shows that).

Examples, matching this project's actual history:

```
Add disk image support (E01/EWF, VHD/VHDX, VMDK, raw/dd)

Fix pylint findings and the bugs they caught

Extract correlation rules into a plugin-style rules layer

Restructure Findings into a per-application corroboration view
```

---

## Pull Requests

Please include:

- A clear summary
- Motivation for the change
- Testing performed
- Screenshots (if applicable)
- Related Issue number

Example:

```
## Summary

Implemented the initial Registry parser.

## Changes

- Added Registry parser
- Added error handling
- Added unit tests

## Testing

- pytest
- pylint

Closes #12
```

---

## Reporting Bugs

When reporting bugs, include:

- Operating system
- Python version
- Sample input (if possible)
- Expected behavior
- Actual behavior
- Error messages
- Stack trace

If you can't share the evidence, attach a log made with
`--debug --log-file FILE`. Read it first, and remove what you can't share. See
[Logs for reporting a problem](README.md#logs-for-reporting-a-problem).

---

## Feature Requests

Feature requests are encouraged.

Please describe:

- The problem
- Why it matters
- Proposed solution
- Example workflow

---

## Project Goals

Corrobora currently supports:

- Windows Event Logs (EVTX)
- Windows Registry
- Windows Prefetch
- NTFS Master File Table (MFT), including timestomping detection
- A modular, rule-based cross-artifact correlation engine (see `src/corrobora/rules/`),
  including per-application cross-artifact corroboration scoring
- Program-execution corroboration across Prefetch, EVTX (Security 4688 / Sysmon 1),
  Registry BAM/DAM, and UserAssist, built on a normalized evidence model (see `src/corrobora/models/`,
  `src/corrobora/extractors/`, and `src/corrobora/correlation/`), with the
  `corrobora-corroborate` command, with text or JSON output (`--format json`)
- A public Python API for program-execution corroboration
  (`corrobora.correlation.api.corroborate_case`), for programs that use Corrobora as a
  library
- Disk image ingestion (E01/EWF, VHD/VHDX, VMDK, raw/dd) as an alternative to an
  already-extracted evidence folder -- see the optional `images` extra
- A Chronoscope plugin that puts Prefetch, registry, and BAM/DAM times on a Chronoscope
  timeline -- see the optional `chronoscope` extra
- A PyQt5 desktop GUI (optional `gui` extra)
- HTML reporting

Both program-execution corroboration and the rules engine (`corrobora-case --analyze`)
can write JSON (`--format json`), and both are available as a Python API
(`corrobora.correlation.api`). Future releases may include support for
additional Windows forensic artifacts (e.g. Amcache, SRUM, Jump Lists), ideally as
additional evidence sources for the existing program-execution corroboration.

Open research questions are also good contributions: what each artifact's timestamp records and
how far apart related timestamps can be (see `TimestampSemantics` in
`src/corrobora/models/evidence.py`). Findings tested against real data are especially valuable.

---

## Security

If you discover a security issue within Corrobora itself (for example, a crafted artifact
that makes a parser write outside its folder or run code), please don't open a public
Issue with the details.

Instead, contact the project maintainer privately through their GitHub profile.

---

## License

By contributing to Corrobora, you agree that your contributions will be licensed under the project's MIT License.

---

## Thank You

Thank you for helping improve Corrobora and supporting the digital forensics community.

Every contribution—whether code, documentation, bug reports, or ideas is appreciated.