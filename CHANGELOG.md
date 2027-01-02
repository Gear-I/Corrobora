# Changelog

All notable changes to Corrobora are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/). While the version is 0.x,
commands, output formats, and APIs may change between minor releases.

## [Unreleased]

**Before you update**, if scripts or other programs use Corrobora:

- `--output` of `corrobora-case` and `corrobora-corroborate`, and `--html` of
  `corrobora-evtx`, no longer replace an existing file. The command exits with
  2 before it reads anything. **Add `--force` where a file should be replaced,
  or use a new name for each run.**
- They exit with 2 at once if the output is a folder, a device such as `NUL`,
  or a read-only file. `corrobora-case` and `corrobora-corroborate` also do if
  its folder does not exist. They used to fail at the end, or write to the
  device.
- On Windows, JSON without `--output` that goes to another program or into a file
  is now UTF-8 with `\n` line endings. It had the encoding of the system, such as
  cp1252, and `\r\n`. **A program that reads it must expect UTF-8.** The README
  says how to set this in PowerShell.
- `--fo` and shorter forms of `--format` no longer work, because `--force`
  starts the same way. `--re` and shorter forms of `--relative-paths` no longer
  work either, because of `--record-times`. For `corrobora-case`, `--a` for
  `--analyze` and `--l` for `--log-file` no longer work, because of `--artifact`,
  `--applications` and `--list-rules`.
- **`corrobora-gui` opens a new window, and the PyQt5 window is gone.** The extra
  `gui` and the module `corrobora.parsers.corrobora_gui` no longer exist. The
  new window needs only Tkinter, which comes with Python; on Debian and Ubuntu,
  it is the package `python3-tk`. The analysis and the report are the same. By
  hand, the maintainer checked only two values of one record in it. Different
  from before:
  - Applications show in how many artifact types a name was found, no longer a
    percentage.
  - No file is ever replaced, and no longer with a question either.
  - A profile with an unknown name is refused, as by `corrobora-case`.
  - The top of the window has the emblem of the logo, the name, and buttons for light or
    dark colours and for the settings (colours and text size). The window has a new icon,
    which the taskbar shows too.
  - Colours and text size are saved for the next time, in `window.json` in the folder
    `Corrobora` of your user settings (`%APPDATA%` on Windows).
- The logo shows `PF` for Prefetch in its first box, no longer the symbol of
  Windows.

### Added

- The window has a page for manual checks. You enter what you see in the source
  with another tool, then Corrobora shows its value, and your own result is saved
  as one line of a JSON Lines file. Values of findings can be covered before the
  run. Help > "What is validated?" says what was checked about Corrobora itself.
- This page also shows the bytes of the file, if its hash is still the same, and
  reads 8 bytes at any position as a number and as a time. "Go to this value" goes
  to the times of `$MFT` findings. The position and the bytes are saved with the
  check. The finding can be chosen on the page too.
- `corrobora-case --analyze --format html --output FILE` writes the GUI's HTML
  report without the GUI. `--case-data FILE` adds the examiner, case number,
  evidence number and notes.
- `corrobora-case --analyze --format json --record-times --output FILE` adds
  the stored times of each `$MFT` record that has a time more than 1 second
  older than its `$FILE_NAME` creation time, in full precision (100
  nanoseconds). Without the option, the JSON is the same as before.
- `corrobora-case --analyze` can run only some rules (`--rule`) and read only some
  types of artifacts (`--artifact`). `--profile` takes both from a profile saved in
  the GUI, `--save-profile` writes one, and `--list-rules` lists the rules. The
  output lists what was left out. Without these options, it is the same as before.
- `corrobora-case --analyze --applications` shows for each program name which
  artifact types have it, as the GUI's **Application Corroboration** does. It gives
  counts, not a score. Without the option, the output is the same as before. In the
  JSON, a type that was left out by choice says so.
- `--force` for these three commands: replaces an existing output file. It
  never allows writing into the evidence.
- Prefetch-vs-EVTX coverage `INFO` findings now list Security log clearing
  events (Event ID 1102 from `Microsoft-Windows-Eventlog`, with clearing time,
  subject user from `UserData/LogFileCleared`, record number and log file) when
  present in the loaded logs. Clearings without a readable time are listed too.

### Fixed

- **`--format json` without `--output` no longer stops with an error on Windows** if
  a name has characters that the system's encoding lacks, such as Chinese ones. The
  output that another program gets is now the same as the `--output` file. The text
  report of `corrobora-corroborate` had the same fault, and now shows such a
  character as a code, such as `\u4e2d`.
- **All files of a disk image that consists of several are now protected
  from being chosen as the output or log file**, such as `Disk.E02` next to
  `Disk.E01`, or the files that a VMDK names. Only the file given was
  protected. This also applies to the GUI, for reports, profiles and the
  sample `$MFT`. Before, it could save a profile into the evidence.
- On Windows, an output or log file named like `Disk.E01:x` is refused. It
  would have been stored as a part of `Disk.E01`.
- If a run fails, is interrupted or the disk is full, an existing output file
  stays as it was. It could be left empty or incomplete.
- **Files extracted from a ZIP or disk image are now deleted after use.** They
  are copies of evidence, and stayed in the temporary folder without notice.
  Paths in a report that point to them no longer open; the README says how to
  find such a file in the ZIP or image. If you close the GUI during an
  analysis of a ZIP or image, it now closes when that has ended.
  **Copies from earlier versions are still there:** look for folders named
  `corrobora_case_…` and `corrobora_image_…` and delete them yourself. Your own
  programs that call `load_case()` still have to delete them; the new
  `corrobora.parsers.extracted_files` helps with that.

### Changed

- The code for the analysis that the GUI runs, the HTML report and the sample
  `$MFT` file no longer needs PyQt5. The GUI works as before, and its reports are
  the same.

## [0.7.1] - 2026-12-26

**Use this version instead of 0.7.0**, which can report a damaged or cut-off
event log or `$MFT` file as fully read.

### Fixed

- **Many kinds of damage to event logs and `$MFT` files, and files that are
  cut off, are now reported.** Some damage still can't be noticed; see the
  README. 0.7.0 and earlier could leave out all records of a cut-off
  `.evtx` file, or a finding for a damaged `$MFT` record, without a message
  and, in 0.7.0, with exit code 0. The files are now listed as incomplete,
  and the commands exit with 3:
  - Event logs: missing or damaged chunks, missing records and wrong
    checksums.
  - `$MFT`: damaged attributes, and a file that is shorter than the size the
    `$MFT` gives for itself.

  **If you relied on exit code 0 from 0.7.0, run it again on event logs and
  `$MFT` files that could be incomplete.**
- An event log with more chunks than its header lists is reported too. The
  extra chunks are still not read, and neither is a chunk that is cut off, so
  they can hold records. Extra chunks and a wrong checksum can also be there
  because the log was copied while Windows was using it.
- Damage that makes reading run past the end of an event log no longer makes
  the whole log fail. The other chunks are still read.
- A file with the extension `.evtx` that is not an event log is now an error.
  A command exits with 1 if it is the only file given, and with 3 in a folder
  or case.

## [0.7.0] - 2026-12-26

**Before you update**, if scripts or other programs use Corrobora:

- Commands exit with 3 if a run finished but something could not be read. The
  output is still written. `corrobora-evtx`, `corrobora-registry`,
  `corrobora-prefetch` and `corrobora-mft` still exit with 1, without
  results, if they can't open their only input file.
- `--output` and `--html` can't write into the evidence.
- The rule `mft_timestomping_detected` is now `mft_si_older_than_fn`.
- The text of many findings changed, and older creation times are rated
  differently.

### Added

- **ShellBags parser** (`corrobora-shellbags`): lists the folders in the
  ShellBags of a `UsrClass.dat` or `NTUSER.DAT` hive, including ZIP files
  listed like a folder. Items that can't be fully decoded are listed too, and
  the command then exits with 3. A finding that a ZIP may explain an older
  creation time now also says if ShellBags list a ZIP of that name.
- **ZIP files can explain older creation times.** Windows Explorer can set
  the creation time of an extracted file to the time stored in the ZIP, which
  looks like timestomping. If a ZIP in the case holds a file with the same
  name and time, `corrobora-case --analyze` and the GUI now report it in one
  informational finding per `$MFT` and ZIP, which lists every such file,
  instead of a high finding per file. This is for case folders, case zips and
  disk images, and needs the `SYSTEM` hive for the time zone.
  `corrobora-correlate` has a new `--zip` option. A ZIP that has to be
  checked but can't be read is reported, and the command exits with 3.
- **Synthetic reference disk image** (`scripts/build_reference_image.py`): a
  1 MiB NTFS image with Prefetch data in alternate data streams, and
  expected output to check Corrobora against. See
  `docs/reproducible-testing.md`. The tests on GitHub now include disk
  images.
- **Every command can write a log for a bug report.** `--log-file FILE` saves
  a log that starts with the versions and options used, and `--debug` adds
  why files were skipped and where errors were raised. Both are off by
  default. The log can't be written into the evidence or over an existing
  file. The GUI doesn't have these options yet.
- **Every report shows the SHA-256 of each source file read**: the text and
  JSON output of `corrobora-corroborate` and `corrobora-case --analyze`,
  `corrobora-correlate`, `corrobora-evtx` and the GUI's HTML report. The
  hash is calculated, not compared with a recorded one, and the output says
  so. For a zip or disk image it is the hash of the extracted file.
- `corrobora-prefetch`, `corrobora-registry` and `corrobora-mft` also show
  the SHA-256 of each file, and list files that could not be read, or only
  in part, with the reason. `prefetch.parse_folder` has an optional
  `source_files` list for the same details.
- New JSON fields: `source_files` (rules), `sha256` for each source
  (corroboration), and `unread_paths` and `hash_note` in both.
  `format_version` is still 1.

### Fixed

- **Files copied from another NTFS volume with Explorer or `Copy-Item` are
  no longer flagged as timestomped.** Copying can keep the original's
  MFT-modification time, and 0.6.1 took that for a sign of timestomping. A
  record is now flagged only if its creation time is more than 1 second
  older. The others are still counted in the informational finding. Copies
  made with robocopy are still flagged, since it keeps the creation time.
- MFT times could be shown up to a microsecond off. They are now cut off at
  the microsecond, never rounded.
- **Prefetch data in alternate data streams is found.** A program run from
  a stream, such as `notes.txt:evil.exe`, leaves its Prefetch data in a
  stream of `NOTES.TXT`, which was skipped without a message. It is now read
  from disk images and, on Windows, from folders. For a disk image, reports
  show where the data was. Reports on a zip say that it can be missing.
- **Files that could not be read are listed in every report.** The rules'
  JSON listed a corrupt file like any other, and the GUI's HTML report and
  the event log batch report left it out; only the log said so. Files read
  only in part, and failed rules, are listed too.
- **Commands exit with 3 when a run is incomplete.** `corrobora-case`,
  `corrobora-correlate`, `corrobora-corroborate` and `corrobora-evtx` exited
  with 0 even if a file could not be read or a rule failed. The output is
  still written. **Scripts that treat every code except 0 as "no output"
  need to accept 3.**
- `corrobora-prefetch`, `corrobora-registry` and `corrobora-mft` exit with 3
  too. A Prefetch folder where every file failed gave 0. A single file that
  can't be opened still gives 1. A Prefetch folder that can't be listed is
  now an error instead of looking empty, and files ending in `.PF` are found
  on Linux too.
- An `$MFT` file that ends in the middle of a record is listed as incomplete,
  in every report. The leftover bytes were ignored without a message.
- **Commands no longer write their output into the evidence.** `--output` of
  `corrobora-case` and `corrobora-corroborate`, and `--html` of
  `corrobora-evtx`, could write into the case folder or replace the evidence
  file. They now exit with 2 before reading anything. **Scripts that save the
  output inside the case folder need another location.**
- A folder in a disk image that exists but can't be opened is now reported.
  It looked the same as a folder that isn't there.
- Folders in a case that can't be opened were skipped without a message.
  They are now reported, as are files that can't be (fully) copied out of a
  disk image. Links to other folders are reported and not followed.
- Two files with the same name in different folders of a disk image no
  longer overwrite each other when extracted.
- One file that makes a parser fail in an unexpected way no longer stops
  the whole rules run.
- The GUI saves its report even when there are no findings, since the
  report also says what could not be read or was left out.
- **The GUI no longer writes into the evidence source.** "Generate sample
  $MFT" suggested the loaded evidence folder. It now suggests another
  folder, and it and the report exports refuse a location inside the
  evidence source.
- **UserAssist is now examined for disk images.** Each user's hives were
  extracted from an image under names Corrobora doesn't recognize
  (`<user>_NTUSER.DAT`), so they were left out and UserAssist was reported
  as not examined. The other sources could still give *Corroborated*. They
  are now extracted to `Users/<user>/` under their own names. **Results for
  disk images may change; run them again if UserAssist matters.**
- **Unread event log records and Prefetch parts are reported.**
  `corrobora-corroborate` said a log parsed with "0 failed" even if some of
  its records could not be read. Such a file is now listed as `incomplete`
  with the number of records, in the text and JSON output.
- **The report no longer says an exit time is within the correlation
  window.** A BAM/DAM exit time was never compared with the window, since
  it depends on how long the program ran. The report now says which times
  are within the window, and that the exit is not limited by it. It also
  repeats that UserAssist's offset from process start is unmeasured.
  Results (*Corroborated* and so on) don't change.
- An exit time left out because the program has a later recorded start is
  now explained that way, instead of as a program that was still running.
- The GUI's Application Corroboration panel no longer says that no registry
  value references a program that has a BAM or UserAssist entry. It says
  that value names are not searched there.

### Changed

- **An older `$STANDARD_INFORMATION` creation time is now high (weight 90)
  only if it has zero fractional seconds, and medium (weight 60) if not.**
  Some timestomping tools set whole seconds, while robocopy and Explorer
  moves from another NTFS volume kept the original fraction in our test.
  Extracting a ZIP with Explorer can also give an older whole-second time,
  and the finding says so. Each older time in the evidence is shown with
  whether its fractional seconds are zero.
  `MftTimestamps` has a new `whole_second_fields`.
- **"RAN AFTER DOWNLOAD" is now "SAME-NAME EXECUTION DATED AFTER
  DOWNLOAD"**, because the match is by file name. The JSON `status` value
  is still `ran_after_download`; `status_label` has the new text.
- **The rule `mft_timestomping_detected` is now `mft_si_older_than_fn`**
  ("MFT $SI Time Older Than $FN Creation"), since it also names the
  informational finding about ordinary copied files. Programs that read the
  rules JSON need the new name. Saved GUI profiles still work.
- **A rule finding's score is now called "Rule weight"** in the GUI and the
  HTML report, and the GUI shows it as a plain number, not a percentage bar.
  It is a fixed number for each kind of finding, not a probability. The JSON
  field is still `score`.
- **Findings and reports now say what was compared, without drawing
  conclusions the evidence can't support.** No result, severity or score
  changes, but programs that match on the text need updating:
  - Program execution: sources "hold records for a program named X that are
    consistent with one run", with a note that paths and user accounts are
    not compared. A missing Registry source is described as no BAM/DAM
    entry. A record with a run count of 0 says so.
  - Downloads: the Path column says *same*, *different* or *not
    comparable*, and a name too long for Prefetch is pointed out.
  - Event log gaps: record numbers are "not among the records read", since
    Corrobora may have failed to read them. The text no longer calls small
    gaps routine or large ones less consistent with filtering.
  - A Prefetch hash mismatch can also come from a damaged file.
  - MFT findings show the compared times, and the console no longer prints
    "TIMESTOMP SUSPECTED".
  - Application Corroboration says in how many artifact types the name was
    found, and that this does not show execution.
  - "No findings" says that it covers only the files that could be read.
- The README's testing status now lists the one test on a real Chrome
  profile, which it had said was never done. Outdated Python version
  advice is removed.

## [0.6.1] - 2026-12-20

### Fixed

- **Copied files are no longer reported as timestomped.** A
  `$STANDARD_INFORMATION` modification or access time older than the
  `$FILE_NAME` creation time was enough for a high-severity
  `mft_timestomping_detected` finding, but Windows keeps a file's
  modification time when it copies it. A record is now flagged only if
  its creation or MFT-modification time is older. Records with only an
  older modification or access time are counted in one informational
  finding. `timestamp_anomalies` still lists every older field.

### Changed

- The timestomping finding's description now says the times are
  consistent with timestomping and names ordinary causes, instead of
  saying they indicate it.
- New logo in the README and the GUI. The GUI's header background is now
  white.

## [0.6.0] - 2026-12-17

### Added

- **UserAssist as an evidence source for program-execution
  corroboration.** `corrobora-corroborate`, the GUI's Program Execution
  Corroboration panel, and `corroborate_case` now read the UserAssist
  entries in each `NTUSER.DAT` hive in the case: the program, its run
  count, and its last-run time. UserAssist counts as its own source,
  separate from Registry (BAM/DAM), since it is written by the Windows
  shell to the user's hive. Its last-run time is compared as a launch
  time, but it has not been measured against real process start times
  yet, and reports say so next to the time
  ([docs/userassist-measurement.md](docs/userassist-measurement.md)
  describes how to measure it).
- **Browser downloads linked to execution evidence.**
  `corrobora-corroborate --hindsight FILE` (and `corroborate_case(...,
  hindsight=[...])`) reads the download records from a JSONL file
  written by Hindsight and adds a Downloads section. For each
  downloaded executable, it shows whether execution evidence for the
  same file name is dated after the download, and whether the full path
  matches. The file's SHA-256 and Hindsight version are shown, and lines
  that can't be read are listed. Canceled and interrupted downloads are
  counted but not linked, since they saved no file. Downloads are not an
  execution source and don't change program-execution results. The JSON
  output gains `hindsight_files`, `hindsight_failed`, `downloads` and
  `downloads_not_listed`, only when `--hindsight` is given. Tested on
  synthetic Hindsight output, and once on a real Chrome profile with
  Hindsight 2026.11 (Prefetch and Security log only).
- [docs/audit-policy-4719-test.md](docs/audit-policy-4719-test.md): a
  repeatable procedure for testing the Prefetch-vs-EVTX rule's
  audit-policy coverage (Security Event ID 4719) on a real machine.

### Changed

- When an `NTUSER.DAT` is in the case, programs not started through
  Explorer (for example from a command line or a script) have no
  UserAssist entry, so a result that was *Corroborated* can now be
  *Partially Corroborated*. The explanation says that UserAssist records
  only programs started through the Windows shell.
- The JSON output (`format_version` 1) can contain a new source value,
  `userassist`. Programs that read it should accept source values they
  don't know.
- The reference case gains `Users/analyst/NTUSER.DAT` with UserAssist
  entries, so its SHA-256 and pinned outputs change.

### Fixed

- `corrobora-corroborate` no longer drops registry keys or values it
  could not read without saying so. A hive that opened but had unreadable
  parts is listed as `incomplete` in the summary and in the JSON
  `sources` entries, with how many items failed and the first error.
  A BAM/DAM key that exists but can't be read now fails the hive
  (reported) instead of being treated as absent.

## [0.5.0] - 2026-12-05

### Added

- **JSON output for the correlation rules.** `corrobora-case --analyze
  --format json` writes the rules' findings as a JSON document for other
  programs to read: which files were examined, which rules ran (and any
  that failed), and each finding's rule, category, severity, score,
  description, evidence, and source files. With `--relative-paths`, paths
  are relative to the case, including paths inside finding text, so the
  same case gives the same bytes anywhere; `--output FILE` writes UTF-8
  with `\n` line endings. `corrobora.correlation.api.analyze_case(case)`
  returns the same document as Python data. The reference case pins this
  output too, replacing the separate Prefetch-vs-EVTX file added for 0.4.0.
- The correlation engine records rules that raise and are skipped
  (`CorrelationEngine.rule_errors`), instead of only logging them, so
  "no findings" can be told apart from "the rule did not run".

## [0.4.0] - 2026-12-01

### Added

- **Relative paths in the GUI.** A "Relative paths" checkbox next to the
  correlation window shows the evidence source, detail pane, and new log
  lines without the folder the case was loaded or extracted to, which often
  includes the examiner's user name. It is off by default, like the CLI's
  `--relative-paths`, and can be switched at any time. HTML reports still
  use full paths.
- **JSON output for `corrobora-corroborate`.** `--format json` writes the
  same results as the text report for other programs to read: what was
  examined, each program's result and explanation, and every execution
  record behind it (timestamp, what it records, source file, record
  reference, metadata). The output is deterministic, so with
  `--relative-paths` the same case gives the same bytes anywhere. The
  reference case now pins a JSON run as well; the two text outputs are
  unchanged.
- **Public API for corroboration.**
  `corrobora.correlation.api.corroborate_case(case, window)` returns the
  same document as `--format json`, as Python data, for programs that use
  Corrobora as a library. It doesn't print, write files, exit, or
  configure logging, and gives paths relative to the case by default. The
  window is required. A test checks it against the reference case's
  pinned JSON byte for byte.
- **The reference case covers audit policy changes.** Its Security log now
  turns process-creation auditing on and off with Event ID 4719, and it has
  two more programs: `net.exe`, run while auditing was on with no 4688
  event, and `tasklist.exe`, run after it was turned off. A test pins the
  Prefetch-vs-EVTX rule's findings on the case (one MEDIUM, one INFO)
  byte for byte. The case's SHA-256 and expected outputs change: the two
  programs are added, and 4688 record numbers move up by one.

### Changed

- **PyQt5 is now optional.** It moved from the required dependencies to a
  `gui` extra, so the command-line tools, the Chronoscope plugin, and
  programs that use Corrobora as a library don't install Qt. To use the
  GUI, install `corrobora[gui]` (`pip install -e ".[gui]"` from a
  checkout). `corrobora-gui` without PyQt5 now explains this instead of
  failing with a traceback. The `dev` extra still includes PyQt5.
  **If you use the GUI, reinstall with the `gui` extra after upgrading.**
- **Prefetch vs EVTX uses audit policy changes for its covered period.**
  When the Security log holds Event ID 4719 ("System audit policy was
  changed") for the Process Creation subcategory, the rule now treats
  process-creation auditing as on from each Success addition (`%%8449`) to
  the next removal (`%%8448`), instead of from the first to the last loaded
  4688 or Sysmon 1 event. An unmatched Prefetch run is flagged MEDIUM only
  while auditing was known to be on. Runs while it was off, or before the
  first change, go into the single INFO finding, which now says whether the
  period came from 4719 or from the first and last event. If the first change
  removes auditing, the 4688 events before it count as showing it was on.
  Sysmon Event ID 1 is still covered over its own span. Without 4719 events
  for Process Creation (they can roll out of the log, and are only logged
  when Audit Policy Change auditing is on) the rule works as before, apart
  from the extra wording in the INFO finding.

### Fixed

- Program-execution corroboration no longer mixes records from different
  runs when a program ran repeatedly at intervals shorter than the
  correlation window. Each source's record in the agreeing group is now the
  one closest to the latest start, so the report shows Prefetch, 4688, and
  BAM for the same execution. Previously, with three runs 3 minutes apart
  and a 300 s window, the report could show Prefetch from the second run
  next to 4688 and BAM from the third. The result (Corroborated, Partially
  Corroborated, or Needs Review) was not affected in that case.

## [0.3.0] - 2026-11-28

### Added

- **Chronoscope plugin** (`src/corrobora/chronoscope_plugin.py`): with
  Chronoscope installed (`pip install -e ".[chronoscope]"`), `chronoscope
  ingest` puts Prefetch run times and volume creation times, registry key
  LastWrite times (with their values), and BAM/DAM execution times on its
  timeline, using Corrobora's parsers. Execution events carry Corrobora's
  timestamp semantics.

### Changed

- **Far fewer Prefetch-vs-EVTX findings.** A Prefetch run with no matching
  process-creation event is only flagged if it falls between the first and
  last loaded 4688 or Sysmon 1 event. Unmatched runs outside that period (for
  example, from before auditing was turned on) are reported together in one
  INFO finding instead of one MEDIUM finding each, and the unmatched runs for
  a Prefetch file are grouped into one finding. On a real test case with
  auditing on for nine minutes, this took the rule from 1,877 findings to 1.
- The Prefetch filename-hash mismatch finding no longer says the file
  "suggests tampering": it states the file was renamed or copied under
  another name, which collection tools can also do, and asks the examiner
  to check how it was collected.

## [0.2.0] - 2026-10-27

### Added

- **Reproducible output** for `Corrobora-corroborate`: `--relative-paths`
  shows paths relative to the case with `/` separators (and processes files
  in that order), and `--output FILE` writes UTF-8 with `\n` line endings,
  so the same case and command give byte-identical output on any machine
  and operating system.
- `scripts/verify_reference_case.py` and `docs/reproducible-testing.md`:
  a fixed procedure for checking Corrobora against the reference case on
  Windows, macOS, or Linux.
- CI runs the test suite on Windows, macOS, and Linux.
- **Synthetic reference case** (`scripts/build_reference_case.py`): a
  deterministic generator for a fictional Windows case in the real formats
  (Prefetch v26, EVTX 3.1, a SYSTEM hive with BAM), with seven programs
  covering each corroboration outcome. Its expected outputs are in
  `tests/reference/case-1/`, and CI checks on every platform that building
  it gives the published SHA-256 and that verification passes.

### Fixed

- Unused Prefetch run-time slots are no longer reported as runs dated
  1601-01-01 (libscca returns a zero timestamp for them), which affected
  every program run fewer than eight times. **Upgrading from 0.1.0 is
  recommended:** 0.1.0 reports these false runs as execution evidence.

## [0.1.0] - 2026-09-27

First public release. Corrobora is **alpha software and is not
validated for evidentiary use**; see "Status and limitations" in the README
for what has and hasn't been tested.

Corrobora was developed under the name VeriTrace as a master's capstone
project and renamed on August 7, 2026.

### Added

- **Artifact parsers** for Windows Event Logs (EVTX), registry hives,
  Prefetch, and the NTFS `$MFT` (a from-scratch binary parser), each with
  per-record failure isolation and a shared normalized interface.
- **Program-execution corroboration**
  (`Corrobora-corroborate <case> --window SECONDS [--subject NAME]`):
  - A normalized `EvidenceRecord` model, with each timestamp's meaning
    recorded as `TimestampSemantics` and whether it marks process start or
    exit as `TimestampAnchor`.
  - Evidence extractors for Prefetch run times, Security 4688 and Sysmon
    Event ID 1 process creation (matched on provider as well as Event ID),
    and Registry BAM/DAM entries.
  - Results of *Corroborated*, *Partially Corroborated*, or *Needs Review*,
    with a plain-language explanation. A missing or disagreeing source is
    never reported as proof of deletion or tampering.
  - A required correlation window with no default. Start-time evidence is
    compared within the window; BAM, which records process exit, is
    matched to the most recent run that started before it.
  - Sources that were not examined are distinguished from sources with no
    evidence.
  - `--list-evidence` lists every record behind a result with millisecond
    timestamps; `--list-files` lists every parsed file.
- **Timestamp measurements** from a controlled test on Windows 11 build
  26200, documented on `TimestampSemantics`: Prefetch 30-32 ms and 4688
  0-1 ms after process start, BAM 2 ms after process exit.
- **Rule-based correlation engine** (`Corrobora-correlate`) with rules for
  Prefetch execution without a matching EVTX event, registry run-key
  persistence without execution evidence, Prefetch filename/hash mismatch,
  EVTX record-number gaps, and MFT timestomping, plus per-application
  corroboration scores.
- **Case ingest** (`Corrobora-case`): discovers artifacts in a folder or
  `.zip`, including KAPE-style triage collections.
- **Disk image support** (optional `images` extra): extracts artifacts
  directly from E01/EWF, VHD/VHDX, VMDK, and raw/dd images.
- **EZ Tools integration**: import CSV output from Eric Zimmerman's EZ
  Tools (`Corrobora-ez-import`) or run the tools directly
  (`Corrobora-ez-run`, optional).
- **Desktop GUI** (`Corrobora-gui`, PyQt5) with HTML report export. Enter
  a correlation window next to **Process** to run program-execution
  corroboration in the GUI: a filterable per-program results panel, with
  the full report and evidence list for the selected program. It reuses
  the artifacts already parsed for the rules, so no file is parsed twice.
- **Continuous integration**: pytest on Windows for Python 3.11-3.13, and
  pylint.

### Changed

- Findings from the older rules no longer imply tampering: absence-based
  findings state that the absence alone does not establish deletion or log
  clearing, and the lowest per-application assessment reads "Limited
  corroboration" instead of "Artifact inconsistency detected."
- Per-application corroboration scores count only artifact types that were
  actually loaded; the GUI shows other types as "Not Examined".

### Fixed

- The Prefetch-vs-EVTX rule no longer flags every Prefetch run when the
  loaded event logs contain no process-creation events (for example,
  because process-creation auditing is off, the Windows default); it
  reports the coverage gap once instead.
- Event ID 1 is only treated as process creation when logged by Sysmon.
- `Corrobora-registry --help` and `Corrobora-prefetch --help` print usage
  instead of treating `--help` as a file path.

[Unreleased]: https://github.com/Gear-I/Corrobora/compare/v0.7.1...HEAD
[0.7.1]: https://github.com/Gear-I/Corrobora/releases/tag/v0.7.1
[0.7.0]: https://github.com/Gear-I/Corrobora/releases/tag/v0.7.0
[0.6.1]: https://github.com/Gear-I/Corrobora/releases/tag/v0.6.1
[0.6.0]: https://github.com/Gear-I/Corrobora/releases/tag/v0.6.0
[0.5.0]: https://github.com/Gear-I/Corrobora/releases/tag/v0.5.0
[0.4.0]: https://github.com/Gear-I/Corrobora/releases/tag/v0.4.0
[0.3.0]: https://github.com/Gear-I/Corrobora/releases/tag/v0.3.0
[0.2.0]: https://github.com/Gear-I/Corrobora/releases/tag/v0.2.0
[0.1.0]: https://github.com/Gear-I/Corrobora/releases/tag/v0.1.0
