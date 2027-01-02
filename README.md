<p align="center"><img src="docs/Logo_Icon/Corrobora_logo.png" alt="Corrobora logo" width="360"></p>

# Corrobora
 
Corrobora is a Python-based digital forensics framework that checks
whether independent Windows artifacts corroborate each other.

Rather than parsing a single artifact type in isolation, Corrobora
cross-references independent evidence sources -- Windows Event Logs
(EVTX), the Registry, Prefetch, and the NTFS Master File Table (MFT)
-- and reports where they agree and where they don't: whether
Prefetch, a process-creation event, and a BAM entry hold times that fit
one run of a program; a Prefetch file whose name doesn't match its own
embedded hash; or a file whose $STANDARD_INFORMATION times are older
than its $FILE_NAME creation time, which can be a sign of backdating
(timestomping).

A missing or disagreeing artifact is reported as a discrepancy for
examiner review, not as proof of tampering. Artifacts are routinely
absent for ordinary reasons -- auditing that is off by default, log
rollover, Prefetch eviction, or an incomplete collection -- so
Corrobora states what it compared and what it found, and leaves the
interpretation to the examiner.

## Features

- **EVTX parser** -- structured extraction of Windows Event Log records,
  with per-record failure isolation and optional HTML report export.
- **Registry parser** -- recursive hive walking with full key/value
  extraction and LastWrite timestamp tracking.
- **Prefetch parser** -- execution history extraction, including
  filename/embedded-hash mismatch detection.
- **MFT parser** -- a from-scratch NTFS binary parser (no third-party
  dependency) that flags a $STANDARD_INFORMATION creation time more than
  1 second older than the $FILE_NAME creation time. The finding is high if
  the older time has zero fractional seconds, as some timestomping tools set
  whole seconds, and medium if not. Other older times alone are summarized
  in one informational finding, as copying or extracting files can cause
  them; backdating only those fields can look the same. If a ZIP file in the
  case holds a file with the same name and time, and the `SYSTEM` hive gives
  the time zone, a high finding becomes informational and names the ZIP, as
  extracting it with Windows Explorer can cause this. If ShellBags list a
  ZIP of that name, the finding says so.
- **ShellBags parser** -- lists the folders in a user's ShellBags with their
  path, the times and file number copied into them (the `$MFT` record number
  on NTFS), ZIP files listed like a folder, and the folders in them. Items
  of other types are listed as not recognized.
- **Program-execution corroboration** -- normalizes execution evidence
  from Prefetch, EVTX (Security 4688 / Sysmon 1), Registry BAM/DAM, and
  UserAssist into one common record, then reports whether the sources agree
  within an examiner-chosen time window (start times only: how much later
  a BAM/DAM exit time is depends on how long the program ran):
  *Corroborated*, *Partially Corroborated*, or *Needs Review*, with a
  plain-language explanation.
  Run it with `Corrobora-corroborate`.
- **Downloads linked to execution** -- reads the browser download records
  from a [Hindsight](https://github.com/RyanDFIR/hindsight) JSONL file and
  shows, for each downloaded executable, whether execution evidence for
  the same file name is dated after the download, and whether the full
  path matches. Run it with `Corrobora-corroborate --hindsight`.
- **Correlation engine** -- a rule-based, fully deterministic (no AI/ML)
  engine that cross-references all four artifact types to surface
  discrepancies and anomalies for examiner review, ordered by a severity
  that is fixed for each kind of finding.
- **Disk image support** *(optional)* -- point Corrobora directly at a
  raw forensic disk image (E01/EWF, VHD/VHDX, VMDK, or raw/dd) instead
  of an already-extracted folder; known artifacts are extracted
  straight out of the image's NTFS filesystem, no mounting required.
  Requires `pip install corrobora[images]`.
- **Desktop GUI** -- `corrobora-gui` leads through the analysis in steps:
  choose one evidence source, the artifact types and the rules, and look
  through the results in tables that can be searched. When a folder for the
  report is set, it is also saved as HTML. A rule finding's weight is a fixed
  number for that kind of finding, not a probability.
  Enter a time window to also compare the sources of program execution;
  selecting a program shows its full report and every evidence record.
  On the page "Manual check", you write down what you see in the source with
  another tool, then compare it with one value of a finding, and save your own
  result. See [Check a finding by hand](#check-a-finding-by-hand).
  It needs no extra package, only Tkinter, which comes with Python (on Debian
  and Ubuntu: `sudo apt install python3-tk`). **This window is new. By hand,
  the maintainer checked only two values of one record in it.** It replaces the
  PyQt5 window.
  "Settings" changes the colours and the text size. The window keeps only these
  two for the next time, in `%APPDATA%\Corrobora\window.json` on Windows,
  `~/Library/Application Support/Corrobora` on macOS, and `~/.config/Corrobora`
  on Linux. If that file is in the open evidence, nothing is saved. During an analysis
  or while a case is loaded, a change is saved at the end. To go back to the
  usual look, delete the file.
- **Chronoscope plugin** -- with
  [Chronoscope](https://github.com/Gear-I/Chronoscope) installed, its
  timeline builder uses Corrobora's Prefetch and Registry parsers too.
  See [Using Corrobora with Chronoscope](#using-corrobora-with-chronoscope).
- **Crush external tools** -- from
  [Crush](https://github.com/kalink0/crush-forensics), send a folder in a
  disk image, archive or extraction to Corrobora. See
  [Using Corrobora from Crush](#using-corrobora-from-crush).

## Installation

**Requirements:** Python 3.11 or later, on Windows, macOS, or Linux.
Corrobora analyzes artifacts *from* Windows systems, but the analysis
itself runs on any of the three, and CI runs the test suite on all of
them. The steps below use Windows commands; see
[docs/reproducible-testing.md](docs/reproducible-testing.md) for macOS
and Linux, and for a repeatable test that gives byte-identical output on
every platform.

1. Clone the repository and move into it:

   ```powershell
   git clone https://github.com/Gear-I/Corrobora.git
   cd Corrobora
   ```

   (Already have the source some other way -- downloaded a zip,
   already working in a local copy, etc.? Skip straight to step 2,
   just make sure you `cd` into the folder that contains
   `pyproject.toml`.)

2. Confirm you're in the project's root folder -- the one that
   contains `pyproject.toml` directly (not inside `src/`):

   ```powershell
   dir pyproject.toml
   ```

   If `dir` doesn't find it, you're in the wrong folder -- fix that
   before continuing.

3. *(Recommended)* Create and activate a virtual environment, so
   Corrobora and its dependencies are isolated from your other Python
   packages and its commands are on your `PATH` while the environment
   is active:

   ```powershell
   py -3.11 -m venv .venv
   .venv\Scripts\Activate.ps1
   ```

   In Command Prompt, activate with `.venv\Scripts\activate.bat`
   instead. Your prompt shows `(.venv)` while it's active; run the
   same activation command in each new terminal before using
   Corrobora. If PowerShell refuses to run the activation script,
   run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, or
   use Command Prompt.

   Skipping this step also works, but the `corrobora-*` commands are
   then installed into your main Python's `Scripts` folder, which is
   often not on `PATH` (see "Running commands from any folder" below).

4. Install the project in editable mode. Note the trailing `.` --
   it means "install the project defined right here"; leaving it off
   causes a `-e option requires 1 argument` error.

   ```powershell
   pip install -e .
   ```

   This installs Corrobora's dependencies (`python-evtx`,
   `python-registry`, `libscca-python`) and registers the commands
   listed below.

5. Verify it installed correctly:

   ```powershell
   pip show Corrobora
   ```

   This should print real package metadata. If it says "Package(s)
   not found," step 4 didn't complete successfully -- scroll up in
   its output for the actual error.

| Command | What it does |
|---|---|
| `Corrobora-evtx` | Parse `.evtx` file(s) or a folder of them |
| `Corrobora-registry` | Parse a registry hive file |
| `Corrobora-shellbags` | List the folders in a user's ShellBags, from `UsrClass.dat` or `NTUSER.DAT` |
| `Corrobora-prefetch` | Parse `.pf` file(s) or a folder of them |
| `Corrobora-mft` | Parse a raw `$MFT` file and list `$SI` times older than `$FN` creation |
| `Corrobora-correlate` | Run the full cross-artifact correlation engine |
| `Corrobora-case` | Auto-discover artifacts in a case folder, `.zip`, or disk image |
| `Corrobora-corroborate` | Check whether Prefetch, EVTX, Registry (BAM/DAM), and UserAssist corroborate program execution |
| `Corrobora-gui` | Launch the desktop GUI (needs Tkinter) |

For development (running the test suite and linters):

```powershell
pip install -e ".[dev]"
```

For progress bars during large EVTX parses:

```powershell
pip install -e ".[progress]"
```

For disk image support (E01/EWF, VHD/VHDX, VMDK, raw/dd):

```powershell
pip install -e ".[images]"
```

### Running commands from any folder

By default, the commands above only work while your terminal is in
the same environment pip installed into. To run e.g. `Corrobora-gui`
from anywhere:

1. Find where pip put the scripts:

   ```powershell
   python -c "import sysconfig; print(sysconfig.get_path('scripts'))"
   ```

2. Add that folder to your Windows `PATH` (Start -> "Edit the system
   environment variables" -> Environment Variables -> select `Path`
   under User variables -> Edit -> New -> paste the folder path).

3. Open a **new** terminal window (PATH changes don't apply to
   already-open ones) and confirm:

   ```powershell
   where Corrobora-gui
   ```

   This should print a real path. If you installed into a virtual
   environment instead of your main Python, activate that
   environment first (`venv\Scripts\activate`) rather than adding
   it to your global `PATH`.

### If you have multiple Python versions installed

If `pip install -e .` fails with something like
`requires a different Python: 3.10.11 not in '>=3.11'`, install with a
newer Python explicitly. Corrobora needs 3.11 or later:

```powershell
py -3.12 -m pip install -e .
```

## Usage

```bash
# Parse a single EVTX file
Corrobora-evtx Security.evtx

# Parse every .evtx file in a folder, with a progress bar
Corrobora-evtx "C:\Windows\System32\winevt\Logs" --progress

# Run full cross-artifact correlation
Corrobora-correlate --evtx Security.evtx --registry NTUSER.DAT \
    --prefetch "C:\Windows\Prefetch" --mft C_MFT

# Auto-discover artifacts in a case folder or zip, then analyze
Corrobora-case "C:\triage\case001" --analyze

# Or point it straight at a disk image instead (requires the 'images' extra)
Corrobora-case "C:\evidence\case001.E01" --analyze

# The rules' findings as JSON, for other tools to read
Corrobora-case "C:\triage\case001" --analyze --format json --relative-paths --output rules.json

# Repeat it: an existing output file is only replaced with --force
Corrobora-case "C:\triage\case001" --analyze --format json --relative-paths --output rules.json --force

# The same report as the GUI's HTML export, without the GUI
Corrobora-case "C:\triage\case001" --analyze --format html --case-data case-data.json --output report.html

# The JSON, with the $MFT times exactly as stored
Corrobora-case "C:\triage\case001" --analyze --format json --record-times --output rules.json

# Only some rules or types of artifacts. --list-rules shows the names
Corrobora-case --list-rules
Corrobora-case "C:\triage\case001" --analyze --artifact evtx --rule evtx_record_number_gap

# Check whether independent sources corroborate PowerShell execution.
# --window is required: there is no validated default.
Corrobora-corroborate "C:\triage\case001" --window 300 --subject powershell.exe

# Or summarize every program with execution evidence
Corrobora-corroborate "C:\triage\case001" --window 300

# The same results as JSON, for other tools to read
Corrobora-corroborate "C:\triage\case001" --window 300 --format json --output results.json

# Also link browser downloads (from Hindsight's JSONL output) to execution
Corrobora-corroborate "C:\triage\case001" --window 300 --hindsight "C:\work\hindsight.jsonl"

# Launch the GUI
Corrobora-gui
```

### Unread files, hashes and exit codes

The output of `Corrobora-case --analyze`, `Corrobora-correlate`,
`Corrobora-corroborate`, `Corrobora-evtx`, `Corrobora-prefetch`,
`Corrobora-registry`, `Corrobora-mft` and the GUI's HTML report lists,
where it applies:

- each file that could not be read, or only in part, with the number of
  problems and the first of them;
- files and folders in the case that could not be opened, links to other
  folders (which are not followed), and known files that could not be
  copied out of a disk image. A folder in a disk image that isn't there is
  not reported. If a folder's entry in its parent folder is damaged too,
  Corrobora can't tell that it was there;
- event logs and `$MFT` files that are damaged or cut off. For event logs,
  the number of chunks, the number of records in each chunk and the
  checksums are compared with what the file says about itself. Gaps in the
  record numbers are not checked for. Chunks (64 KB blocks of records) that
  are cut off, or that the file header doesn't list, are reported but not
  read, so they can hold records. A log that was copied while Windows
  was using it can be listed too, although it isn't damaged. For an `$MFT`,
  the attributes of each record are checked, and the file's size is compared
  with the size in its first record. If that record is damaged or doesn't
  hold the size, a cut between two records isn't noticed. Damage that
  leaves no such trace isn't noticed, such as a changed time in the `$MFT`,
  which has no checksums, or an `$MFT` record overwritten with zeros;
- rules that failed;
- the SHA-256 of each file read. Corrobora calculates it from the file
  just before reading it. It has no recorded hash to compare with, so
  this does not verify the file. For a zip or disk image, it is the hash
  of the extracted file; the archive or image itself is not hashed.
  `Corrobora-corroborate`'s text output lists the first five files of each
  source; add `--list-files` for all of them. The JSON always has all.

| Exit code | Meaning |
|---|---|
| 0 | Everything selected was read, and every rule ran |
| 1 | The command could not run, e.g. the case, or the only file given, could not be opened, or the output could not be written |
| 2 | Wrong command-line options, including an output inside the evidence, an output file that exists without `--force`, an unknown rule or artifact type, or a `--case-data` or `--profile` file that can't be used |
| 3 | The output was written, but something could not be (fully) read or a rule failed |

### Extracted files

From a ZIP or disk image, Corrobora first copies the files it reads into a new
folder in the temporary folder of your user account, named `corrobora_case_…`
or `corrobora_image_…`. **These are copies of evidence**, and are deleted after
use. Paths in the output can point to them and **then no longer open**. To look
at a file, take it from the ZIP or image itself and compare its SHA-256 with
the one in the output. `--relative-paths` leaves the temporary folder out.

- The commands and `corrobora.correlation.api` delete the folder at the end,
  also after an error or Ctrl+C. Ctrl+C during the deletion waits for its
  end. A second Ctrl+C stops at once, and a warning names the folder.
- The GUI deletes it when you open another case or close the window. If an
  analysis is still running, both wait for its end. Close the window a second
  time to stop at once; a file in use can then stay.
- If something can't be deleted, a warning names the folder. The exit code
  doesn't change.
- A folder stays if the program is ended from outside or the computer stops.
  **Versions up to 0.7.1 never delete these folders.** Look for them in your
  temporary folder (`%TEMP%` on Windows) and delete them yourself.
- `python -m corrobora.parsers.disk_image` only extracts, so its folder stays.
  The same is true if your own program calls `load_case()`.

### Output files

These rules apply to `--output` of `Corrobora-case` and
`Corrobora-corroborate`, to `--save-profile` of `Corrobora-case`, and to
`--html` of `Corrobora-evtx`:

- **An existing file is only replaced with `--force`.** Without it, the
  command stops with exit code 2 before it reads anything. A read-only file
  is not replaced even with `--force`.
- **Evidence is never written to, with or without `--force`.** Refused are
  any place inside the folder being read, the file being read itself (a zip,
  disk image, `.evtx`, `--hindsight`, `--case-data` or `--profile` file), and links to
  them. For a disk image, all files in its folder that have the name of a disk
  image or of a part of one are refused too, such as `Disk.E02` next to
  `Disk.E01`, and the files that a VMDK names.
- **A file gets its name only when it is complete.** If the run fails, the
  disk is full or you press Ctrl+C, an existing file stays as it was. If the
  program is ended from outside, or the computer stops, a file named
  `.corrobora-….partial` can be left in the output folder. You can delete it.
- **`--force` also replaces the file if the run exits with 3**, so a complete
  earlier report can be replaced by one that lists unread files. Check the
  exit code, or use a new name.

Write output to a separate folder all the same. Not recognized are other
files next to a single evidence file, and a hard link outside a case folder
to a file inside it. With `--force`, such a link is replaced by the new
report, and the file in the case folder doesn't change. The GUI never
replaces a file, and protects the same evidence as the commands. `corrobora-ez-run` does not check its `--output`
folder.

### JSON for another program

`Corrobora-case --analyze --format json` and `Corrobora-corroborate --format json`
write to the screen without `--output`. If you pass that on to another program or
into a file, it gets the same bytes as with `--output`: UTF-8 with `\n` line endings.

**PowerShell can misread names when it passes them on.** With `|`, PowerShell 7
expects the older encoding of the console by default, so letters such as `ä` arrive
wrong, without an error. Set UTF-8 first, or use `--output`:

```powershell
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Corrobora-case "C:\triage\case001" --analyze --format json | ConvertFrom-Json
```

The text report of `Corrobora-corroborate` keeps the encoding of the system. A
character that it lacks is shown as a code, such as `\u4e2d`. With `--output`, every
character is written as it is.

### Choosing rules and artifact types

`Corrobora-case --analyze` reads every artifact type and runs every rule. To
choose, as in the GUI:

| Option | Effect |
|---|---|
| `--list-rules` | Lists the name, group and purpose of every rule. Needs no case |
| `--rule NAME` | Runs only this rule. Can be repeated |
| `--artifact evtx`, `registry`, `prefetch` or `mft` | Reads only this type. Can be repeated |
| `--profile FILE` | Takes both from a profile saved in the GUI or with `--save-profile`. Not with `--rule` or `--artifact` |
| `--save-profile FILE` | Saves the choice before the analysis starts. The GUI can load it |

- **Leaving something out can change the findings.** A rule can only compare
  what was read. Without Prefetch files, for example, the rule
  `persistence_without_execution` reports nothing.
- The output lists what was left out: each artifact type with the number of
  files found, and each rule. The JSON has it in `skipped`, with the paths of
  the files. Leaving something out doesn't change the exit code. If nothing is
  left out, the output is the same as without these options.
- Files and folders that can't be opened, or can't be copied out of a disk image,
  are still listed and give exit code 3, even if they belong to a type that was
  left out.
- `--rule` alone still reads every type, and `--artifact` alone runs every rule.
- ZIP files that could explain a time in an `$MFT` are left out with `mft`.
- An unknown name in a profile is an error. A type or rule that a profile doesn't name is included. Rule names
  from earlier versions still work.

### Where a program's name was found

`Corrobora-case --analyze --applications` shows for each program name which
artifact types have it, as the GUI does under **Applications**.
It works with text and JSON, not with `--format html`:

```
Application: cmd.exe | Name found in 2 of 3 examined artifact types. This does not show execution. | Prefetch source: ...\CMD.EXE-3C4D5E6F.pf | Registry key: ... | Not found: Event Log | Not examined: MFT
```

- **It gives counts, not a score**, and is not a measure of certainty. A name in several places does not show
  that the program ran, and a missing one does not show that something was deleted.
- The order is that of the GUI: names found in the smallest share of artifact
  types first, then by name.
- The names come from Prefetch and from `.exe` files in the `$MFT`. A program
  that is only in the registry or an event log is not listed.
- **In the registry and event logs, a name can match inside a longer one**, such
  as `a.exe` in `java.exe`. Only the first match of each type is shown, so check
  it in the source. Registry value *names*, which hold BAM/DAM and UserAssist
  entries, are not searched. `Corrobora-corroborate` is more precise about
  execution.
- "Not examined" means that no record of that type was loaded: the case has none,
  it was left out with `--artifact`, or the file could not be read. The JSON says
  so if files of the case were left out.
- In a large case, the search can take minutes: about 3 for 1,114 names in the public
  Lone Wolf disk image.
- In the JSON, this is the entry `applications`. The rest of the output is the
  same as without the option, and so is the exit code. `--rule` has no effect on it.

### HTML report

`Corrobora-case --analyze --format html --output FILE` writes the report that
the GUI saves for the same folder with every category and rule selected. Only
the "Generated" time and, on Windows, the line endings differ. The report includes the rules' findings, not the
results of program-execution corroboration, and always shows full paths:
`--relative-paths` is for JSON only.

`--case-data FILE` adds details to the report's header, like **Case Data** in
the GUI. It is a UTF-8 JSON file. All four fields are optional, others are
refused:

```json
{"examiner": "...", "case_number": "...", "evidence_number": "...", "notes": "..."}
```

### Exact `$MFT` times

An `$MFT` stores times in steps of 100 nanoseconds. The reports show
microseconds, so the last digit is cut off. `--record-times` adds the stored
numbers to the JSON, as a last entry `mft_times`:

```json
{"path": "...", "record_number": 584, "filename": "...",
 "standard_information": {"creation_time": {"utc": "...", "filetime": 129777155057843324}, "...": {}},
 "file_name": {"...": {}}}
```

- **Which records:** those with at least one `$STANDARD_INFORMATION` time more
  than 1 second older than the `$FILE_NAME` creation time, compared in
  microseconds. These are the records behind the `mft_si_older_than_fn`
  findings, including those that a finding only counts. It is not a list of
  all records, and being listed is not a sign of tampering. Records without
  both kinds of times, or without a readable `$FILE_NAME` creation time, can't
  be compared and are not listed.
- **`filetime`** is the stored number: steps of 100 nanoseconds since
  1601-01-01 UTC. **`utc`** is the same time cut to microseconds, not rounded.
  It is `null` if the number is 0 or later than the year 9999.
- **`file_name`** has the times of the name that is shown. A file can have
  others, whose times are not listed. `filename` is empty if the name can't be
  read.
- **Some programs change these numbers when they read them.** They have 18
  digits, and JavaScript and other programs that read every number as a
  floating-point number keep only about 16. Python and PowerShell 7 keep all
  digits.
- The file can be large: 37 MB for a 53 MB `$MFT` with 24,734 such records.
  Corrobora writes the records one at a time, but many programs load a JSON
  file completely.

### Logs for reporting a problem

Every command except `Corrobora-gui` has these options. They are off by
default, and don't change the results or reports.

| Option | What it does |
|---|---|
| `--log-file FILE` | Writes a log to `FILE`: the Corrobora, Python and library versions, the operating system, the options used, and what happened. `FILE` must not exist yet and can't be in the evidence |
| `--debug` | Adds detail: why files were skipped, each file's size and format, and where in the code errors were raised. Goes to the log file, or to the screen without one |

If something goes wrong and you can't share the evidence, run the command
again with both and attach the log to an
[issue](https://github.com/Gear-I/Corrobora/issues):

```powershell
Corrobora-case C:\Cases\Case1 --analyze --debug --log-file C:\Logs\corrobora.log
```

**Read the log before you share it, and remove what you can't share.** It is
a plain text file, and it can contain names, paths and other data from the
evidence, so treat it like the evidence itself. A debug log of a large event
log, registry hive or `$MFT` can be very large.

If the problem is in the GUI, `Corrobora-case --analyze` runs the
same rules and can write a log.

### From Python

Programs that use Corrobora as a library can get the same results
without running the command:

```python
from datetime import timedelta
from corrobora.correlation.api import corroborate_case

document = corroborate_case(r"C:\triage\case001", timedelta(seconds=300))
for finding in document["findings"]:
    print(finding["subject"], finding["status"])
```

`corroborate_case` returns the document `--format json` writes, as
Python data. Paths are relative to the case by default. It doesn't print,
write files, exit, or configure logging. The window is required, as on
the command line. Pass `hindsight=[path]` for the download results.

## Check a finding by hand

In the window of `corrobora-gui`:

1. Before the run, you can switch on **Cover the values of findings** on the page
   "Review and run". The list of findings then shows only what each finding is
   about. The report always contains the values.
2. Choose a finding under "Results", and **Check this finding**, or choose it on
   the page "Manual check". The page shows the file, its SHA-256 and, for a record
   of the `$MFT`, where the record starts.
3. Look at the source, in another tool or in the byte view of the page, and enter
   what you see. Only when you lock this does Corrobora show its own value.
4. Choose your result, give a reason and your name, and save. Two times are also
   compared as times. If they differ, Corrobora asks before it saves "Validated".

With the first check, you choose a new file for all checks of this analysis. It
has one JSON object per line, with both values, the files with their hashes, and
whether the window had shown Corrobora's value before. It can't be in the evidence. Lines
are only added: a second check of the same value names the one that it replaces.
A file is not continued after another analysis, or after the window was closed.
Files from a ZIP or a disk image can be opened as long as the window is open.

The **byte view** shows the file from any position, and reads the 8 bytes there as
a number and as a Windows time in UTC. It compares the hash of the file first, and
shows nothing if the file changed after the analysis. The file is only read. "Go to
this value" finds the times of `$MFT` findings by the structure of the record, with
code of its own, not with the parser of the analysis. In a damaged record, it finds
none. If a record gives itself another number than its place in the file, the page
says so. A record with several names
has these times for each of them; the page says which one the analysis uses. Other
values have no position yet. The saved check has the 8 bytes, their position, the
time they were read as, and whether "Go to this value" was used. Reading a time here does not count as having
seen Corrobora's value. While the file is open, a change of its size, time or place
is noticed, but on Windows not one that keeps the size and sets the time back. The byte view is part of Corrobora, so for a
validation, use another tool.

Corrobora never fills in a result, and a check changes no finding. Your answers
are not verified: the file can be edited with other programs, and someone who saw
the report may know a value that the window had covered. A saved check is about
one value in one case. It does not validate Corrobora or a rule.

## Linking browser downloads to execution (Hindsight)

[Hindsight](https://github.com/RyanDFIR/hindsight) parses Chromium,
Firefox and Safari browser data. Corrobora reads the download records
from Hindsight's JSONL output and links each downloaded executable to
the execution evidence it already collects:

1. Run Hindsight on the browser profile with `-f jsonl`, writing its
   output **outside** the evidence folder.
2. Pass that file to `Corrobora-corroborate --hindsight FILE`
   (repeatable, one file per profile or user).

The output gains a **Downloads (Hindsight)** section. Each download of an
`.exe`, `.com` or `.scr` file, and any other download whose name has
execution evidence, gets one of three results:

- *Same-name execution dated after download*: execution evidence for
  that file name is dated at or after the download started. This does
  not show that the downloaded file itself ran.
- *Execution not shown after download*: there is execution evidence for
  the name, but it is earlier, or one side has no time.
- *No execution evidence*: nothing in the examined sources has the name.
  This does not show that the file never ran.

Matching is by file name. Each match also says whether the full path is
the same, different, or not comparable, ignoring the drive letter or
`\Device\HarddiskVolumeN` prefix. A match without the same path may be a
different file with the same name. Prefetch records only the name, and at
most its first 29 characters, so longer names are not matched to it. An
entry that UserAssist stores with a known-folder GUID can't be compared
by path either. Downloads are not an execution source: they
never change a program-execution result.

The Hindsight file's SHA-256 and Hindsight version are shown. Lines that
can't be read are listed with their line numbers. Downloads recorded as
canceled or interrupted, or with no path and no bytes, are counted, not
linked; an interrupted download may have left a partial file. Only the
download records are read. This reader was tested with Hindsight 2026.11
(see [Status and limitations](#status-and-limitations)); output from
another version is still read, with a warning.

## Using Corrobora with Chronoscope

[Chronoscope](https://github.com/Gear-I/Chronoscope) builds a single,
sorted UTC timeline from many artifact sources. Corrobora registers its
Prefetch and Registry parsers as Chronoscope plugins, so with both
installed in the same environment, `chronoscope ingest` also puts these
on the timeline:

- **Prefetch** (`prefetch`): every recorded run time (`Last Run Time`,
  then `Previous Run Time` for the older ones) and the creation time of
  each volume the file references. A file whose name doesn't match its
  embedded hash says so in the event message.
- **Registry hives** (`registry`): every key's LastWrite time, with the
  key's values as attributes (at most 64 per key, with long data
  shortened), and one `Last Execution (BAM)` or `Last Execution (DAM)`
  event per BAM/DAM entry in a SYSTEM hive.

Each execution event carries a `timestamp_semantics` attribute with the
same meaning as Corrobora's `TimestampSemantics` (see
`src/corrobora/models/evidence.py`). In particular, a BAM time marks when
the process *exited*, not when it started, as measured for one run on one
machine.

```powershell
pip install -e ".[chronoscope,images]"   # images: only for E01/raw disk images
chronoscope parsers   # lists prefetch and registry
chronoscope init C:\cases\case001-timeline --name case001 --examiner "J. Doe"
chronoscope ingest C:\cases\case001-timeline C:\triage\case001 --label WS01
```

Chronoscope also reads these files inside zip, 7z and tar archives and
E01 or raw disk images (the `images` extra provides the libraries for
both tools). Corrobora itself doesn't need Chronoscope; the plugin is
loaded only by Chronoscope. Registry transaction logs
(`.LOG1`/`.LOG2`) are not applied, here or in the rest of Corrobora: a
hive with unflushed changes is parsed as it is on disk. The
Chronoscope plugin warns about it. Elsewhere, recent BAM, UserAssist
or ShellBags entries may be missing, and only `Corrobora-shellbags` says
so.

## Using Corrobora from Crush

[Crush](https://github.com/kalink0/crush-forensics) opens disk images,
archives and extractions and can send the files or folders you select to
external tools. Its repository has a ready-made setup for Corrobora 0.6.1
or later:
[`examples/external-tools/corrobora.crush-tools.json`](https://github.com/kalink0/crush-forensics/tree/main/examples/external-tools).
It adds two tools, both run on a selected folder (such as the root of a
Windows volume or a triage collection):

- **Corrobora (consistency findings)** runs `corrobora-case --analyze`.
- **Corrobora (program execution)** runs `corrobora-corroborate`.

For each tool, Crush copies only the files that command reads (Prefetch,
event logs, `$MFT` and registry hives) out of the image or archive first.
Import the file in Crush with **Tools > External Tools... > Import...**, then
fill in, for each tool:

- **Program**: the `corrobora-case` or `corrobora-corroborate` in your
  environment's `Scripts` (Windows) or `bin` folder.
- The `--output` file, in a folder that already exists. Use a new name for
  each run: Corrobora versions after 0.7.1 stop with exit code 2 if the file
  exists, unless you add `--force` to the arguments. Earlier versions
  overwrite it.
- For program execution, replace `SECONDS` with the correlation window.
  Corrobora has no default; until it is replaced, the command stops with
  an error.

Both tools write JSON with `--relative-paths`, because Crush deletes its
copy of the files when its window closes; the paths in the report are
relative to the selected folder. The [example's README](https://github.com/kalink0/crush-forensics/tree/main/examples/external-tools)
describes the setup in full. This setup has been tested with synthetic
files only, in a ZIP and in a VHDX disk image, not on real case data.

## Running tests

```bash
pytest tests/ -v
ruff check src/
mypy src/Corrobora/parsers/
pylint src/Corrobora/parsers/*.py
```

Some tests need public files, such as an `$MFT` from
[DFIRArtifactMuseum](https://github.com/AndrewRathbun/DFIRArtifactMuseum).
They are skipped unless the environment variable `CORROBORA_TEST_IMAGES`
names a folder with these files. The start of `tests/test_output_files.py` and
`tests/test_case_exports.py` lists them; the tests check their SHA-256.
On GitHub, one of these files is downloaded and checked; the tests that need
the others are skipped there.

## Design principles

- **No AI/ML.** Every rule is deterministic and explainable
  -- a finding names the rule that produced it, what was compared, and
  the source file.
- **Resilient parsing.** A single corrupted or unreadable record,
  file, or artifact never aborts an entire analysis run; failures are
  isolated and listed in the output (console, JSON and HTML), and the
  command's exit code shows that the run was incomplete (see
  [Unread files, hashes and exit codes](#unread-files-hashes-and-exit-codes)).
- **Testable by design.** Detection logic is decoupled from file I/O
  wherever possible, so rules and extractors can be (and are) unit
  tested against synthetic data without requiring real forensic
  images.

## Status and limitations

Corrobora is **alpha software** (0.x) under active development.
Output formats, commands, and APIs may change between releases.

**Not validated for evidentiary use.** Results are leads for examiner
review, not conclusions. Verify anything that matters against the
source artifacts, e.g. with `Corrobora-corroborate --list-evidence`,
which lists every record behind a result. A
[draft validation plan](docs/validation-plan.md) describes a first round
of tests; none of them have been run.

What has and hasn't been tested:

- **Real-data testing so far is a few small tests on Windows 11.** Other
  Windows versions are untested.
  - Timing, on one machine (Home, build 26200): `powershell.exe` run three
    times at known times, then compared against Prefetch, the Security log
    (4688), and BAM. The measured offsets are documented on
    `TimestampSemantics` in `src/corrobora/models/evidence.py`.
  - The audit-policy coverage and the Hindsight reader, once each (below).
- **UserAssist's last-run time has not been measured.** It is compared
  as a launch time, as it is commonly described, and the program-execution
  report says it is unmeasured. See
  [docs/userassist-measurement.md](docs/userassist-measurement.md) for
  how to measure it.
- **The Prefetch-vs-EVTX rule's audit-policy coverage** (Security Event
  ID 4719, with a fallback to the first and last 4688) was tested once,
  on Windows 11 build 26300.
  [docs/audit-policy-4719-test.md](docs/audit-policy-4719-test.md)
  gives a repeatable procedure, which has not yet been run end to end.
- **The correlation window has no validated value.** On the test
  machine, start-time sources agreed within about 30 ms, but that is
  one machine, not a general threshold. The window is a required
  argument, and the program-execution report says that it is not
  validated. The Prefetch-vs-EVTX rule's 5-minute window is a fixed
  setting and isn't validated either.
- **Sysmon Event ID 1 extraction** is tested only against synthetic
  events, not real Sysmon logs.
- **The Hindsight download reader** is tested against synthetic JSONL
  files, and was run once on a real Chrome profile with Hindsight 2026.11,
  compared with Prefetch and the Security log only. Firefox and Safari
  records are tested only with synthetic files.

Known limitations of the evidence itself:

- **Security 4688 needs process-creation auditing**, which is off by
  default on Windows. Without it, the Security log contains no
  process-creation events (4688).
- **Prefetch** keeps at most the eight most recent run times per file (one
  before Windows 8) and is disabled by default on Windows Server. Real
  Prefetch files with fewer than eight recorded runs have not yet been
  tested.
- **Prefetch data in alternate data streams** is read from disk images, and
  on Windows from folders on a file system that keeps streams, such as
  NTFS. A program run from a stream, such as `notes.txt:evil.exe`, leaves
  its Prefetch data in a stream of an empty-looking `NOTES.TXT`. Copying
  the files to another file system or into a zip usually loses it, and on
  Linux and macOS Corrobora can't find it in a folder. Use the disk image
  instead if there is one.
- **BAM** keeps only the most recent exit time per user and program, so
  it can support at most one run.
- **UserAssist** records only programs started through the Windows shell
  (Explorer: Start menu, taskbar, desktop, double-click), not programs
  started from a command line or by another program, and only for the
  users whose `NTUSER.DAT` is in the case. Like BAM, it keeps one time
  per user and program. Its absence is common, so a program with every
  other source in agreement is often *Partially Corroborated* when
  `NTUSER.DAT` is examined; the report says why. Only the Windows 7 and
  later value format is decoded; other formats are listed with no time.
  Only `.exe`, `.com` and `.scr` entries are used: shortcuts and
  documents don't name the program that ran.
- By default `Corrobora-corroborate` reads only Security and Sysmon
  logs; use `--all-evtx` to parse every `.evtx` file.
- **An older $STANDARD_INFORMATION creation time is not proof of
  timestomping**, at either severity. In one scripted test with synthetic
  files on one Windows 11 Insider build (10.0.26300), robocopy and Explorer
  moves from another volume gave medium findings, and extracting a ZIP with
  Explorer gave a high one. A tool that sets a creation time with a
  fraction gets only a medium finding. See [issue
  81](https://github.com/Gear-I/Corrobora/issues/81) for the measurements.
  In a later trial with synthetic files on the same build number, all 6 files
  that were backed up and restored with robocopy gave medium findings too.
- **Timestomping can be missed.** In that trial, a file whose creation time
  was set back and which was then renamed, or moved on the same volume, gave
  no finding (all 6 files): its `$FILE_NAME` creation time was the changed one
  too.
- **A file whose attributes are spread over several `$MFT` records can be
  missed.** Corrobora reads each record on its own, so it can't compare the
  times if they are in different records. Attributes can be spread like this
  in files with many hard links or many fragments. The output does not say
  which files are affected.
- **A matching ZIP is a possible explanation, not proof that the file came
  from it.** Only file names and times are compared, using every time zone
  found in the case's `SYSTEM` hives. A ZIP made later from a backdated file
  matches too. A ZIP that was deleted, a file renamed after extraction, or an
  extraction under another time zone setting is not matched. Only files named
  `.zip` are checked and, in a disk image, only those on NTFS volumes that
  are not deleted.
- **ShellBags list folders that Windows recorded for a user**, not when they
  were opened or what was done there. A ZIP in them was probably shown as a
  folder, which does not mean that files were extracted, and a ZIP that is
  not in them can still have been extracted. On three public
  test hives, named as Windows 7, 8.1 and "zip files unicode", the names,
  times and file numbers of all 10,637 files and folders were the same as
  from libfwsi, another decoder. Older layouts, such as Windows XP's, are
  decoded but were not checked. Items of other types, such as Control Panel
  pages, are listed as not recognized.

Scope:

- **Program-execution corroboration** currently uses Prefetch, Security
  4688, Sysmon Event ID 1, Registry BAM/DAM, and UserAssist. MFT and
  Amcache are not yet evidence sources for it.
- It runs from `Corrobora-corroborate` and, when a correlation window
  is entered, in the GUI under **Program execution**.
  The GUI's HTML report export does not yet include its results.
- The older rules and the GUI's **Applications** list
  match executable names by substring in EVTX event text and registry
  value data. This is a heuristic: it can miss names that appear only
  in unparsed fields (it does not find BAM entries, whose path is the
  value *name*), and can over-match short names. The two lists can
  therefore disagree about the same program; **Program execution**
  reads structured fields and is the more precise of the two.

## Security

Please report vulnerabilities privately, and never with case data: see [SECURITY.md](SECURITY.md).

## Project History

 Corrobora was originally developed under the name **VeriTrace** as part of my master's capstone research. On August 7, 2026, the project was renamed to **Corrobora** to better reflect its mission of corroborating evidence across multiple Windows forensic artifacts and to establish a more distinctive identity within the open-source DFIR community.
 If you encounter references to **VeriTrace** in earlier blog posts, documentation, presentations, or research materials, they refer to what is now **Corrobora**. The project's goals, architecture, and development history remain the same; only the name has changed.

## Contributors

- [Dielle De Noon](https://github.com/Gear-I) -- creator and maintainer
- [Claude](https://claude.com/claude-code) (Anthropic) -- AI assistant that
  helped with code, tests and documentation

## License

MIT -- see `LICENSE`.
