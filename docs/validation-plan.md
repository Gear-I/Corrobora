# Validation plan (draft)

**Status: draft. No test in this plan has been run.** Corrobora is not
validated, and having a plan does not change that.

This plan says which of Corrobora's claims are tested first, how, and what
counts as a pass. It will be fixed **before** testing starts, so that the
criteria can't be fitted to the results. Section 11 lists what is still open.

It covers the tool, not a laboratory. A laboratory that wants to use Corrobora
still has to verify it with its own systems, procedures and rules. This plan
does not claim to meet any standard, such as ISO/IEC 17025.

## 1. Intended use

What a passed validation would support:

> An examiner uses Corrobora on a verified copy of the evidence to find
> records worth checking. The examiner confirms each result they rely on in
> the source artifact.

What it would not support, whatever the results:

- Concluding from a finding alone that a file was timestomped, that a person
  ran a program, or that someone intended anything.
- Concluding from "no findings" that nothing happened.
- Using Corrobora as the only tool behind a statement in a report.

## 2. Scope of the first round

| Part | In the first round | Left out for now |
|---|---|---|
| Commands | `corrobora-mft`, `corrobora-case --analyze`, `corrobora-corroborate` | The GUI, `corrobora-correlate`, the Hindsight link, Chronoscope and Crush |
| Findings | `mft_si_older_than_fn`, with the ZIP match | The other rules |
| Results | *Corroborated*, *Partially Corroborated*, *Needs Review* | Application Corroboration scores (GUI) |
| Input | Case folders and raw disk images | Case ZIPs, E01, VHD/VHDX and VMDK images, damaged images |
| Systems | Windows 10 and release builds of Windows 11, on NTFS with 1024-byte `$MFT` records | 4096-byte `$MFT` records, Windows Server, Windows 8.1 and older, ReFS |

These two results come first because the maintainer expects people to rely on
them most.
The parsers behind them are tested first, since a finding can't be better than
the values it compares. Anything left out stays described as not validated.

## 3. Rules for every test

1. **One exact version.** All tests use one released version, named by its tag
   and commit. If a bug is fixed during testing, the fix gets a new version and
   section 9 says what is run again.
2. **Known answers first.** What was done is written down, or logged by a
   script, before Corrobora is run.
3. **New data.** Data that was used to design a rule can't validate it. The
   measurements in [issue 81](https://github.com/Gear-I/Corrobora/issues/81)
   and the three timed runs in `TimestampSemantics` count as development data.
4. **Hashes.** Every input is hashed when it is made or downloaded, and
   compared with that hash before and after each run. A changed input is a
   failure.
5. **Everything is reported.** Failed, stopped and skipped tests are in the
   report with the reason. A test is not repeated until it passes.
6. **Changes to the plan are recorded.** A criterion changed after testing
   started is listed with the old value, the new value and the reason.
7. **Private data stays private.** Data from real computers is kept outside the
   repository, and only totals are published. A bug gets a test on a public test image that
   shows it. If there is none, the report says so.

## 4. Test systems and data

**Test machines:** three virtual machines, with invented accounts and files.

| System | Used for |
|---|---|
| Windows 10 22H2 | All tests |
| Windows 11, a current release build | All tests |
| Windows 11, a second release build | Timestomping and program execution, to see if results differ between builds |

Each is reset to the same snapshot before a run. Timing in a virtual machine can
differ from that on a physical computer, so the report says that the timing
results are from virtual machines.

Edition, build, time zone, file system, audit policy and antivirus are recorded
for each. At least one machine has a time zone with daylight saving time.

**Collection:** for each run, the report says how the evidence was collected:
from the running system, after a shutdown, or from the virtual disk. This
matters for registry hives, whose newest entries can still be in the `.LOG1` and
`.LOG2` files. Corrobora does not read those.

**Public data:** disk images with documented contents, such as those from NIST's
CFReDS. For each, the report names the source, the licence or terms, the
SHA-256 and where the documented answers come from. An image without documented
answers can be used to compare tools, but not to measure missed findings.

## 5. Tests

### A. Parsers: are the values right?

Each parser is compared with a tool that does not share its parsing library.

| ID | What is compared | Corrobora reads it with | Compared with |
|---|---|---|---|
| A1 | `$MFT`: record number, in use or not, the preferred name, its 4 times and the 4 `$STANDARD_INFORMATION` times, zero fractions | Its own parser | MFTECmd |
| A2 | Prefetch: program name, run count, every run time | libscca | PECmd. Not plaso, which uses libscca too |
| A3 | Security 4688 and Sysmon 1: record number, time, program path | python-evtx | EvtxECmd |
| A4 | BAM/DAM and UserAssist: program, time, run count | python-registry | RECmd, or libregf with a separate decoder |
| A5 | The ZIP entries' names and MS-DOS times | Python's `zipfile` | 7-Zip's listing for the names, and the raw bytes for the times. 7-Zip can show a more exact time from another field |
| A6 | Files taken out of a disk image: SHA-256 | pytsk3 | The same files copied out by another tool that does not use The Sleuth Kit |
| A7 | The SHA-256 that Corrobora reports for each file read | Python's `hashlib` | Another hashing tool |
| A8 | The times, names and counts in the text and JSON output | | The values checked in A1 to A5 |
| A9 | Which files are read, with renamed, archived and extra files in the case | File names, and signatures for some types | The list of files put into the case |

Every record is compared, not a sample. The commands don't print every
value, so Corrobora's values are read through its Python parsers. Records that
only one of the tools lists are counted too. Each difference is explained by
looking at the raw bytes, since the other tool can be wrong.

**Pass:** no difference caused by an error in Corrobora. Differences in
precision or in what a tool chooses to show are allowed if the report lists
them. A4 is run with and without the transaction logs; entries that are only in
those logs are counted as a known limitation. For A9, every file that was left
out has to be listed or counted in the output.

### B. `mft_si_older_than_fn`: are older creation times reported correctly?

Two questions are kept apart:

- **B1. Is the statement true?** The finding says that one recorded time is
  older than another. The rule behind it needs more than 1 second. This has a
  right answer for every record, taken from the values checked in A1.
- **B2. How often does it point to a changed time?** This depends on what was
  done to the files. It is measured per action and never given as one accuracy
  figure, since that would depend on how many files of each kind were tested.

**Actions for B2.** Each is done on every test machine with at least 20 files,
in 3 separate runs. For each action the report gives the number of files with a
high, medium, informational or no finding.

| Group | Actions |
|---|---|
| Ordinary | Create, edit, rename, move on the same volume, also for files with many hard links or very long attribute lists |
| Ordinary | Copy and move from NTFS, FAT32 and exFAT with Explorer, `Copy-Item`, `Move-Item`, `xcopy` and robocopy |
| Ordinary | Extract a ZIP with Explorer, `Expand-Archive`, `tar.exe` and 7-Zip. Files dated in summer and in winter are each extracted with the clock in summer and in winter time |
| Ordinary | Install a program with an installer, sync a folder with a cloud client |
| Ordinary | Restore single files and whole folders from a backup, to the same computer and to another one, as after a laptop is replaced: with File History, with robocopy to an external drive and back, and with at least one other backup program. The report names each program, its version and its settings |
| Changed on purpose | Set an older creation time with zero fractions, and with a realistic fraction |
| Changed on purpose | Set an older time, then rename or move the file on the same volume |
| Changed on purpose | Set a creation time less than 1 second older, 2 seconds older, or newer |
| Changed on purpose | Set only the modification or access time |
| Changed on purpose | Set an older time equal to one stored in a ZIP in the case, for a file of the same name |

Some of these are expected to be missed, or explained by a ZIP that has nothing
to do with it. They are included because an examiner needs to know that.

The scripts for these tests, and for A1, are described in
[validation-timestomping.md](validation-timestomping.md), with the actions they
don't cover yet.

**Pass for B1:** every reported record meets the rule. Every record with a
creation time more than 1 second older is reported, with the severity that the
README describes, and none with a smaller difference is. For
records with only another older time, which are summarized, the count is right.
Records whose times are spread over several `$MFT` records are not compared
today; they are counted as a known limitation.

**Pass for B2:** there is no pass mark for the counts. The result is the table
itself. Two conditions apply: the README must agree with the table, and an ordinary
action that gives a high finding has to be named in the finding's text, or the
rule has to change.

### C. Program execution: do agreeing sources belong to one run?

Runs are started by a script that logs each process's start and exit time, path
and user. Runs from Explorer are started by hand or by input automation, with
the same log.

Corrobora gives one result per program, not per run, and some sources keep only
the latest runs. So each run that is counted uses its own program name, or the
evidence is collected and the machine reset after it.

**C1. How far apart are the times?** For each source, the difference between its
time and the logged start (or exit, for BAM) is measured, for at least 100 runs
per machine. The report gives the smallest, median, 95th and 99th percentile
and largest difference. UserAssist's meaning is settled first, with
[userassist-measurement.md](userassist-measurement.md).

**C2. Are the results right?** The correlation windows to be tested are chosen
from C1 on **one** machine, at most three of them, written down, and then tested
on the **others**. All windows tested are reported. Cases:

| Case | What the result should say |
|---|---|
| One run, every source on | Sources agree, and the times belong to that run |
| Two runs of one program, inside and outside the window | The times that agree belong to one run |
| Two programs with the same name in different folders, close together | Agreement is expected, as only names are compared. The report has to say so |
| The same program run by two users | As above |
| A program still running when the data is collected | No exit time is claimed for that run |
| Auditing off, or the log rolled over | Missing events are not called a sign of deletion |
| Prefetch off, or its file deleted | As above |
| A program that was present but never run | No agreement |
| A renamed program | The name that was run is reported |
| A program with a name longer than 29 characters | Prefetch cuts the name off, so it does not match. The report has to say so |
| A later run whose start was not recorded, but whose exit is in BAM | The exit must not be joined to an earlier run. **Corrobora does join it today**, since the window does not limit exit times |

For each window the report gives two error rates:

- **Wrong agreement:** *Corroborated* or *Partially Corroborated*, but the
  agreeing records come from different runs. Given separately for start times
  and for BAM exit times.
- **Missed agreement:** at least two sources recorded the run, but the result is
  *Needs Review*.

**Pass:** no wrong agreement except in the cases marked above as expected, and
missed agreement in at most 5% of the runs on each machine that was not used to
choose the windows, for at least one window. The 5% applies to the measured
rate, and its confidence interval is reported with it. If no window passes, none
is recommended.

### D. Does it fail safely?

| ID | Test | Pass |
|---|---|---|
| D1 | Hash every input before and after every run in A to C | No input changes |
| D2 | Run every case twice with the same command, and once on another operating system | The output of the two runs is identical, apart from the date and time at the start of log lines. On the other system, so is the JSON output of `corrobora-case` and `corrobora-corroborate` with `--relative-paths`, for undamaged cases without data streams |
| D3 | Cut files short, overwrite parts of them, or remove read permission | Every affected file is listed as unread or incomplete, and the exit code is not 0 |
| D4 | Watch network activity during the runs | Corrobora makes no connection |
| D5 | Put the output or the log inside the case folder, or over the evidence file | Refused before anything is written |

Some damage can't be noticed, such as a changed value in a file with no checksum,
or an `$MFT` record overwritten with zeros. The README names the limits known so
far. The kinds of damage used in D3, and which of them have to be noticed, are
listed before the test. The report names each kind that was not noticed.

**Known before testing:** Corrobora 0.7.0 fails D3. It can report an event log
that is cut off or partly overwritten, or an `$MFT` record with a damaged
attribute length, as fully read, with exit code 0. This was changed in 0.7.1.
That change has been checked with synthetic files made during development, which
don't count for D3, and not with logs freshly copied from a running system.

## 6. Reading the numbers

- Rates are given as counts ("0 of 300"), with a 95% confidence interval.
- No errors does not mean an error rate of zero. With none in 300 independent
  runs, the 95% interval still reaches about 1.2%.
- Files handled in one operation are not independent. For B2 the 3 runs per
  machine count, not the number of files. For 9 independent runs that all
  agree, the interval would reach about 34%, and runs on only three machines are
  not fully independent. So B2 shows what happened in these runs, not a general
  rate.
- Results hold for the systems and actions tested. They don't show how often
  something happens in real cases.

## 7. Independent repetition

Everything above can be run by the project itself, which is not independent.
Before a validation report is called final:

- Volunteers are found with an open call on GitHub, once the instructions and
  scripts can be followed without help.
- At least two examiners who did not work on Corrobora repeat tests B and C on
  their own machines, from the published instructions alone.
- Their results are published as they are, also if they differ, with their names
  only if they agree.
- Differences are explained, or listed as open.

## 8. The report

One report per validated version, in `docs/validation/`, with:

- The version, commit, dependencies and Python version.
- The systems, data and hashes, and the exact commands.
- Every result with its counts, every failure and every change to the plan.
- Who ran which tests, and any interest they have in the project.
- What was not tested.

Test scripts and synthetic data are published with it, so that others can repeat
the tests.

Until the report is final, the README keeps saying "Not validated for
evidentiary use". Afterwards it may only name the version, the functions and the
systems that passed, with a link to the report.

## 9. After a change

| Change | Run again |
|---|---|
| A parser, or the library it uses | Its test in A, and the tests that use its values |
| The timestomping rule or the ZIP match | B |
| The program-execution logic | C |
| Reading files or images, or writing output | A6 and D |
| A new Windows feature release | A1 to A4, B and C on that release |
| Only documentation, or the GUI | None of these |

The report says which version each result is from. A version with changes that
were not tested again is not covered by it.

## 10. Order of work

1. Agree on this plan, with the open decisions below settled, and fix the
   problems that are already known.
2. Write the scripts that make the test data and compare the output.
3. A and D, on public images and test machines.
4. The open measurements of issue 81, as development data. Then B, with new
   data.
5. C1, then C2.
6. Independent repetition.
7. The report.

If A finds an error, B and C wait until it is fixed.

## 11. Open decisions

- [x] Is the intended use in section 1 right? Yes, agreed by the maintainer.
- [x] Is 5% missed agreement acceptable in C2? Yes. This is the maintainer's
      choice, not a figure from a standard.
- [x] Which test machines? Three virtual machines, as in section 4.
- [x] How are independent examiners found? With an open call.
- [x] Which released version is tested? 0.7.1, or a later one if a known problem,
      such as the BAM exit below, is fixed before testing starts. 0.7.0 is ruled
      out (see D3).
- [ ] How many runs per case and machine in C2? Proposed: at least 100 for each
      machine. With 5 misses in 100, the 95% interval reaches about 11%.
- [ ] Is the join of a BAM exit to an earlier run fixed, or accepted as a known
      limitation?
- [ ] Are 20 files, 3 runs and 100 timed runs enough? To be settled when the
      scripts show how long a run takes, before the first test that counts.
- [ ] Which two Windows 11 builds, and which public images?
- [ ] New tests use public test images only (see [CONTRIBUTING.md](../CONTRIBUTING.md#test-data)).
      Sections 4 and 5 still plan test machines with invented files, because public
      images rarely document every action. Are the machines kept as an exception, or is
      the plan cut to what public images can show?
