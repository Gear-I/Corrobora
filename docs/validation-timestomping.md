# Validation tests A1 and B: `$MFT` values and older creation times

How to run tests A1 and B of the [validation plan](validation-plan.md) with the
scripts in [`scripts/validation`](../scripts/validation).

**Status: draft. No test that counts has been run.** The plan has open
decisions that have to be settled first.

| Script | What it does |
|---|---|
| `make_timestomp_data.ps1` | Makes a small NTFS disk image in Windows, does each action on new synthetic files, and writes down what it did. It doesn't use Corrobora |
| `compare_timestomping.py` | Runs Corrobora on the image. Compares its values with MFTECmd's, and its findings with what MFTECmd's times should lead to |

## What you need

- A virtual machine with Windows 10 or 11 that can be reset, with invented
  accounts and no real data. Take a snapshot first.
- About 1 GB of free space for each run, and four free drive letters between P
  and Y.
- [7-Zip](https://www.7-zip.org/) in its default folder. Without it, two actions
  are skipped, which is reported.
- For the comparison, on any computer: the Corrobora version to be tested, with
  its `images` extra, and
  [MFTECmd](https://ericzimmerman.github.io/). Write down the version and
  SHA-256 of `MFTECmd.exe`.

## 1. Make the data

In the virtual machine, open PowerShell **as administrator** in the folder with
the script:

```powershell
powershell -ExecutionPolicy Bypass -File make_timestomp_data.ps1 -OutputFolder C:\corrobora-test\run-1
```

Don't use the computer until it is done, as it also works with Explorer. It
starts those actions through Windows' `Shell.Application`, not with the mouse.
The folder must not exist yet. Afterwards it holds:

| File | Content |
|---|---|
| `test.dd` | The evidence: a raw disk image with one NTFS volume |
| `actions.json` | Each action with its files, their `$MFT` record numbers and their creation, modification and access times, the times that the script set in the ZIPs, the Windows build and time zone, and the SHA-256 of `test.dd` |
| `sources.vhdx` | The volumes that files were copied from. Not evidence, and not needed later |

The script writes the time zone of the machine to a small SYSTEM hive in the
image, since Corrobora needs it to compare ZIP times. For this it loads the
hive for a moment as `HKLM\CorroboraValidation`.

It exits with 1 if an action failed or was skipped. `actions.json` gives the
reason, but no files for that action. If the script itself stops, there is no
`actions.json`. Keep those runs: they belong in the report too.

**Summer and winter time:** the ZIP actions have files dated in January and in
July. For the plan they are also extracted with the clock in summer and in
winter time. The script doesn't change the clock. Set the date of the machine
yourself, and run the script again with a new folder.

## 2. Compare

Copy the run's folder to the computer with Corrobora, and make a separate folder
for the results. `compare_timestomping.py` refuses to write into the run's
folder.

```powershell
python scripts/validation/compare_timestomping.py extract run-1\actions.json --mft results-1\MFT
```

```powershell
MFTECmd.exe -f results-1\MFT --at --csv results-1 --csvf mftecmd.csv
```

```powershell
python scripts/validation/compare_timestomping.py compare run-1\actions.json --mft results-1\MFT --mftecmd results-1\mftecmd.csv --output results-1\result.json
```

`--at` is needed: without it, [MFTECmd](https://github.com/EricZimmerman/MFTECmd)
leaves out `$FILE_NAME` times that equal the other ones.

The last command prints a summary and writes everything to `result.json`:

- **`a1_values`** compares each record's name, state, eight times and zero
  fractions. Corrobora cuts times off to a microsecond, so a difference of up
  to 1 microsecond is allowed. If a record has several names, only the name that
  Corrobora shows is compared.
- **`b1_findings`** works out from MFTECmd's times, and the ZIP times in
  `actions.json`, what should be reported for each record that is compared, and
  checks the severity that Corrobora gave. Records with only another older time
  are checked by their total.
- **`b2_actions`** counts the files of each action with a high, medium,
  informational or no finding, or that were not compared.
- **`ordinary_actions_with_a_high_finding`** lists the actions to look up in the
  finding's text and the README. That check is made by a person.
- **`problems`** lists failed or skipped actions, files that were not found, and
  `$MFT` records that Corrobora could not read. For other unread files it gives
  Corrobora's exit code, and `source_files` has the details.

It exits with 0 if there are no differences or problems, 3 if there are, and 1
if the comparison could not be made. Records that were not compared are counted,
but don't change the exit code. Each difference has to be explained from
the raw bytes, as MFTECmd can be wrong too.

## Known limits

- Records whose attributes are spread over several `$MFT` records are counted,
  but this script does not compare them. Corrobora reads each record on its own,
  so its values for them can be incomplete. The count includes the records that a
  file continues in. A finding for such a record is listed as a difference, to be
  checked by hand.
- `extract` uses Corrobora's own way of reading the image. Test A6 is meant to
  check that.
- The ZIP times that are expected come from `actions.json`. They are not checked
  against the ZIPs in the image. Test A5 is meant to check how Corrobora reads
  ZIP times.
- The ZIPs stay in the image, so files extracted with Explorer are expected to
  get an informational finding here. Without the ZIP it would be a high one.
- These actions of the plan have no script yet: installing a program, syncing
  with a cloud client, File History, another backup program, a backup on an
  external drive (the script uses a second virtual disk), and restoring to
  another computer.
- In a trial with 3 files per action on one Windows 11 computer (build 26300),
  all 46 actions finished without an error, in about a minute and a half. 233
  records were compared with no differences, and 164 were not compared. It used
  The Sleuth Kit in place of MFTECmd, so the comparison has not been tried with
  MFTECmd's own output. How long a run with 20 files
  takes is not known yet.
