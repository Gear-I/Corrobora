# Testing the 4719 audit-policy coverage

The `prefetch_execution_without_evtx` rule only flags a Prefetch run with
no matching process-creation event (Security 4688) if the run falls in a
period when process creation was being logged. It works out those periods
in one of two ways:

- **From Security Event ID 4719** ("System audit policy was changed") for
  the Process Creation subcategory, when the loaded logs hold any 4719
  that adds or removes Success auditing. Auditing counts as on from each
  addition to the next removal.
- **Otherwise, from the first to the last process-creation event** in the
  loaded logs. A case can lack 4719 for several reasons: the events
  rolled out of the log, the collection left them out, or (as the rule
  assumes) Audit Policy Change auditing was off. Whether Windows still
  logs 4719 with that subcategory off has not been confirmed; case B
  records what your machine does.

Runs outside those periods are reported together in one `INFO` finding,
which says which method set the periods. This page describes how to check
both methods on a real machine.

## Test record

| | |
|---|---|
| Windows edition and build | *(fill in: `cmd /c ver`)* |
| Corrobora version or commit | *(fill in)* |
| Date | *(fill in)* |
| 4719 events logged with Audit Policy Change off (case B step 6) | *(fill in)* |
| Result | *(fill in: matches / differs, with notes)* |

The 4719 handling was first tested on Windows 11, build 26300. This
procedure, as written, has not yet been run end to end; fill in the
table when you run it.

## Before you start

- Use a test machine or a VM, not a machine under investigation. The test
  changes the system audit policy and reads the Security log.
- Run every command in an **elevated** PowerShell window.
- Prefetch must be enabled (the default on Windows client editions).
- Keep the collected files outside any repository, for example under
  `C:\ufade-test\4719`. They come from your machine: don't commit them or
  attach them to an issue.
- If the machine is domain-joined, Group Policy may overwrite audit policy
  changes. Use a machine that isn't.

The commands use subcategory GUIDs rather than names, so they work in any
Windows display language:

| Subcategory | GUID |
|---|---|
| Process Creation (logs 4688) | `{0CCE922B-69AE-11D9-BED3-505054503030}` |
| Audit Policy Change (logs 4719) | `{0CCE922F-69AE-11D9-BED3-505054503030}` |

Save the current audit policy so you can restore it at the end:

```powershell
New-Item -ItemType Directory -Force C:\ufade-test\4719
auditpol /backup /file:C:\ufade-test\4719\auditpol-before.csv
```

The test programs are `hostname.exe`, `whoami.exe` and `tasklist.exe`.
Each run is started from PowerShell, so Prefetch records it.

## Case A: 4719 present

**1. Turn on Audit Policy Change auditing, and make sure Process Creation
auditing is off. Note the start time.**

```powershell
auditpol /set /subcategory:"{0CCE922F-69AE-11D9-BED3-505054503030}" /success:enable
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:disable
$since = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
```

**2. Run a program while auditing is off, then wait.**

```powershell
hostname.exe
Start-Sleep -Seconds 120
```

**3. Turn Process Creation auditing on, run a program, wait, and turn it
off again.** Note the two times printed: they should match the 4719
events.

```powershell
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
(Get-Date).ToUniversalTime().ToString("o")
whoami.exe
Start-Sleep -Seconds 120
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:disable
(Get-Date).ToUniversalTime().ToString("o")
```

**4. Run a program after auditing is off, then wait for Prefetch to be
written.**

```powershell
tasklist.exe
Start-Sleep -Seconds 30
```

**5. Collect the Security events since the start time, and the three
Prefetch files.** Exporting only events since `$since` keeps earlier
4719 events and your machine's history out of the test.

```powershell
$case = "C:\ufade-test\4719\case-a"
New-Item -ItemType Directory -Force $case
wevtutil epl Security "$case\Security.evtx" "/q:*[System[TimeCreated[@SystemTime>='$since']]]" /ow:true
Copy-Item C:\Windows\Prefetch\HOSTNAME.EXE-*.pf, C:\Windows\Prefetch\WHOAMI.EXE-*.pf, C:\Windows\Prefetch\TASKLIST.EXE-*.pf $case
```

**6. Analyze, and show this rule's findings.**

```powershell
corrobora-case $case --analyze --format json --relative-paths --output "$case-findings.json" --force
(Get-Content "$case-findings.json" | ConvertFrom-Json).findings |
    Where-Object rule -eq prefetch_execution_without_evtx |
    Format-List severity, description, evidence
```

**Expected:**

- **No `medium` finding.** The `whoami.exe` run has a 4688 event within
  the rule's 5-minute window.
- **One `info` finding**, whose description says the periods were set
  "from Security Event ID 4719 (system audit policy changes) for the
  Process Creation subcategory". Its evidence starts with:
  - `Covered periods set from: Security Event ID 4719`
  - `Covered period: <on> to <off>`, where `<on>` and `<off>` are the two
    times printed in step 3 (to within a second).
- **Its count** ("N Prefetch-recorded execution(s)") covers the
  `hostname.exe` and `tasklist.exe` runs, plus any earlier runs of the
  three programs that Prefetch still holds (it keeps up to eight per
  program), all of which fall outside the covered period. Only the
  `whoami.exe` run from step 3 is matched and left out.

## Case B: no 4719 (the fallback)

Case B tests the fallback by leaving 4719 out of the export, so it does
not depend on whether Windows logs 4719. It also records whether it does
with Audit Policy Change auditing off.

**1. Wait at least six minutes after case A.** Otherwise the 4688 for
case B's `whoami.exe` run can fall within the rule's 5-minute window of
case A's `whoami.exe` run and match it too, which changes the count
below.

**2. Turn off Audit Policy Change auditing, then note the start time.**

```powershell
auditpol /set /subcategory:"{0CCE922F-69AE-11D9-BED3-505054503030}" /success:disable
Start-Sleep -Seconds 5
$since = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
```

**3-5. Repeat steps 2 to 4 of case A** (`hostname.exe`; auditing on,
`whoami.exe`, auditing off; `tasklist.exe`).

**6. Record whether Windows logged 4719 anyway**, with Audit Policy
Change auditing off:

```powershell
$case = "C:\ufade-test\4719\case-b"
New-Item -ItemType Directory -Force $case
wevtutil epl Security "$case\..\case-b-all.evtx" "/q:*[System[TimeCreated[@SystemTime>='$since']]]" /ow:true
(Get-WinEvent -Path "$case\..\case-b-all.evtx" -FilterXPath "*[System[EventID=4719]]" -ErrorAction SilentlyContinue).Count
```

Note the number in the test record. It doesn't affect the rest of
case B. The full export is kept outside the case folder.

**7. Collect the events without 4719, and the three Prefetch files.**

```powershell
wevtutil epl Security "$case\Security.evtx" "/q:*[System[TimeCreated[@SystemTime>='$since'] and EventID!=4719]]" /ow:true
Copy-Item C:\Windows\Prefetch\HOSTNAME.EXE-*.pf, C:\Windows\Prefetch\WHOAMI.EXE-*.pf, C:\Windows\Prefetch\TASKLIST.EXE-*.pf $case
```

**8. Analyze** with the same commands as case A step 6.

**Expected:**

- **No `medium` finding**, as in case A.
- **One `info` finding**, whose description says the period was set "from
  the first and last loaded process-creation event, as no Security Event
  ID 4719 audit policy change for Process Creation was found". Its
  evidence starts with:
  - `Covered period set from: first and last process-creation event`
  - `Covered period: <first 4688> to <last 4688>`. While auditing is on,
    Windows logs 4688 for background processes too, so these times are
    the first and last 4688 between the two `auditpol` commands, close
    to (but not exactly) the times printed in step 3 of case A, as
    repeated here.
- **Its count** covers every run time in the three Prefetch files except
  the `whoami.exe` run from this case. Each program gained one run, so
  the count is three higher than in case A, as long as no program has
  reached Prefetch's eight-run limit (a program at the limit loses its
  oldest run as it gains the new one). Case A's runs, including its
  `whoami.exe` run, now count as earlier runs, since case A's 4688
  events are not in this export.

## Optional case C: no process-creation events at all

Repeat case B without turning Process Creation auditing on.
The exported log then has no 4688, and the rule gives one `info` finding
that the Prefetch executions "could not be checked against EVTX: the
loaded event logs contain no process-creation events". If the exported
log holds no events at all, the rule gives no finding, since there is
nothing to check against.

## Restore the audit policy

```powershell
auditpol /restore /file:C:\ufade-test\4719\auditpol-before.csv
```

Delete `C:\ufade-test\4719` when you no longer need it.

## Reporting the result

Fill in the test record above. If a finding differs from what is expected
here, open an issue with the `info` finding's description and evidence
lines and the times you noted. With `--relative-paths`, they contain file
names and times, not your folder paths. Don't attach the collected files,
which come from your machine's logs.
