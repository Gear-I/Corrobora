# Measuring UserAssist's last-run time

Corrobora compares UserAssist's last-run time with other launch times
(Prefetch run times, Security 4688). That is how UserAssist is commonly
described, but unlike Prefetch, 4688 and BAM it has not been measured
against a real process start (see `TimestampSemantics.USERASSIST_LAST_RUN`
in `src/corrobora/models/evidence.py`). This procedure measures it on one
machine, the same way the other sources were measured.

It answers three questions:

1. How far is the last-run time from the real process start?
2. Is it written at launch, or later (on focus or on exit)?
3. Is a program started from a command line left out, as expected?

Use a test machine or your own account, not evidence. Keep the collected
hive outside any repository (for example under `C:\ufade-test`).

## 1. Choose a program

Pick a small program you haven't run recently that is started through
Explorer, for example `C:\Windows\System32\charmap.exe` (Character Map).
Close it if it is open.

## 2. Run it three times from Explorer, recording the times

Start it by double-clicking it in File Explorer (or from the Start menu),
then, in PowerShell, record its start time in UTC:

```powershell
(Get-Process charmap).StartTime.ToUniversalTime().ToString("o")
```

Leave it open for about 60 seconds, close it, and record the exit time:

```powershell
(Get-Date).ToUniversalTime().ToString("o")
```

Wait a couple of minutes and repeat, for three runs in all.

## 3. Collect the hive while a fourth run is still open

Start the program a fourth time from Explorer, record its start time as
above, and leave it open. In an elevated PowerShell, save your hive under
the name Corrobora recognises:

```powershell
New-Item -ItemType Directory -Force C:\ufade-test\userassist\Users\me
reg save HKCU C:\ufade-test\userassist\Users\me\NTUSER.DAT
```

Then close the program.

## 4. Run it once from a command line

```powershell
cmd /c C:\Windows\System32\charmap.exe
```

(Not `Start-Process`, which launches through the shell and so may not be
a fair test.)

Record the start time, close it, and save the hive again to a second
folder (`C:\ufade-test\userassist-cmd\Users\me\NTUSER.DAT`).

## 5. Read the hives with Corrobora

```powershell
corrobora-corroborate C:\ufade-test\userassist --window 30 --relative-paths --subject charmap.exe --list-evidence
corrobora-corroborate C:\ufade-test\userassist-cmd --window 30 --relative-paths --subject charmap.exe --list-evidence
```

## 6. What to compare

| Question | Compare |
|---|---|
| Offset from start | The first hive's UserAssist time with the fourth run's recorded start |
| Written at launch? | Whether the first hive (saved while the fourth run was open) already shows the fourth run. If it shows the third run, the time is written later, for example on exit |
| Run count | The run count should have gone up by four across the Explorer runs |
| Command line left out | The second hive's UserAssist time and run count should be the same as the first's |

Also note the Windows version and build (`winver`).

## Sharing the result

The output with `--relative-paths` contains the program's path, times and
run count, and no user name. Share only those lines and your recorded
times, never the hive itself, which holds your whole user profile's
registry. The result belongs in the `USERASSIST_LAST_RUN` description and
the README's "What has and hasn't been tested", along with the machine it
was measured on.
