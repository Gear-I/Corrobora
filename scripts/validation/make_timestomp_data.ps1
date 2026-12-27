# Makes the test data for test B of docs/validation-plan.md: which file
# operations leave an older $STANDARD_INFORMATION creation time on NTFS.
#
# Run it in a test machine that can be reset, never on one with real data:
#   powershell -ExecutionPolicy Bypass -File make_timestomp_data.ps1 -OutputFolder C:\corrobora-test\run-1
#
# It makes two virtual disks in OutputFolder, which must not exist yet:
#   test.dd       one NTFS volume, where every action ends. This is the evidence.
#   sources.vhdx  NTFS, FAT32 and exFAT volumes that files are copied from.
# and actions.json: what was done to which file, written without using Corrobora,
# with the SHA-256 of test.dd. Every file that the actions use is synthetic. A
# small SYSTEM hive in test.dd holds this computer's time zone.
#
# It writes its files to OutputFolder. It attaches the two disks, loads the hive
# for a moment as HKLM\CorroboraValidation, and undoes both at the end. Windows
# keeps its own traces of this. It does not change the clock or the time zone. To
# test ZIPs in summer and in winter time, set the clock yourself and run it again.
#
# Exits with 1 if an action failed or was skipped. Those are in actions.json too.
# If the script itself stops, there is no actions.json.
#Requires -RunAsAdministrator
#Requires -Version 5.1
param(
    [Parameter(Mandatory = $true)][string]$OutputFolder,
    [ValidateRange(1, 90)][int]$FilesPerAction = 20
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

# Not [IO.Path]::GetFullPath, which ignores cd in PowerShell.
$OutputFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFolder)
if (Test-Path -LiteralPath $OutputFolder) { throw "Already exists, choose a new folder: $OutputFolder" }
$testDisk = Join-Path $OutputFolder 'test.vhd'
$testImage = Join-Path $OutputFolder 'test.dd'
$sourceDisk = Join-Path $OutputFolder 'sources.vhdx'
$hiveKey = 'HKLM\CorroboraValidation'
$sevenZip = Join-Path $env:ProgramFiles '7-Zip\7z.exe'

$used = (Get-PSDrive -PSProvider FileSystem).Name
$free = @('P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y' | Where-Object { $_ -notin $used })
if ($free.Count -lt 4) { throw 'Need four free drive letters between P and Y.' }
$letters = [ordered]@{ CORRTEST = $free[0]; SRCNTFS = $free[1]; SRCFAT32 = $free[2]; SRCEXFAT = $free[3] }
$test = "$($letters.CORRTEST):\"

# --- Helpers -----------------------------------------------------------------

function Invoke-DiskpartScript([string[]]$Lines) {
    $file = New-TemporaryFile
    try {
        Set-Content -LiteralPath $file.FullName -Value $Lines -Encoding ascii
        diskpart /s $file.FullName | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "diskpart failed with exit code $LASTEXITCODE" }
    } finally { Remove-Item -LiteralPath $file.FullName }
}

function Invoke-Native([scriptblock]$Command, [int]$MaxExitCode = 0) {
    & $Command | Out-Host
    if ($LASTEXITCODE -gt $MaxExitCode) { throw "Exit code $LASTEXITCODE" }
}

# The same on every computer, whatever its regional settings.
function Format-Time([datetime]$Value, [string]$Format) { $Value.ToString($Format, [Globalization.CultureInfo]::InvariantCulture) }

function Format-Utc([datetime]$Value) { Format-Time $Value.ToUniversalTime() 'yyyy-MM-ddTHH:mm:ss.fffffffZ' }

function New-Folder([string]$Path) { New-Item -ItemType Directory -Force -Path $Path | Out-Null }

function New-SyntheticFile([string]$Folder, [string[]]$Names) {
    New-Folder $Folder
    foreach ($name in $Names) {
        Set-Content -LiteralPath (Join-Path $Folder $name) -Encoding ascii -Value "Synthetic Corrobora test file: $name"
    }
}

# Each file's stored time is local time, two seconds after the file before it.
function New-TestZip([string]$Path, [string[]]$Names, [datetime]$FirstTime) {
    New-Folder (Split-Path $Path)
    $archive = [IO.Compression.ZipFile]::Open($Path, 'Create')
    try {
        for ($i = 0; $i -lt $Names.Count; $i++) {
            $entry = $archive.CreateEntry($Names[$i])
            $entry.LastWriteTime = [DateTimeOffset]::new($FirstTime.AddSeconds(2 * $i))
            $writer = [IO.StreamWriter]::new($entry.Open())
            try { $writer.WriteLine("Synthetic Corrobora test file: $($Names[$i])") } finally { $writer.Dispose() }
        }
    } finally { $archive.Dispose() }
    for ($i = 0; $i -lt $Names.Count; $i++) {
        $script:zipEntries += [ordered]@{
            zip = $Path.Substring($test.Length); name = $Names[$i]
            stored_time = Format-Time $FirstTime.AddSeconds(2 * $i) 'yyyy-MM-ddTHH:mm:ss'
        }
    }
}

# Explorer works in the background, so wait until every file is there and
# closed, and the originals are gone (for moves).
function Wait-ForFiles([string]$Folder, [string[]]$Names, [string]$GoneFrom) {
    $deadline = (Get-Date).AddSeconds(120)
    foreach ($name in $Names) {
        $path = Join-Path $Folder $name
        while ($true) {
            $moved = -not $GoneFrom -or -not (Test-Path -LiteralPath (Join-Path $GoneFrom $name))
            if ($moved -and (Test-Path -LiteralPath $path)) {
                try { [IO.File]::Open($path, 'Open', 'Read', 'None').Close(); break } catch { }
            }
            if ((Get-Date) -gt $deadline) { throw "Timed out waiting for $path" }
            Start-Sleep -Milliseconds 100
        }
    }
}

# The file's record number in the $MFT: the low 48 bits of its file ID.
function Get-RecordNumber([string]$Path) {
    $text = (fsutil file queryFileID $Path) -join ' '
    if ($LASTEXITCODE -ne 0 -or $text -notmatch '0x([0-9a-fA-F]{12,})') { throw "No file ID for ${Path}: $text" }
    [Convert]::ToInt64($Matches[1].Substring($Matches[1].Length - 12), 16)
}

function Get-FileFacts([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    [ordered]@{
        path = $Path.Substring($test.Length); record_number = Get-RecordNumber $Path
        creation_time = Format-Utc $item.CreationTimeUtc
        modification_time = Format-Utc $item.LastWriteTimeUtc
        access_time = Format-Utc $item.LastAccessTimeUtc
    }
}

# A small SYSTEM hive with this computer's time zone, which Corrobora needs to
# compare ZIP times.
function New-TimeZoneHive([string]$Path, [hashtable]$Zone) {
    New-Folder (Split-Path $Path)
    Invoke-Native { reg.exe load $hiveKey $Path }
    try {
        Invoke-Native { reg.exe add "$hiveKey\Select" /v Current /t REG_DWORD /d 1 /f }
        foreach ($name in 'Bias', 'StandardBias', 'DaylightBias') {
            $data = '0x{0:x8}' -f $Zone[$name]
            Invoke-Native { reg.exe add "$hiveKey\ControlSet001\Control\TimeZoneInformation" /v $name /t REG_DWORD /d $data /f }
        }
    } finally { Invoke-Native { reg.exe unload $hiveKey } }
}

# --- Actions -----------------------------------------------------------------
# In each action, $dir is its folder on the test volume, $names its files, $src
# the folder on another volume and $zip its ZIP, if it has them. Prepare runs for
# all actions first, then there is a pause, and then Do runs for each.

$shell = New-Object -ComObject Shell.Application
$shellFlags = 0x10 -bor 0x4 -bor 0x400   # No confirmation, progress or error windows.
$wholeSecond = [datetime]::new(2020, 1, 1, 10, 0, 0, [DateTimeKind]::Utc)
$winter = [datetime]::new(2025, 1, 15, 12, 0, 0)
$summer = [datetime]::new(2025, 7, 15, 12, 0, 0)
$zoneKey = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation'
# Minutes to add to local time to get UTC. Below zero, PowerShell can show them as a large number.
$zone = @{}
foreach ($name in 'Bias', 'StandardBias', 'DaylightBias') {
    $minutes = [long]$zoneKey.$name
    $zone[$name] = [int]$(if ($minutes -gt [int]::MaxValue) { $minutes - 4294967296 } else { $minutes })
}

$actions = [Collections.Generic.List[object]]::new()
function Add-Action([string]$Name, [string]$Group, [string]$What, [scriptblock]$Do, [scriptblock]$Prepare, [string]$From) {
    $actions.Add([pscustomobject]@{ Name = $Name; Group = $Group; What = $What; Do = $Do; Prepare = $Prepare; From = $From })
}
$makeHere = { New-SyntheticFile $dir $names }

Add-Action create ordinary 'Created on the volume' $makeHere
Add-Action edit ordinary 'Created, and text added later' {
    foreach ($name in $names) { Add-Content -LiteralPath (Join-Path $dir $name) -Value 'More text' } } $makeHere
Add-Action rename ordinary 'Created, and renamed later' {
    foreach ($name in $names) { Rename-Item -LiteralPath (Join-Path $dir "old_$name") -NewName $name }
} { New-SyntheticFile $dir ($names | ForEach-Object { "old_$_" }) }
Add-Action move_same_volume ordinary 'Created, and moved later to another folder of the volume' {
    foreach ($name in $names) { Move-Item -LiteralPath (Join-Path "$dir-old" $name) -Destination $dir }
} { New-SyntheticFile "$dir-old" $names }
Add-Action many_hard_links ordinary 'Created, and given 60 more hard links with long names' {
    foreach ($name in $names) {
        foreach ($i in 1..60) {
            $link = '{0}_{1:d3}_{2}.txt' -f [IO.Path]::GetFileNameWithoutExtension($name), $i, ('x' * 80)
            New-Item -ItemType HardLink -Path (Join-Path $dir $link) -Value (Join-Path $dir $name) | Out-Null
        }
    } } $makeHere

$copyTools = @(
    @('explorer_copy', 'Explorer copy', {
        $shell.Namespace($dir).CopyHere($shell.Namespace($src).Items(), $shellFlags); Wait-ForFiles $dir $names }),
    @('explorer_move', 'Explorer move', {
        $shell.Namespace($dir).MoveHere($shell.Namespace($src).Items(), $shellFlags); Wait-ForFiles $dir $names $src }),
    @('copy_item', 'Copy-Item', { foreach ($name in $names) { Copy-Item -LiteralPath (Join-Path $src $name) -Destination $dir } }),
    @('move_item', 'Move-Item', { foreach ($name in $names) { Move-Item -LiteralPath (Join-Path $src $name) -Destination $dir } }),
    @('xcopy', 'xcopy', { Invoke-Native { xcopy.exe "$src\*" "$dir\" /Q /Y } }),
    @('robocopy', 'robocopy with default options', { Invoke-Native { robocopy.exe $src $dir /NJH /NJS /NP /NFL } 7 }),
    @('robocopy_mov', 'robocopy /MOV', { Invoke-Native { robocopy.exe $src $dir /MOV /NJH /NJS /NP /NFL } 7 })
)
foreach ($volume in 'SRCNTFS', 'SRCFAT32', 'SRCEXFAT') {
    foreach ($tool in $copyTools) {
        $kind = $volume.Substring(3)
        Add-Action "$($tool[0])_$($kind.ToLower())" ordinary "$($tool[1]) from another volume ($kind)" $tool[2] {
            New-SyntheticFile $src $names } $volume
    }
}

$zipTools = @(
    @('explorer', 'Explorer', {
        $shell.Namespace($dir).CopyHere($shell.Namespace($zip).Items(), $shellFlags); Wait-ForFiles $dir $names }),
    @('expand_archive', 'Expand-Archive', { Expand-Archive -LiteralPath $zip -DestinationPath $dir }),
    @('tar', 'tar.exe', { Invoke-Native { & "$env:SystemRoot\System32\tar.exe" -xf $zip -C $dir } }),
    @('7zip', '7-Zip', {
        if (-not (Test-Path -LiteralPath $sevenZip)) { throw 'SKIP: 7-Zip is not installed' }
        Invoke-Native { & $sevenZip x $zip "-o$dir" -y } })
)
foreach ($tool in $zipTools) {
    Add-Action "zip_$($tool[0])_winter" ordinary "ZIP with files dated in January, extracted with $($tool[1])" $tool[2] {
        New-TestZip $zip $names $winter }
    Add-Action "zip_$($tool[0])_summer" ordinary "ZIP with files dated in July, extracted with $($tool[1])" $tool[2] {
        New-TestZip $zip $names $summer }
}

# The originals are deleted in Prepare. The pause after it is longer than the
# time (15 seconds by default) in which Windows can give a new file of the same
# name in the same folder the old creation time.
$backUp = {
    New-SyntheticFile $dir $names
    Invoke-Native { robocopy.exe $dir $src /E /COPY:DAT /DCOPY:DAT /NJH /NJS /NP /NFL } 7
    foreach ($name in $names) { Remove-Item -LiteralPath (Join-Path $dir $name) }
}
Add-Action restore_robocopy_files ordinary 'Backed up with robocopy to another NTFS volume, deleted, and restored file by file' {
    foreach ($name in $names) { Invoke-Native { robocopy.exe $src $dir $name /COPY:DAT /NJH /NJS /NP /NFL } 7 }
} $backUp SRCNTFS
Add-Action restore_robocopy_folder ordinary 'Backed up with robocopy to another NTFS volume, deleted, and restored as a folder' {
    Invoke-Native { robocopy.exe $src $dir /E /COPY:DAT /DCOPY:DAT /NJH /NJS /NP /NFL } 7
} $backUp SRCNTFS

function Set-Creation([scriptblock]$NewTime) {
    foreach ($name in $names) {
        $path = Join-Path $dir $name
        [IO.File]::SetCreationTimeUtc($path, (& $NewTime ([IO.File]::GetCreationTimeUtc($path))))
    }
}
Add-Action set_whole_second changed 'Creation time set to 2020-01-01 10:00:00.0000000 UTC' { Set-Creation { $wholeSecond } } $makeHere
Add-Action set_fraction changed 'Creation time set to 2020-01-01 10:00:00.1234567 UTC' { Set-Creation { $wholeSecond.AddTicks(1234567) } } $makeHere
Add-Action set_then_rename changed 'Creation time set to 2020-01-01 10:00:00 UTC, then renamed' {
    foreach ($name in $names) {
        [IO.File]::SetCreationTimeUtc((Join-Path $dir "old_$name"), $wholeSecond)
        Rename-Item -LiteralPath (Join-Path $dir "old_$name") -NewName $name
    } } { New-SyntheticFile $dir ($names | ForEach-Object { "old_$_" }) }
Add-Action set_then_move changed 'Creation time set to 2020-01-01 10:00:00 UTC, then moved to another folder of the volume' {
    foreach ($name in $names) {
        [IO.File]::SetCreationTimeUtc((Join-Path "$dir-old" $name), $wholeSecond)
        Move-Item -LiteralPath (Join-Path "$dir-old" $name) -Destination $dir
    } } { New-SyntheticFile "$dir-old" $names }
Add-Action set_half_second_older changed 'Creation time set 0.5 seconds older' { Set-Creation { param($t) $t.AddTicks(-5000000) } } $makeHere
Add-Action set_two_seconds_older changed 'Creation time set 2 seconds older' { Set-Creation { param($t) $t.AddTicks(-20000000) } } $makeHere
Add-Action set_newer changed 'Creation time set 1 day newer' { Set-Creation { param($t) $t.AddDays(1) } } $makeHere
Add-Action set_modification_only changed 'Only the modification time set to 2020-01-01 10:00:00 UTC' {
    foreach ($name in $names) { [IO.File]::SetLastWriteTimeUtc((Join-Path $dir $name), $wholeSecond) } } $makeHere
Add-Action set_access_only changed 'Only the access time set to 2020-01-01 10:00:00 UTC' {
    foreach ($name in $names) { [IO.File]::SetLastAccessTimeUtc((Join-Path $dir $name), $wholeSecond) } } $makeHere
Add-Action set_to_zip_time changed 'Creation time set to the time stored for a file of the same name in a ZIP that it did not come from' {
    for ($i = 0; $i -lt $names.Count; $i++) {
        $time = [TimeZoneInfo]::ConvertTimeToUtc($winter.AddSeconds(2 * $i), [TimeZoneInfo]::Local)
        [IO.File]::SetCreationTimeUtc((Join-Path $dir $names[$i]), $time)
    } } { New-SyntheticFile $dir $names; New-TestZip $zip $names $winter }

function Invoke-Step($Action, [scriptblock]$Step) {
    $dir = Join-Path $test "actions\$($Action.Name)"
    $names = @(1..$FilesPerAction | ForEach-Object { '{0}_{1:d2}.txt' -f $Action.Name, $_ })
    $zip = Join-Path $test "archives\$($Action.Name).zip"
    $src = $null
    if ($Action.From) { $src = "$($letters[$Action.From]):\src\$($Action.Name)" }
    New-Folder $dir
    . $Step
}

function Set-Problem($Result, [string]$Message) {
    $skipped = $Message -like 'SKIP: *'
    $Result.status = if ($skipped) { 'skipped' } else { 'failed' }
    $Result.reason = $Message -replace '^SKIP: ', ''
    Write-Host "$($Result.status) $($Result.name): $($Result.reason)" -ForegroundColor Yellow
}

# --- Run ---------------------------------------------------------------------

New-Folder $OutputFolder
$zipEntries = @()
$results = [Collections.Generic.List[object]]::new()
$attached = @()
$started = Get-Date
try {
    # diskpart stops at the first error, so "format" can only reach the new disks.
    $attached += $testDisk
    Invoke-DiskpartScript @(
        "create vdisk file=`"$testDisk`" maximum=300 type=fixed", "select vdisk file=`"$testDisk`"", 'attach vdisk',
        'create partition primary', 'format fs=ntfs quick label=CORRTEST', "assign letter=$($letters.CORRTEST)")
    $attached += $sourceDisk
    Invoke-DiskpartScript @(
        "create vdisk file=`"$sourceDisk`" maximum=600 type=expandable", "select vdisk file=`"$sourceDisk`"", 'attach vdisk',
        'create partition primary size=200', 'format fs=ntfs quick label=SRCNTFS', "assign letter=$($letters.SRCNTFS)",
        'create partition primary size=200', 'format fs=fat32 quick label=SRCFAT32', "assign letter=$($letters.SRCFAT32)",
        'create partition primary', 'format fs=exfat quick label=SRCEXFAT', "assign letter=$($letters.SRCEXFAT)")
    foreach ($label in $letters.Keys) {
        if ((Get-Volume -DriveLetter $letters[$label]).FileSystemLabel -ne $label) {
            throw "Drive $($letters[$label]) is not the test volume $label."
        }
    }
    New-TimeZoneHive (Join-Path $test 'Windows\System32\config\SYSTEM') $zone

    foreach ($action in $actions) {
        $result = [ordered]@{
            name = $action.Name; group = $action.Group; description = $action.What
            status = 'ok'; reason = $null; started = $null; finished = $null; files = @()
        }
        $results.Add($result)
        if ($action.Prepare) {
            try { Invoke-Step $action $action.Prepare } catch { Set-Problem $result "While preparing: $($_.Exception.Message)" }
        }
    }
    Write-Host 'Waiting 20 seconds, so that copies are clearly newer than their originals.'
    Start-Sleep -Seconds 20

    for ($i = 0; $i -lt $actions.Count; $i++) {
        $result = $results[$i]
        if ($result.status -ne 'ok') { continue }
        $result.started = Format-Utc (Get-Date)
        try {
            Invoke-Step $actions[$i] $actions[$i].Do
            Write-Host "done $($result.name)"
        } catch { Set-Problem $result $_.Exception.Message }
        $result.finished = Format-Utc (Get-Date)
    }
    foreach ($result in $results) {
        if ($result.status -ne 'ok') { continue }
        try {
            $result.files = @(1..$FilesPerAction | ForEach-Object {
                Get-FileFacts (Join-Path $test ('actions\{0}\{0}_{1:d2}.txt' -f $result.name, $_)) })
        } catch { Set-Problem $result $_.Exception.Message }
    }
} finally {
    foreach ($disk in $attached) {
        if (Test-Path -LiteralPath $disk) {
            try { Invoke-DiskpartScript @("select vdisk file=`"$disk`"", 'detach vdisk') }
            catch { Write-Host "Could not detach ${disk}: $($_.Exception.Message)" -ForegroundColor Red }
        }
    }
}

# A fixed VHD is the raw disk followed by a 512-byte footer that starts with
# "conectix". Without the footer it is a raw image.
$stream = [IO.File]::Open($testDisk, 'Open', 'ReadWrite', 'None')
try {
    $footer = [byte[]]::new(512)
    $stream.Position = $stream.Length - 512
    $read = $stream.Read($footer, 0, 512)
    if ($read -ne 512 -or [Text.Encoding]::ASCII.GetString($footer, 0, 8) -ne 'conectix') { throw 'test.vhd has no VHD footer.' }
    $stream.SetLength($stream.Length - 512)
} finally { $stream.Dispose() }
Move-Item -LiteralPath $testDisk -Destination $testImage

$os = Get-CimInstance Win32_OperatingSystem
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$antivirus = try {
    @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { $_.displayName })
} catch { @("not known: $($_.Exception.Message)") }
$local = [TimeZoneInfo]::Local
$document = [ordered]@{
    format_version = 1
    test = 'timestomping'
    started = Format-Utc $started
    system = [ordered]@{
        windows = $os.Caption; build = "$($version.CurrentBuildNumber).$($version.UBR)"; powershell = "$($PSVersionTable.PSVersion)"
        antivirus = $antivirus
        seven_zip = if (Test-Path -LiteralPath $sevenZip) { (Get-Item -LiteralPath $sevenZip).VersionInfo.ProductVersion } else { $null }
    }
    time_zone = [ordered]@{
        id = $local.Id; daylight_saving_in_use = $local.IsDaylightSavingTime($started)
        utc_offsets_minutes = @((-($zone.Bias + $zone.StandardBias)), (-($zone.Bias + $zone.DaylightBias)) | Select-Object -Unique)
    }
    case = 'test.dd'
    evidence = @([ordered]@{ path = 'test.dd'; sha256 = (Get-FileHash -LiteralPath $testImage -Algorithm SHA256).Hash.ToLower() })
    zip_entries = @($zipEntries)
    actions = @($results)
}
$json = $document | ConvertTo-Json -Depth 8
[IO.File]::WriteAllText((Join-Path $OutputFolder 'actions.json'), $json, [Text.UTF8Encoding]::new($false))

$problems = @($results | Where-Object { $_.status -ne 'ok' }).Count
Write-Host "Done: $testImage and actions.json. $($results.Count - $problems) of $($results.Count) actions finished without an error."
if ($problems) { exit 1 }
