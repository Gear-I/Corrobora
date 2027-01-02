<#
.SYNOPSIS
  Checks the signature of one Windows program and writes down what was found.
.DESCRIPTION
  Writes verification.json and verification.txt into the folder -Results. Changes neither program.
  Needs PowerShell 7 on Windows, signtool from the Windows SDK, and a network connection to see
  whether a certificate was revoked.
  Exit code 0: every check passed. 1: at least one did not, or could not be done.
#>
param(
    [Parameter(Mandatory)][string]$Signed,
    [Parameter(Mandatory)][string]$Unsigned,
    [Parameter(Mandatory)][string]$Publisher,
    [Parameter(Mandatory)][string]$Results
)
$ErrorActionPreference = 'Stop'

# "Microsoft Identity Verification Root Certificate Authority 2020"
$root = 'F40042E2E5F7E8EF8189FED15519AECE42C3BFA2'
$codeSigning = '1.3.6.1.5.5.7.3.3'
$publicTrust = '1.3.6.1.4.1.311.97.1.0'  # is in every Public Trust certificate of Artifact Signing
$sha256 = '2.16.840.1.101.3.4.2.1'
$timestampAttribute = '1.3.6.1.4.1.311.3.3.1'

$checks = [Collections.Generic.List[object]]::new()
$facts = [ordered]@{}

function Test-Fact([string]$Name, [scriptblock]$Check) {
    # The block returns whether it passed, and a text. An error counts as not passed.
    try { $passed, $detail = & $Check }
    catch { $passed, $detail = $false, "could not be checked: $($_.Exception.Message)" }
    $checks.Add([pscustomobject]@{ name = $Name; passed = ($passed -eq $true); detail = "$detail" })
}

function Read-Program([string]$Path) {
    # Where the signature is in a Windows program (PE file).
    $bytes = [IO.File]::ReadAllBytes($Path)
    $pe = [BitConverter]::ToInt32($bytes, 0x3C)
    if ([BitConverter]::ToUInt32($bytes, $pe) -ne 0x4550) { throw "$Path is not a Windows program" }
    $wide = [BitConverter]::ToUInt16($bytes, $pe + 24) -eq 0x20B
    $entry = $pe + 24 + $(if ($wide) { 144 } else { 128 })
    [pscustomobject]@{
        Bytes = $bytes; CheckSum = $pe + 88; Entry = $entry
        Start = [int][BitConverter]::ToUInt32($bytes, $entry)
        Size  = [int][BitConverter]::ToUInt32($bytes, $entry + 4)
    }
}

function Get-ContentHash([object]$Program) {
    # Of everything that signing leaves alone. Signing sets the checksum and the entry that points
    # to the signature, fills up to a multiple of 8 bytes with zeros, and appends the signature.
    $end = if ($Program.Size) { $Program.Start } else { $Program.Bytes.Length }
    if ($Program.Size -and $Program.Start + $Program.Size -ne $Program.Bytes.Length) {
        throw 'there is something behind the signature'
    }
    $content = [byte[]]::new([math]::Ceiling($end / 8) * 8)
    [Array]::Copy($Program.Bytes, $content, $end)
    [Array]::Clear($content, $Program.CheckSum, 4)
    [Array]::Clear($content, $Program.Entry, 8)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($content))
}

function Test-Chain([object]$Certificate, [object]$Extra, [datetime]$When, [string]$Use) {
    # Up to Microsoft's root, and nothing revoked.
    $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
    $chain.ChainPolicy.RevocationMode = 'Online'
    $chain.ChainPolicy.RevocationFlag = 'ExcludeRoot'
    $chain.ChainPolicy.UrlRetrievalTimeout = [timespan]::FromSeconds(30)
    $chain.ChainPolicy.VerificationTime = $When.ToLocalTime()
    [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new($Use))
    if ($Extra) { $chain.ChainPolicy.ExtraStore.AddRange($Extra) }
    $built = $chain.Build($Certificate)
    $names = $chain.ChainElements.ForEach({ $_.Certificate.GetNameInfo('SimpleName', $false) })
    $last = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint
    $problems = $chain.ChainStatus.ForEach({ $_.Status }) -join ', '
    ($built -and $last -eq $root)
    "$($names -join ' > ')$(if ($problems) { ". Problems: $problems" })$(if ($last -ne $root) { '. Another root than expected' })"
}

$Signed = (Resolve-Path -LiteralPath $Signed).ProviderPath
$Unsigned = (Resolve-Path -LiteralPath $Unsigned).ProviderPath
$Results = (New-Item -ItemType Directory -Force -Path $Results).FullName
$facts.file = Split-Path -Leaf $Signed
$facts.sha256_before_signing = (Get-FileHash -LiteralPath $Unsigned -Algorithm SHA256).Hash.ToLowerInvariant()
$facts.sha256_after_signing = (Get-FileHash -LiteralPath $Signed -Algorithm SHA256).Hash.ToLowerInvariant()

$state = @{}
Test-Fact 'Windows accepts the signature' {
    $found = Get-AuthenticodeSignature -LiteralPath $Signed
    $state.certificate = $found.SignerCertificate
    if ($found.SignerCertificate) {
        $facts.publisher = $found.SignerCertificate.Subject
        $facts.issuer = $found.SignerCertificate.Issuer
        $facts.thumbprint = $found.SignerCertificate.Thumbprint
        $facts.serial_number = $found.SignerCertificate.SerialNumber
        $facts.valid_from = $found.SignerCertificate.NotBefore.ToUniversalTime().ToString('u')
        $facts.valid_until = $found.SignerCertificate.NotAfter.ToUniversalTime().ToString('u')
    }
    ($found.Status -eq 'Valid' -and $found.SignatureType -eq 'Authenticode')
    "$($found.Status), $($found.SignatureType)"
}
Test-Fact 'The file holds exactly one signature, with SHA-256' {
    $program = Read-Program $Signed
    if (-not $program.Size) { throw 'there is no signature in the file' }
    $length = [int][BitConverter]::ToUInt32($program.Bytes, $program.Start)
    $state.cms = [Security.Cryptography.Pkcs.SignedCms]::new()
    $state.cms.Decode([byte[]]$program.Bytes[($program.Start + 8)..($program.Start + $length - 1)])
    $signer = $state.cms.SignerInfos[0]
    $nested = @($signer.UnsignedAttributes | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.2.4.1' })
    $one = $state.cms.SignerInfos.Count -eq 1 -and -not $nested -and
        [math]::Ceiling($length / 8) * 8 -eq $program.Size
    ($one -and $signer.DigestAlgorithm.Value -eq $sha256)
    "$($state.cms.SignerInfos.Count) signer, digest $($signer.DigestAlgorithm.Value)$(if (-not $one) { ', more than one signature' })"
}
Test-Fact 'The publisher is the expected one' {
    if (-not $state.certificate) { throw 'there is no certificate' }
    $fields = @{}
    foreach ($part in $state.certificate.SubjectName.EnumerateRelativeDistinguishedNames()) {
        $fields[$part.GetSingleElementType().Value] = $part.GetSingleElementValue()
    }
    ($fields['2.5.4.3'] -ceq $Publisher -and $fields['2.5.4.10'] -ceq $Publisher)
    "name '$($fields['2.5.4.3'])', organization '$($fields['2.5.4.10'])', expected '$Publisher'"
}
Test-Fact 'The certificate is for code signing, from Artifact Signing Public Trust' {
    if (-not $state.certificate) { throw 'there is no certificate' }
    $uses = @($state.certificate.Extensions |
        Where-Object { $_ -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] } |
        ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
    $facts.key_usages = $uses
    ($uses -contains $codeSigning -and $uses -contains $publicTrust)
    $uses -join ', '
}
Test-Fact 'The timestamp is a trusted one (RFC 3161, SHA-256)' {
    if (-not $state.cms) { throw 'there is no signature' }
    $signer = $state.cms.SignerInfos[0]
    $found = @($signer.UnsignedAttributes | Where-Object { $_.Oid.Value -eq $timestampAttribute })
    if ($found.Count -ne 1) { throw "$($found.Count) RFC 3161 timestamps" }
    $token = $null; $read = 0; $authority = $null
    $raw = [ReadOnlyMemory[byte]]::new($found[0].Values[0].RawData)
    if (-not [Security.Cryptography.Pkcs.Rfc3161TimestampToken]::TryDecode($raw, [ref]$token, [ref]$read)) {
        throw 'the timestamp cannot be read'
    }
    $belongs = $token.VerifySignatureForSignerInfo($signer, [ref]$authority, $token.AsSignedCms().Certificates)
    $when = $token.TokenInfo.Timestamp.UtcDateTime
    $state.when = $when
    $facts.timestamp = $when.ToString('u')
    $facts.timestamp_authority = "$($authority.Subject)"
    if (-not $belongs) { throw 'the timestamp does not belong to this signature' }
    $inside = $when -ge $state.certificate.NotBefore.ToUniversalTime() -and
        $when -le $state.certificate.NotAfter.ToUniversalTime()
    $digest = $token.TokenInfo.HashAlgorithmId.Value
    $trusted, $chain = Test-Chain $authority $token.AsSignedCms().Certificates $when '1.3.6.1.5.5.7.3.8'
    ($inside -and $digest -eq $sha256 -and $trusted)
    "$($facts.timestamp), digest $digest, $(if ($inside) { 'while' } else { 'NOT while' }) the certificate was valid. $chain"
}
Test-Fact 'The certificate chain ends at Microsoft''s root, nothing is revoked' {
    if (-not $state.certificate -or -not $state.when) { throw 'there is no certificate or no timestamp' }
    Test-Chain $state.certificate $state.cms.Certificates $state.when $codeSigning
}
Test-Fact 'signtool accepts the signature and the timestamp' {
    $tool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Directory.Parent.Name } | Select-Object -Last 1
    if (-not $tool) { throw 'signtool was not found' }
    $said = & $tool.FullName verify /pa /all /tw /v $Signed 2>&1 | Out-String
    $code = $LASTEXITCODE
    [IO.File]::WriteAllText((Join-Path $Results 'signtool.txt'), $said)
    ($code -eq 0)
    "exit code $code, version $($tool.Directory.Parent.Name). See signtool.txt"
}
Test-Fact 'Apart from the signature, it is the program that was built' {
    $before, $after = (Get-ContentHash (Read-Program $Unsigned)), (Get-ContentHash (Read-Program $Signed))
    ($before -eq $after -and $facts.sha256_before_signing -ne $facts.sha256_after_signing)
    if ($before -eq $after) { 'same content' } else { 'OTHER content' }
}
Test-Fact 'A changed copy is refused' {
    $folder = Join-Path ([IO.Path]::GetTempPath()) "signing-test-$([guid]::NewGuid())"
    [void](New-Item -ItemType Directory -Path $folder)
    try {
        $bytes = [IO.File]::ReadAllBytes($Signed)
        $bytes[0x50] = $bytes[0x50] -bxor 1  # in the text "This program cannot be run in DOS mode"
        $copy = Join-Path $folder 'changed.exe'
        [IO.File]::WriteAllBytes($copy, $bytes)
        $status = (Get-AuthenticodeSignature -LiteralPath $copy).Status
    }
    finally { Remove-Item -LiteralPath $folder -Recurse -Force -Confirm:$false }
    ($status -eq 'HashMismatch')
    "one bit changed: $status"
}

$failed = @($checks | Where-Object { -not $_.passed }).Count
$verdict = if ($failed) { "FAILED: $failed of $($checks.Count) checks" } else { "PASSED: $($checks.Count) checks" }
$facts.checked_at = [datetime]::UtcNow.ToString('u')
[ordered]@{ result = $verdict; facts = $facts; checks = $checks } | ConvertTo-Json -Depth 5 |
    Set-Content -LiteralPath (Join-Path $Results 'verification.json') -Encoding utf8NoBOM
$text = @($verdict, '') +
    @($checks | ForEach-Object { "$(if ($_.passed) { 'ok    ' } else { 'FAILED' })  $($_.name)`n        $($_.detail)" }) +
    @('') + @($facts.Keys | ForEach-Object { "${_}: $($facts[$_] -join ', ')" }) +
    @('', 'This shows who signed the file and that it was not changed. It says nothing about forensic results.')
$text | Set-Content -LiteralPath (Join-Path $Results 'verification.txt') -Encoding utf8NoBOM
$text | Write-Output
exit $(if ($failed) { 1 } else { 0 })
