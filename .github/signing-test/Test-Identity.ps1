<#
.SYNOPSIS
  Checks the identity that GitHub gives to this job, before Azure is asked to accept it.
.DESCRIPTION
  Asks GitHub for an OpenID Connect token and compares its claims with what signing-test.yml
  expects. The token is made for another audience than Azure's, so it could not be used to sign in
  there. It stays in memory and is never shown. What is shown, such as the subject, is not secret.

  This can't read the federated credential in Azure. Azure compares the subject itself at the
  sign-in. docs/signing-test.md says how to compare it by eye.
  Exit code 0: every claim is as expected. 1: a claim differs or there is no token.
#>
param(
    [Parameter(Mandatory)][string]$Subject,
    [Parameter(Mandatory)][string]$Repository,
    [Parameter(Mandatory)][string]$Workflow,
    [Parameter(Mandatory)][string]$Environment
)
$ErrorActionPreference = 'Stop'
$audience = 'corrobora-identity-check'

if (-not $env:ACTIONS_ID_TOKEN_REQUEST_URL -or -not $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN) {
    Write-Output 'FAILED: this job may not ask GitHub for an identity (id-token: write is missing).'
    exit 1
}
try {
    $answer = Invoke-RestMethod -Uri "$($env:ACTIONS_ID_TOKEN_REQUEST_URL)&audience=$audience" `
        -Headers @{ Authorization = "Bearer $($env:ACTIONS_ID_TOKEN_REQUEST_TOKEN)" } `
        -MaximumRetryCount 3 -RetryIntervalSec 2
    $token = [string]$answer.value
    if ($token) { Write-Output "::add-mask::$token" }
    $part = $token.Split('.')[1].Replace('-', '+').Replace('_', '/')
    $part = $part.PadRight($part.Length + (4 - $part.Length % 4) % 4, '=')
    $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($part)) | ConvertFrom-Json
}
catch {
    # Not the error itself: it could contain a part of the token.
    Write-Output "FAILED: no readable token from GitHub ($($_.Exception.GetType().Name))."
    exit 1
}

$expected = [ordered]@{
    iss                = 'https://token.actions.githubusercontent.com'
    aud                = $audience
    sub                = $Subject
    repository         = $Repository
    ref                = 'refs/heads/main'
    event_name         = 'workflow_dispatch'
    environment        = $Environment
    workflow_ref       = "$Repository/$Workflow@refs/heads/main"
    runner_environment = 'github-hosted'
}
$different = 0
foreach ($name in $expected.Keys) {
    $found = [string]$claims.$name
    if ($found -ceq $expected[$name]) {
        Write-Output "ok         ${name}: $found"
    }
    else {
        $different++
        Write-Output "DIFFERENT  ${name}: '$found', expected '$($expected[$name])'"
    }
}
if ($different) {
    Write-Output "FAILED: $different claim(s) differ. Azure is not asked."
    exit 1
}
Write-Output 'PASSED. The federated credential in Azure must have exactly this subject.'
