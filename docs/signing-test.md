# Testing code signing

The workflow [signing-test.yml](../.github/workflows/signing-test.yml) signs a small test program
with Azure Artifact Signing and checks the signature. **It signs nothing of Corrobora and publishes
nothing.** A signature shows who signed a file and that it was not changed. It says nothing about
whether forensic results are right.

## What the workflow does

| Job | What it does | Rights |
|---|---|---|
| `build` | Builds [Program.cs](../.github/signing-test/Program.cs), which prints one line, and hashes it | Reads the repository |
| `sign` | Checks the hash and its own identity, signs in to Azure without a password, signs, hashes again | The same, and may prove its identity. **Waits for the reviewer** of the environment `release-signing` |
| `verify` | Checks the signature on another computer that had no access to Azure | Reads the repository |

It can only be started by hand, and only runs on `main`. Pull requests can't start it, and can't
reach the environment: GitHub allows it only for `main` and only after the approval, and Azure
accepts only the identity of that environment.

The actions are pinned to full commits. The signing action itself then gets Microsoft's signing tools
from the PowerShell Gallery and NuGet, with fixed versions but without comparing a hash that is kept
here.

## Before the first run

The workflow can't read these settings, so compare them by eye.

**In GitHub: Settings > Environments > release-signing.** A new environment has none of these, and
Azure can't tell, because the identity names only the environment:

- **Required reviewers** is on, with at least one person.
- **Allow administrators to bypass configured protection rules** is off.
- **Deployment branches and tags** is "Selected branches and tags", with only the branch `main`.

**In the Azure portal:**

1. **Microsoft Entra ID > App registrations >** the application for signing **> Certificates &
   secrets > Federated credentials.** There should be one credential with:

   | Field | Value, exactly |
   |---|---|
   | Issuer | `https://token.actions.githubusercontent.com` |
   | Subject identifier | `repo:Gear-I@99276218/Corrobora@1274768327:environment:release-signing` |
   | Audience | `api://AzureADTokenExchange` |

   This repository uses GitHub's
   [immutable subject](https://docs.github.com/en/actions/reference/security/oidc#immutable-subject-claims),
   which contains the numbers of the owner and the repository. With the older form
   `repo:Gear-I/Corrobora:environment:release-signing`, the sign-in fails.
2. On the same page, there should be **no client secret and no certificate**.
3. **The signing account > Certificate profiles > the profile > Access control (IAM):** the
   application should have only the role *Artifact Signing Certificate Profile Signer*. If it has the role on the
   whole signing account, signing works too, but the role then covers every profile in the account.

## Run it

1. **Actions > Signing test > Run workflow**, with the branch `main`.
2. When `sign` waits, choose **Review deployments**, tick `release-signing`, and approve.
3. When all three jobs have ended, download the artifacts `unsigned`, `signed` and `verification`
   from the page of the run. They are kept for 30 days.

If a job fails, don't approve a second run before the reason is known. **DIFFERENT** in "Check the
identity of this job" shows which part of the identity was not expected. If the sign-in to Azure
fails after that, compare the subject above once more.

## Check the signature by hand

On a Windows computer. Write down what you see before you read the next section, and before you
open the artifact `verification`.

Extract `unsigned` and `signed` into folders with these names, and open PowerShell beside them.

1. Hash both files, and write both values down:

   ```powershell
   Get-FileHash .\unsigned\corrobora-signing-test.exe, .\signed\corrobora-signing-test.exe -Algorithm SHA256 | Format-List
   ```

2. In File Explorer, right-click the signed file and choose **Properties > Digital Signatures**.
   Write down the name of the signer, the digest algorithm and the timestamp.
3. Select the signature and choose **Details**. Write down the sentence at the top. Choose
   **View Certificate > Certification Path**, and write down every name from top to bottom.
4. Under **View Certificate > Details**, write down **Valid from**, **Valid to**, **Subject** and
   **Enhanced Key Usage**.
5. Look at the properties of the **unsigned** file. Write down whether there is a tab "Digital
   Signatures", and what its lists contain.
6. Change one byte of a copy, and ask Windows about it:

   ```powershell
   $bytes = [IO.File]::ReadAllBytes("$PWD\signed\corrobora-signing-test.exe"); $bytes[0x50] = $bytes[0x50] -bxor 1; [IO.File]::WriteAllBytes("$PWD\changed.exe", $bytes); Get-AuthenticodeSignature .\changed.exe | Format-List Status, StatusMessage
   ```

7. Start the signed program in PowerShell, and write down what it prints:

   ```powershell
   .\signed\corrobora-signing-test.exe
   ```

8. Optional, with signtool from the Windows SDK, which does not use the scripts of this repository.
   Write down the timestamp, the chain and the last lines:

   ```powershell
   signtool verify /pa /all /tw /v .\signed\corrobora-signing-test.exe
   ```

9. **After at least four days**, repeat steps 2 and 3. The certificate has expired by then, so this
   shows whether the timestamp does its work.

## What to expect

| Step | Expected |
|---|---|
| 1 | Two different values. They are the same as on the page of the run and in `verification\SHA256SUMS` |
| 2 | `Corrobora Technologies LLC`, `sha256`, and the time of the run |
| 3 | "This digital signature is OK." The path begins with *Microsoft Identity Verification Root Certificate Authority 2020* and ends with *Corrobora Technologies LLC* |
| 4 | Valid for about three days. The subject has the name as `CN` and as `O`. The usages include Code Signing (`1.3.6.1.5.5.7.3.3`) and `1.3.6.1.4.1.311.97.1.0` |
| 5 | No such tab, or a tab with empty lists. Windows 11 can show the tab for an unsigned file too |
| 6 | `HashMismatch` |
| 7 | `Corrobora signing test. This program does nothing else.` |
| 8 | "Number of errors: 0" and "Number of warnings: 0" |
| 9 | The same as before |

Then open `verification\verification.txt` and compare. **Any difference is a finding**, also if the
workflow passed.

Among the usages is one more number that begins with `1.3.6.1.4.1.311.97.`. It belongs to this
certificate profile and stays the same when the certificate is renewed
([Microsoft](https://learn.microsoft.com/en-us/azure/artifact-signing/concept-certificate-management)).
Write it down in the first run: later runs should show the same one.

**SmartScreen** can still warn about a correctly signed program, because Windows also looks at how
well known a file and its publisher are. That is not a fault of the signature.

## Limits

- The automated tests can't sign. They cover the settings of the workflow, the check of the identity
  against an imitated server, and the check of signatures on an unsigned, a self-signed and another
  publisher's program. Only a run on `main` shows that signing works. The
  [first one](https://github.com/Gear-I/Corrobora/actions/runs/53318684134), on 2027-01-02, passed.
- The workflow reads the identity that GitHub gives it, not the credential in Azure.
- Whether a certificate was revoked is asked at the time of the check.
