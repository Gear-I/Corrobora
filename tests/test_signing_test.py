"""The workflow that tries out code signing, and its two scripts. Nothing here signs in anywhere."""

from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / ".github" / "signing-test"
WORKFLOWS = ROOT / ".github" / "workflows"
TEXT = (WORKFLOWS / "signing-test.yml").read_text(encoding="utf-8")
FLOW = yaml.safe_load(TEXT)
JOBS = FLOW["jobs"]
SUBJECT = "repo:Gear-I@99276218/Corrobora@1274768327:environment:release-signing"
PWSH = shutil.which("pwsh")
COMPILER = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")

needs_powershell = pytest.mark.skipif(not PWSH, reason="needs PowerShell 7 (pwsh)")
needs_windows = pytest.mark.skipif(
    sys.platform != "win32" or not PWSH or not COMPILER.exists(),
    reason="only Windows checks signatures of programs",
)


def _steps(job):
    return JOBS[job]["steps"]


def _uses(job):
    return [step["uses"].split("@")[0].lower() for step in _steps(job) if "uses" in step]


# -- the workflow ------------------------------------------------------------------------------


def test_it_is_only_started_by_hand_and_only_runs_on_main():
    """YAML reads the key "on" as True."""
    assert FLOW[True] == {"workflow_dispatch": None}
    for job in JOBS.values():
        assert job["if"] == (
            "github.repository == 'Gear-I/Corrobora' && github.ref == 'refs/heads/main'"
        )


def test_each_job_has_only_the_rights_it_needs():
    """Only "sign" can prove to Azure who it is, and no job can write to the repository."""
    assert FLOW["permissions"] == {}
    read = {"contents": "read"}
    assert {name: job["permissions"] for name, job in JOBS.items()} == {
        "build": read, "sign": {**read, "id-token": "write"}, "verify": read,
    }


def test_only_the_protected_job_sees_the_values_for_azure():
    """No password exists, and the other jobs don't name what the environment holds."""
    assert {name: job.get("environment") for name, job in JOBS.items()} == {
        "build": None, "sign": "release-signing", "verify": None,
    }
    assert set(re.findall(r"secrets\.(\w+)", TEXT)) == {
        "AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_SUBSCRIPTION_ID",
    }
    for name in ("build", "verify"):
        assert not re.search(r"secrets\.|vars\.", str(JOBS[name]))
    assert "secret:" not in TEXT and "password:" not in TEXT


def test_every_action_is_pinned():
    """A full commit, with the version behind it."""
    used = re.findall(r"^\s*(?:- )?uses: (.+)$", TEXT, re.MULTILINE)
    assert len(used) == sum(len(_uses(name)) for name in JOBS)
    for line in used:
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", line), line


def test_no_other_workflow_can_sign():
    """Neither by its rights nor by the environment."""
    others = [path for path in WORKFLOWS.glob("*.y*ml") if path.name != "signing-test.yml"]
    assert others
    for path in others:
        text = path.read_text(encoding="utf-8")
        assert "release-signing" not in text and "id-token" not in text, path.name


def test_the_identity_is_checked_before_azure_is_asked():
    """And the program must be the one that was built."""
    names = [step.get("name", step.get("uses", "")) for step in _steps("sign")]
    order = [names.index(name) for name in (
        "Check that it is the program that was built", "Check the identity of this job",
        "Sign in to Azure", "Sign the test program", "Sign out of Azure", "SHA-256 after signing",
    )]
    assert order == sorted(order)
    assert not any(step.get("continue-on-error") for job in JOBS for step in _steps(job))


def test_how_it_signs():
    """SHA-256, with a timestamp, only this one program, only with the sign-in of the run."""
    step = next(s for s in _steps("sign") if s.get("name") == "Sign the test program")
    given = step["with"]
    assert given["file-digest"] == given["timestamp-digest"] == "SHA256"
    assert given["timestamp-rfc3161"] == "http://timestamp.acs.microsoft.com"
    assert given["files"].endswith(r"\to-sign\${{ env.PROGRAM }}")
    assert "files-folder" not in given and given["cache-dependencies"] is False
    exclude = {name: value for name, value in given.items() if name.startswith("exclude-")}
    assert exclude.pop("exclude-azure-cli-credential") is False
    assert len(exclude) == 9 and all(value is True for value in exclude.values())


def test_nothing_of_corrobora_is_built_or_published():
    """Only the small program in the folder signing-test."""
    assert "pip " not in TEXT and "gh release" not in TEXT and "src" not in TEXT.split()
    assert set(_uses("build") + _uses("sign") + _uses("verify")) == {
        "actions/checkout", "actions/upload-artifact", "actions/download-artifact",
        "azure/login", "azure/artifact-signing-action",
    }


def test_the_document_names_the_same_identity():
    """It is compared by eye with the credential in Azure."""
    text = (ROOT / "docs" / "signing-test.md").read_text(encoding="utf-8")
    assert SUBJECT in text and SUBJECT in TEXT


def test_the_results_are_kept_also_if_the_signature_is_bad():
    """But if the run ended before there were any, that is the only error."""
    step = _steps("verify")[-1]
    assert step["with"]["name"] == "verification"
    assert step["if"] == "always() && hashFiles('results/**') != ''"


# -- the check of the identity -----------------------------------------------------------------


def _token(**changed):
    claims = {
        "iss": "https://token.actions.githubusercontent.com",
        "aud": "corrobora-identity-check",
        "sub": SUBJECT,
        "repository": "Gear-I/Corrobora",
        "ref": "refs/heads/main",
        "event_name": "workflow_dispatch",
        "environment": "release-signing",
        "workflow_ref": "Gear-I/Corrobora/.github/workflows/signing-test.yml@refs/heads/main",
        "runner_environment": "github-hosted",
        **changed,
    }
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"invented-head.{body}.invented-signature"


def _check_identity(monkeypatch, token):
    """Runs the script against a server on this computer that answers as GitHub does."""
    asked = []

    class Answer(BaseHTTPRequestHandler):
        """Gives the token."""

        def do_GET(self):  # pylint: disable=invalid-name
            """Remembers what was asked."""
            asked.append((self.path, self.headers["Authorization"]))
            body = json.dumps({"value": token}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):  # pylint: disable=arguments-differ
            """Says nothing."""

    with HTTPServer(("127.0.0.1", 0), Answer) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        monkeypatch.setenv(
            "ACTIONS_ID_TOKEN_REQUEST_URL", f"http://127.0.0.1:{server.server_port}/?v=1"
        )
        monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "invented-request-token")
        done = _identity_script()
        server.shutdown()
    return done, asked


def _identity_script():
    return _powershell(
        "Test-Identity.ps1", "-Subject", SUBJECT, "-Repository", "Gear-I/Corrobora",
        "-Workflow", ".github/workflows/signing-test.yml", "-Environment", "release-signing",
    )


def _powershell(script, *values):
    return subprocess.run(
        [PWSH, "-NoProfile", "-NonInteractive", "-File", SCRIPTS / script, *values],
        capture_output=True, text=True, encoding="utf-8", timeout=180, check=False,
        stdin=subprocess.DEVNULL,
    )


@needs_powershell
def test_the_right_identity_passes_and_the_token_is_not_shown(monkeypatch):
    """Only in the command that makes GitHub hide it. It is not one that Azure would accept."""
    token = _token()
    done, asked = _check_identity(monkeypatch, token)
    assert done.returncode == 0, done.stdout + done.stderr
    assert asked == [("/?v=1&audience=corrobora-identity-check", "Bearer invented-request-token")]
    lines = done.stdout.splitlines()
    assert lines[0] == f"::add-mask::{token}"
    rest = "\n".join(lines[1:]) + done.stderr
    assert SUBJECT in rest and "PASSED" in rest
    assert not any(part in rest for part in (*token.split("."), "invented-request-token"))


@needs_powershell
@pytest.mark.parametrize("changed", [
    {"sub": "repo:Gear-I/Corrobora:environment:release-signing"},
    {"sub": SUBJECT.lower()},
    {"ref": "refs/heads/other"},
    {"event_name": "pull_request"},
    {"environment": None},
])
def test_another_identity_is_refused(monkeypatch, changed):
    """Such as the older form of the subject, without the numbers."""
    done, _ = _check_identity(monkeypatch, _token(**changed))
    assert done.returncode == 1 and "FAILED: 1 claim(s) differ" in done.stdout
    assert f"DIFFERENT  {next(iter(changed))}:" in done.stdout


@needs_powershell
@pytest.mark.parametrize("token", ["", "no-token", "a.%%%.c"])
def test_an_unreadable_token_is_refused(monkeypatch, token):
    """Without a word of what came."""
    done, _ = _check_identity(monkeypatch, token)
    assert done.returncode == 1 and "FAILED: no readable token" in done.stdout


@needs_powershell
def test_a_job_without_the_right_is_refused(monkeypatch):
    """That is how GitHub shows that id-token: write is missing."""
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", raising=False)
    done = _identity_script()
    assert done.returncode == 1 and "id-token: write is missing" in done.stdout


# -- the check of the signature ----------------------------------------------------------------

_SELF_SIGNED = r"""
param($Program)
$ErrorActionPreference = 'Stop'
$key = [Security.Cryptography.RSA]::Create(2048)
$name = 'CN=Corrobora Technologies LLC, O=Corrobora Technologies LLC'
$padding = [Security.Cryptography.RSASignaturePadding]::Pkcs1
$request = [Security.Cryptography.X509Certificates.CertificateRequest]::new($name, $key, 'SHA256', $padding)
$uses = [Security.Cryptography.OidCollection]::new()
foreach ($use in '1.3.6.1.5.5.7.3.3', '1.3.6.1.4.1.311.97.1.0') {
    [void]$uses.Add([Security.Cryptography.Oid]::new($use))
}
$request.CertificateExtensions.Add(
    [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($uses, $false))
$made = $request.CreateSelfSigned([datetimeoffset]::Now.AddDays(-1), [datetimeoffset]::Now.AddDays(1))
$pfx = $made.Export('Pfx', 'x')
$certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($pfx, 'x')
[void](Set-AuthenticodeSignature -LiteralPath $Program -Certificate $certificate -HashAlgorithm SHA256)
"""


@pytest.fixture(scope="module", name="built")
def _built(tmp_path_factory):
    """The test program, made as the workflow does."""
    program = tmp_path_factory.mktemp("built") / "unsigned.exe"
    subprocess.run(
        [COMPILER, "/nologo", "/warnaserror", "/target:exe", f"/out:{program}",
         SCRIPTS / "Program.cs"],
        check=True, capture_output=True,
    )
    return program


def _check_signature(signed, unsigned, results, publisher="Corrobora Technologies LLC"):
    before = [path.read_bytes() for path in (signed, unsigned)]
    done = _powershell(
        "Test-Signature.ps1", "-Signed", signed, "-Unsigned", unsigned,
        "-Publisher", publisher, "-Results", results,
    )
    assert [path.read_bytes() for path in (signed, unsigned)] == before
    found = json.loads((results / "verification.json").read_text(encoding="utf-8"))
    assert found["result"] in (results / "verification.txt").read_text(encoding="utf-8")
    assert done.returncode == (0 if found["result"].startswith("PASSED") else 1)
    assert len(found["checks"]) == 9 and all(check["detail"] for check in found["checks"])
    return found["facts"], {check["name"]: check["passed"] for check in found["checks"]}


@needs_windows
def test_the_program_does_nothing_but_say_so(built):
    """It is what gets the company's signature."""
    done = subprocess.run([built], capture_output=True, text=True, check=True)
    assert done.stdout.strip() == "Corrobora signing test. This program does nothing else."


@needs_windows
def test_an_unsigned_program_passes_no_check(built, tmp_path):
    """Each check has to fail by itself if there is no signature."""
    facts, checks = _check_signature(built, built, tmp_path / "results")
    assert facts["sha256_before_signing"] == facts["sha256_after_signing"]
    assert not any(checks.values())


@needs_windows
def test_a_signature_that_anybody_can_make_is_refused(built, tmp_path):
    """It has the right name, but nobody trusted vouches for it, and there is no timestamp."""
    signed, script = tmp_path / "signed.exe", tmp_path / "sign.ps1"
    shutil.copyfile(built, signed)
    script.write_text(_SELF_SIGNED, encoding="utf-8")
    subprocess.run(
        [PWSH, "-NoProfile", "-File", script, signed], check=True, capture_output=True,
        stdin=subprocess.DEVNULL,
    )
    facts, checks = _check_signature(signed, built, tmp_path / "results")
    assert facts["sha256_before_signing"] != facts["sha256_after_signing"]
    assert {name for name, passed in checks.items() if passed} == {
        "The file holds exactly one signature, with SHA-256",
        "The publisher is the expected one",
        "The certificate is for code signing, from Artifact Signing Public Trust",
        "Apart from the signature, it is the program that was built",
        "A changed copy is refused",
    }


@needs_windows
def test_a_good_signature_of_somebody_else_is_refused(built, tmp_path):
    """Python for Windows is signed, with a timestamp, by the Python Software Foundation."""
    python = Path(sys.base_prefix, "python.exe")
    facts, checks = _check_signature(python, built, tmp_path / "results")
    if "Python Software Foundation" not in facts.get("publisher", ""):
        pytest.skip("this Python is not signed by the Python Software Foundation")
    assert facts["timestamp"]
    assert checks["Windows accepts the signature"]
    assert checks["A changed copy is refused"]
    assert not checks["The publisher is the expected one"]
    assert not checks["Apart from the signature, it is the program that was built"]
