# Security

## Reporting a vulnerability

Please don't describe it in a public issue, discussion or pull request.

Use GitHub's private reporting: open the **Security** tab of this repository and choose
**Report a vulnerability**. If you don't see that option, open a public issue that only
asks for a private contact.

**Never attach case data, personal data or real evidence**, not even to a private report. Use a
public test image, or describe the structure of the file. Log files and reports can also
contain names and paths from a case.

Please say:

- which version or commit you used, and your operating system
- what could happen, and the steps to reproduce it

No response time is promised.

## Supported versions

Corrobora is alpha software. Fixes are made on `main`, and reach a release only when the next
one is published. Older releases receive none. The section "Unreleased" in
[CHANGELOG.md](CHANGELOG.md) lists what the latest release does not have yet.

## What counts

Evidence comes from someone else and is not trusted. Of particular interest:

- a file that runs code, or writes outside the chosen output and temporary folders
- any change to the evidence, or output written into it
- copies of evidence that stay in the temporary folder without a warning
- a report that runs a script or loads something from the internet when it is opened
- any network connection made by Corrobora

A wrong or missing result is serious too. Please report it as a normal issue, with a public
test image, unless it also exposes a vulnerability.
