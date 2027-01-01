# Closed Proof auditor

Closed source. Open proof.

This is the auditor that Closed Proof runs against a vendor's private source code. It runs on a GitHub-hosted machine, reads the code without running it, and signs what it found to the public Sigstore log. The signature names this repository at an exact commit, so anyone can read what ran and check the result without seeing the vendor's source.

Early version. It runs three checks on code. Checks on services, AI questions and a public record page come later.

## Use it

Add this workflow to the repository you want audited. Pin the auditor to a full commit hash.

```yaml
name: Closed Proof
on:
  workflow_dispatch:
  push:
    tags: ['v*']
permissions: {}
jobs:
  audit:
    permissions:
      contents: read
      id-token: write
    uses: closedproof/auditor/.github/workflows/audit.yml@<40 character commit hash>
```

Each run leaves two artifacts:

- `closedproof-results`: the public results file and its signature.
- `closedproof-private-report`: where each finding is. This one stays with you.

A failing check never fails your workflow run. The audit reports, it does not block.

## Try it in private first

Every run is public unless you say otherwise: it signs its results to the public Sigstore log, and that cannot be undone. The log entry does not say what was found, but it does name your repository and the commit.

To run without publishing anything, add a variable named `CLOSEDPROOF_PRIVATE` with the value `true` to the repository (Settings, then Secrets and variables, then Actions, then Variables) before the first run. A private run does every check and gives you the same summary and private report, but signs nothing. The summary and files stay on the run page, where anyone who can read the repository can see them. Fix what it finds, delete the variable, and the next run is public.

## What it checks

- No known vulnerabilities in dependencies.
- No secrets committed to the repository.
- Dependencies come only from the audited commit or a public registry.

What each check reads, what the results file holds and how to verify a signature are in [docs/results-format.md](docs/results-format.md).

## The auditor audits itself

Every change to `main`, and every day, this repository runs the same workflow on itself. See the "Self audit" runs under Actions for a real signed result you can check.

## Licence

To be decided.
