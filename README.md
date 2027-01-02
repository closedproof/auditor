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
    inputs:
      sign:
        description: Sign this run to the public log
        type: boolean
        default: true
      upload:
        description: Send this run to the Closed Proof hub
        type: boolean
        default: true
  push:
    tags: ['v*']
permissions: {}
jobs:
  audit:
    permissions:
      contents: read
      id-token: write
    uses: closedproof/auditor/.github/workflows/audit.yml@<40 character commit hash>
    with:
      sign: ${{ github.event_name != 'workflow_dispatch' || inputs.sign }}
      upload: ${{ github.event_name != 'workflow_dispatch' || inputs.upload }}
```

Each run leaves two artifacts:

- `closedproof-results`: the public results file and its signature.
- `closedproof-private-report`: where each finding is. This one is private. A signed run also sends it to the Closed Proof hub if the hub asks for it, unless you turn sending off.

A failing check never fails your workflow run. The audit reports, it does not block.

## Every run is signed

Each run signs its results to the public Sigstore log, from the first one. That gives you a history you can prove later: show anyone a past result and they can check it was really produced then.

Signing does not show anyone what was found. The summary and both files are on the run page, where only people who can read the repository can see them. A signed run also sends the results and the signature to the Closed Proof hub, and the private report only if the hub asks for it: see [Signed runs are sent to the hub](#signed-runs-are-sent-to-the-hub). The log entry cannot be removed. It records your repository's name and that it is private, the branch and the commit, the name of your workflow and its file, which run it was and the time, and a hash of the results that cannot be guessed.

To try a run without that record, start it by hand from the Actions tab and untick "Sign this run to the public log". The run does every check but signs nothing, and proves nothing to anyone else.

To never sign, write `sign: false` in the workflow file in place of the `sign:` line above.

## Signed runs are sent to the hub

After signing, the run first sends only `results.json` and its signature to the Closed Proof hub, and asks whether the hub will take the run. The private report is sent only when the hub says yes. That needs the repository to be claimed in the hub by an invited account. For an unclaimed repository the run never sends the report, so it does not leave GitHub. No source code is sent. No key, token or password is used, because the hub checks the signature itself. An unsigned run sends nothing. A problem at the hub never fails your run. The run summary says what was sent and what the hub answered, or that the hub did not answer.

To run without sending, start the run by hand and untick "Send this run to the Closed Proof hub". To never send, write `upload: false` in the workflow file in place of the `upload:` line above.

## What it checks

- No known vulnerabilities in dependencies.
- No secrets committed to the repository.
- Dependencies come only from the audited commit or a public registry.

Findings you have already accepted in your own scanner settings (`osv-scanner.toml`, `.gitleaks.toml`, `.gitleaksignore`, `gitleaks:allow` comments) are honoured, but in the open: the results say how many findings there were and how many of them you accepted. Accepting everything never reads as a pass.

Vulnerabilities in packages that your pnpm lockfile reaches only through `devDependencies` are counted apart and do not fail the check. They are still published as a count.

What each check reads, what the results file holds and how to verify a signature are in [docs/results-format.md](docs/results-format.md).

## The auditor audits itself

Every change to `main`, and every day, this repository runs the same workflow on itself. See the "Self audit" runs under Actions for a real signed result you can check.

## Licence

To be decided.
