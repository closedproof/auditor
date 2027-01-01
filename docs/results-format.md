# The results file, and how to check one

An audit produces two files.

- `results.json` is public. It is the file that gets signed. It holds counts, and the names of anything the product depends on that the audit did not read.
- `report.json` is private. It says where each finding is: which package, which file and line, which commit. It stays with the vendor. The results file carries its SHA-256 hash, so if a vendor shows you the report you can confirm it is the one the audit produced. The report holds a random value, so the public hash cannot be used to guess what is in it.

Secret values are in neither file. The secret scanner is run with redaction on.

## results.json

| Field | Meaning |
| --- | --- |
| `schema` | `closedproof.results/v0`. |
| `auditor.repository`, `auditor.commit` | The auditor that ran, and its exact commit. Read that commit to see what ran. |
| `subject.repository`, `subject.commit`, `subject.tree` | The repository that was audited, and the commit and file tree that were read. |
| `run.id`, `run.attempt` | The GitHub Actions run and attempt number. A re-run keeps its id and gets the next attempt number. |
| `run.number` | This run's place in the count of runs of the vendor's calling workflow: 1, 2, 3 and so on. A gap between two published results means a run was not published. |
| `run.event` | What started the run, for example `push` or `schedule`. |
| `run.callerWorkflow` | The workflow file in the vendor's repository that called the auditor. |
| `run.createdAt` | When the results were written, in UTC. |
| `checks` | One entry per check. See below. |
| `notAudited` | Things the product depends on that come from outside the audited commit. Each has a `kind` (`git`, `tarball`, `path`, `submodule` or `registry`) and a `name`. |
| `privateReport.sha256` | The hash of `report.json`. |

Each check has an `id`, a `title`, a `kind` (always `rule` in this version: a fixed rule, not a judgement), a `result`, a one-line `summary`, `counts`, and the `tool` that produced it with its version.

A result is one of five words.

- `pass`: the check ran and found nothing.
- `fail`: the check ran and found something.
- `accepted`: the check found something, and the vendor has openly accepted every finding. The numbers are in `counts`. This is not a pass. Only the secrets check can give it.
- `unsure`: the check could not tell. This is never counted as a pass.
- `error`: the check did not finish. This is never counted as a pass.

## The checks

### `code/dependency-vulnerabilities`

Runs osv-scanner over every dependency file in the repository and counts known vulnerabilities by severity: critical (CVSS 9 and up), high (7 and up), moderate (4 and up), low, and unknown when no score is given. Any finding is a fail. If the scanner finds no dependency files it can read, the result is unsure.

The vendor's own osv-scanner settings file is not used, and a `.gitignore` entry does not hide a committed file. The scanner's call analysis is turned off, because it would hand the vendor's code to a compiler.

### `code/committed-secrets`

Runs gitleaks with its standard rules over the full history of the audited commit, including changes made by hand inside a merge. Other branches are not read, so the result depends on the audited commit alone. The vendor's own gitleaks settings file, inline allow comments and git attributes are not honoured.

A vendor can accept a finding by listing its fingerprint in a `.gitleaksignore` file. The auditor does not let the scanner apply that file. It counts the accepted findings itself and publishes the number, so a vendor can accept a finding but never silently. `counts.found` is everything the scanner found and `counts.accepted` is how many the vendor accepted. When every finding has been accepted the result is `accepted`, not `pass`.

Git can show what was added by hand inside a merge of two branches, but not inside a merge of three or more. If the history has one of those and nothing else was found, the result is unsure.

### `code/outside-code`

Looks for code the product depends on that does not come from the audited commit or from the public npm registry.

- Packages in the pnpm lockfile that are fetched from a git repository or a download address.
- Workspace packages and linked folders whose `package.json` is not an ordinary file in the audited commit. That covers a folder outside the repository, a folder git ignores, and a folder reached through a symlink.
- Package registries other than the public npm registry set in `.npmrc`.

Anything found is a fail, and is listed by name in `notAudited`.

Git submodules, as git itself lists them, are also listed in `notAudited` and counted in `counts.submodules`, and the summary says how many there are. A submodule does not fail the check by itself, because many hold documents or test data. But the auditor cannot yet read one to tell, so when nothing else is found the result is unsure, not pass. A reader who sees one listed should ask the vendor what is in it.

The result is unsure when there is no pnpm lockfile, when the lockfile version is one the auditor does not read, when `.npmrc` has a line the auditor cannot read, when `pnpm-workspace.yaml` has registry settings, or when one of those three files is a symlink or has a twin whose name differs only by case.

## Private and published runs

A run is private unless the calling repository has a variable named `CLOSEDPROOF_PUBLISH` set to exactly `true`. In a private run every check still runs and the vendor gets the same `results.json` and `report.json`, but nothing is signed and nothing leaves GitHub. The summary and files stay on the run page, where anyone who can read the repository can see them. An unsigned results file proves nothing to anyone but the vendor: a result counts only with its signature.

Private and published runs share one count of run numbers, so a gap between two published results does not by itself mean a result was hidden.

## How to check a result

You need `results.json`, `results.sigstore.json` and the free [cosign](https://github.com/sigstore/cosign) tool. You do not need to trust Closed Proof, the vendor, or this page.

A result counts only if all three checks below hold.

### 1. The signature

```
cosign verify-blob results.json --bundle results.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/closedproof/auditor/.github/workflows/audit.yml@<auditor.commit>" \
  --certificate-github-workflow-repository <subject.repository> \
  --certificate-github-workflow-sha <subject.commit>
```

`Verified OK` means GitHub vouches that this exact file was signed by the auditor workflow at that commit, in a run started for that repository at that commit.

For the auditor's own self audit the identity ends differently, because the workflow is called from its own repository:

```
  --certificate-identity "https://github.com/closedproof/auditor/.github/workflows/audit.yml@refs/heads/main"
```

### 2. The machine

The whole audit runs in one job, and the certificate records what kind of machine ran it. cosign has no option to check this, so read it from the certificate:

```
jq -r .verificationMaterial.certificate.rawBytes results.sigstore.json | base64 -d \
  | openssl x509 -inform der -noout -text | grep -A1 1.3.6.1.4.1.57264.1.11
```

It must say `github-hosted`. If it says `self-hosted`, the audit ran on a machine the vendor controls and the result proves nothing.

### 3. The auditor

`auditor.commit` must be a commit on the `main` branch of `closedproof/auditor`. Check it there yourself. Do not take the results file's word for it.

```
git clone https://github.com/closedproof/auditor && cd auditor
git merge-base --is-ancestor <auditor.commit> origin/main && echo "on main"
```

This matters because GitHub lets a workflow be called at any commit it can reach through a repository, including a commit that only exists in someone's fork. A vendor could fork the auditor, change it to pass everything, and call that commit under the auditor's name. The signature would look right. Only a commit on `main` is the real auditor.

Being on `main` is the least to ask. Also check two more things:

- `schema` is `closedproof.results/v0`. The very first commits on `main` were a signing test and wrote a file with no checks in it.
- The commit is a current one. An older auditor has gaps that a newer one has closed, and a vendor can choose to call an old one. Until there is a published list of released versions, compare the commit's date with the latest commit on `main`.

## Limits of this version

- A result shows these checks ran and what they found. It does not show the code is free of problems the checks do not look for.
- The outside code check reads pnpm lockfiles only. Other package managers give an unsure result.
- A registry that is set only in the vendor's build environment, and not in the repository, cannot be seen.
- Vulnerability counts include dependencies used only in development.
- The names and versions of dependencies are sent to osv.dev to look up vulnerabilities. No source code is sent anywhere.
- The vendor's accepted secret findings are counted but not listed.
- The scanners are pinned and checked before use, but they are not sandboxed. A flaw in a scanner that let a vendor's files run code inside the audit could forge a result. Nothing of the vendor's is ever installed, built or run on purpose.
- Lockfiles other than the `pnpm-lock.yaml` at the top of the repository are not read by the outside code check.
- The vulnerability scanner skips dependency files it does not recognise or cannot read, and a `package.json` with no committed lockfile is not scanned. The result does not yet say how many files were read.
- The secret scanner's standard rules skip some files by name: common lockfiles, images, fonts, PDFs and other binary files, `node_modules`, vendored Go code, and any path containing `gitleaks.toml`. A secret in one of those is not reported.
- A secret that spans several lines, such as a private key, is only seen if it was added in one commit. Added half in one commit and half in the next, it is missed.
- Files stored in Git LFS are not read.
