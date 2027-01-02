# The results file, and how to check one

An audit produces two files.

- `results.json` is public. It is the file that gets signed. It holds counts, and the names of anything the product depends on that the audit did not read.
- `report.json` is private. It says where each finding is: which package, which file and line, which commit. A signed run sends it to the Closed Proof hub if the hub asks for it, unless the vendor turns sending off (see "Signed and unsigned runs"). The results file carries its SHA-256 hash, so if a vendor shows you the report you can confirm it is the one the audit produced. The report holds a random value, so the public hash cannot be used to guess what is in it.

Secret values are in neither file. The secret scanner is run with redaction on.

## results.json

| Field | Meaning |
| --- | --- |
| `schema` | `closedproof.results/v0`. |
| `auditor.repository`, `auditor.commit` | The auditor that ran, and its exact commit. Read that commit to see what ran. |
| `subject.repository`, `subject.commit`, `subject.tree` | The repository that was audited, and the commit and file tree that were read. |
| `run.id`, `run.attempt` | The GitHub Actions run and attempt number. A re-run keeps its id and gets the next attempt number. |
| `run.number` | This run's place in the count of runs of the vendor's calling workflow: 1, 2, 3 and so on. A gap between two results you are shown means a run you were not shown. |
| `run.event` | What started the run, for example `push` or `schedule`. |
| `run.callerWorkflow` | The workflow file in the vendor's repository that called the auditor. |
| `run.createdAt` | When the results were written, in UTC. |
| `checks` | One entry per check. See below. |
| `notAudited` | Things the product depends on that come from outside the audited commit. Each has a `kind` (`git`, `tarball`, `path`, `submodule` or `registry`) and a `name`. |
| `privateReport.sha256` | The hash of `report.json`. |

Each check has an `id`, a `title`, a `kind` (always `rule` in this version: a fixed rule, not a judgement), a `result`, a one-line `summary`, `counts`, the `tool` that produced it with its version, and `detailsSha256`, the hash of that check's own part of the report.

A result is one of five words.

- `pass`: the check ran and found nothing.
- `fail`: the check ran and found something.
- `accepted`: the check found something, and every finding was set aside on the vendor's word: the vendor openly accepted it, or their package files mark it as used in development only. The numbers are in `counts`. This is not a pass. The vulnerabilities check and the secrets check can give it.
- `unsure`: the check could not tell. This is never counted as a pass.
- `error`: the check did not finish. This is never counted as a pass.

## report.json

The report has one part per check, in the same order as the results. Each part has the check's `id`, a random value (`nonce`) and the `details`: one entry per finding.

For a vulnerability the entry gives the package, its version, the advisory ids, the severity and score, the dependency files that list it, whether it was accepted, whether it is development-only, the advisory's title (`summary`), and every version the advisories name as fixed (`fixedIn`, empty when no fix is known). The title and fixed versions are copied from the advisory database as they are. Which fixed version suits a product is for the vendor to judge.

For a secret the entry gives the rule, the file and line, the commit, and whether it was accepted. Never the secret itself.

### Showing the details of one check

A vendor can show the details of one check and keep the others back. Each part of the report has its own hash in the results (`detailsSha256`) and its own random value, so showing one part gives nothing away about another.

To check a part you were given, print it as one line of compact JSON and hash it. With the whole report, for the first check:

```
jq -c '.checks[0]' report.json | shasum -a 256
```

The output must equal `checks[0].detailsSha256` in a results file whose signature you have checked.

## The checks

### What the vendor accepted

A vendor may have good reasons to accept a finding: a test key, or a vulnerability in a part of a dependency they do not use. Most vendors already record those decisions in the scanner's own settings files. The auditor honours them, but never silently.

Each scanner runs twice: once with the auditor's settings, which reports everything, and once with the vendor's own settings. What only the first run reports is what the vendor accepted. It is counted in `counts.accepted` and published. When every finding has been accepted the result is `accepted`, not `pass`. So a vendor whose settings switch everything off gets "12 found, 12 accepted by the vendor", never a pass.

If the run with the vendor's settings does not finish, nothing is accepted.

### `code/dependency-vulnerabilities`

Runs osv-scanner over every dependency file in the repository and counts known vulnerabilities by severity: critical (CVSS 9 and up), high (7 and up), moderate (4 and up), low, and unknown when no score is given. A vulnerability is counted once for each package and version it affects, however many dependency files list that package. If the scanner finds no dependency files it can read, the result is unsure.

A vendor accepts a vulnerability in their own `osv-scanner.toml` files. The severity counts are of everything found, and `counts.accepted` says how many of those the vendor accepted.

Findings in build and test tools are counted apart, in `counts.developmentOnly`. A package is development-only when the pnpm lockfile at the top of the repository shows that a `devDependencies` entry pulls it in and nothing shipped does, and no other dependency file lists it. A package in the lockfile that nothing asks for counts in full. Each finding is counted in one place: accepted, development-only, or neither.

Only a finding that is neither accepted nor development-only fails the check. When there are findings but none of those, the result is `accepted`, never `pass`.

Development-only is the vendor's own labelling, read from their package files. The auditor cannot see what a build really puts in the product, and some products ship code they list under `devDependencies`. So the count is always published, and a reader can weigh it. If the lockfile is missing, is not an ordinary file in the audited commit, or has anything in it the auditor cannot follow (a link to a folder outside the workspace, for example), nothing is counted as development-only.

In both runs a `.gitignore` entry does not hide a committed file, and the scanner's call analysis is turned off, because it would hand the vendor's code to a compiler.

### `code/committed-secrets`

Runs gitleaks with its standard rules over the full history of the audited commit, including changes made by hand inside a merge. Other branches are not read, so the result depends on the audited commit alone.

A vendor accepts a finding in their own `.gitleaks.toml` settings file, in a `.gitleaksignore` file, or with a `gitleaks:allow` comment on the line. `counts.found` is everything the scanner found and `counts.accepted` is how many of those the vendor accepted. Any finding that was not accepted is a fail.

Git attributes that keep a file's contents out of the history are not honoured in either run, so they cannot hide a finding or accept one.

Git can show what was added by hand inside a merge of two branches, but not inside a merge of three or more. If the history has one of those and nothing else was found, the result is unsure.

### `code/outside-code`

Looks for code the product depends on that does not come from the audited commit or from the public npm registry.

- Packages in the pnpm lockfile that are fetched from a git repository or a download address.
- Workspace packages and linked folders whose `package.json` is not an ordinary file in the audited commit. That covers a folder outside the repository, a folder git ignores, and a folder reached through a symlink.
- Package registries other than the public npm registry set in `.npmrc`.

Anything found is a fail, and is listed by name in `notAudited`.

Git submodules, as git itself lists them, are also listed in `notAudited` and counted in `counts.submodules`, and the summary says how many there are. A submodule does not fail the check by itself, because many hold documents or test data. But the auditor cannot yet read one to tell, so when nothing else is found the result is unsure, not pass. A reader who sees one listed should ask the vendor what is in it.

The result is unsure when there is no pnpm lockfile, when the lockfile version is one the auditor does not read, when `.npmrc` has a line the auditor cannot read, when `pnpm-workspace.yaml` has registry settings, or when one of those three files is a symlink or has a twin whose name differs only by case.

## Signed and unsigned runs

Every run is signed unless the vendor turns signing off. The signature goes to the public Sigstore log, which records the vendor's repository and whether it is private, the branch and the commit, the name of the calling workflow and its file, which run it was and the time, and a hash of `results.json`. The hash cannot be used to guess the results, because the results carry the hash of the private report, which holds a random value. So a signed run shows the world that an audit happened, and nothing about what it found.

A vendor turns signing off by writing `sign: false` under `with:` in their calling workflow. Every check still runs and the vendor gets the same `results.json` and `report.json`, but nothing is signed and nothing leaves GitHub. Nothing is sent to the Closed Proof hub. An unsigned results file proves nothing to anyone but the vendor: a result counts only with its signature.

Signed and unsigned runs share one count of run numbers, and a vendor need not show every result. So a gap between two results does not by itself mean something bad was hidden.

### Sending to the hub

A signed run first sends only `results.json` and its signature `results.sigstore.json` to `https://closedproof.com/api/runs/check`, and asks whether the Closed Proof hub will take the run. Only when the hub answers `send` does the run send three files to `https://closedproof.com/api/runs`: those two and the private `report.json`. That needs the repository to be claimed in the hub by an invited account. For an unclaimed repository the run never sends the report, so it does not leave GitHub. If the hub does not answer the question, the report is not sent. No source code is sent. No key, token or password is used or needed, because the hub checks the signature itself. An unsigned run sends nothing. A problem at the hub never fails the run.

A vendor who wants signed runs but does not want them sent writes `upload: false` under `with:` in their calling workflow.

To send a run by hand, download both artifacts of a signed run into one folder and run the command below. It is one request that skips the question, so the report goes with it. The hub checks a run sent by hand in exactly the same way.

```
curl --write-out '\n%{http_code}\n' \
  -F "results=@results.json" \
  -F "bundle=@results.sigstore.json" \
  -F "report=@report.json" \
  https://closedproof.com/api/runs
```

These are the hub's answers:

| Answer | Meaning |
| --- | --- |
| `200` `{"status":"send"}` | From the question only. The hub would take this run. The run acts on this answer and does not print it. |
| `201` `{"status":"stored"}` | From the upload only. The hub stored the run. |
| `200` `{"status":"already-stored"}` | The hub already had this run. |
| `403` `{"status":"not-claimed"}` | Nobody has claimed this repository in the hub, or the account is not invited yet. |
| `409` `{"status":"conflict"}` | A different signed result for the same run attempt is already stored. |
| `413` or `422` `{"status":"rejected","reason":"..."}` | The hub did not accept what was sent. `reason` says why. |
| `429` `{"status":"quota","reason":"..."}` | The account is over a limit. `runs-per-day`: the repository already has 200 stored runs in the last 24 hours. `storage`: the account's stored files would pass 1 GB. |
| `429` `{"status":"slow-down"}` | One sender made more than about 300 requests in a minute. Try again a minute later. |
| `500` `{"status":"error"}` | The hub had a problem of its own. After an upload, it could not confirm that it stored the run. Send it again later. |
| `503` `{"status":"try-again"}` | The hub could not finish handling it just now. Send it again later. |

`results.json` and the signature file can each be up to 256 KB, and the report up to 2 MB.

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
- Only a pnpm lockfile can mark a dependency as development-only. Findings from every other kind of dependency file, such as `Cargo.lock`, always count in full.
- The names and versions of dependencies are sent to osv.dev to look up vulnerabilities. No source code is sent anywhere.
- What the vendor accepted is counted but not listed, and the count does not say how severe the accepted vulnerabilities are.
- The scanners are pinned and checked before use, but they are not sandboxed. A flaw in a scanner that let a vendor's files run code inside the audit could forge a result. Nothing of the vendor's is ever installed, built or run on purpose.
- Lockfiles other than the `pnpm-lock.yaml` at the top of the repository are not read by the outside code check.
- The vulnerability scanner skips dependency files it does not recognise or cannot read, and a `package.json` with no committed lockfile is not scanned. The result does not yet say how many files were read.
- The secret scanner's standard rules skip some files by name: common lockfiles, images, fonts, PDFs and other binary files, `node_modules`, vendored Go code, and any path containing `gitleaks.toml`. A secret in one of those is not reported.
- A secret that spans several lines, such as a private key, is only seen if it was added in one commit. Added half in one commit and half in the next, it is missed.
- Files stored in Git LFS are not read.
