import type { CheckOutcome, CheckResult, ScannerInput } from '../types.ts';

interface Finding {
  RuleID: string;
  File: string;
  StartLine: number;
  Commit: string;
  Fingerprint: string;
}

function outcome(result: CheckResult, summary: string, version: string, found: number, accepted: number, details: unknown[]): CheckOutcome {
  return {
    check: {
      id: 'code/committed-secrets',
      title: 'No secrets committed to the repository',
      kind: 'rule',
      result,
      summary,
      counts: { found, accepted },
      tool: { name: 'gitleaks', version },
    },
    notAudited: [],
    details,
  };
}

/** Lines of the vendor's ignore file, without comments, blanks or line endings. */
function acceptedFingerprints(ignoreFile: string | null): Set<string> {
  const lines = (ignoreFile ?? '').split(/\r?\n/).map((l) => l.trim());
  return new Set(lines.filter((l) => l !== '' && !l.startsWith('#')));
}

/**
 * The vendor may accept a finding, but never silently: gitleaks is run without the
 * vendor's ignore file, and the findings that file covers are counted here so the
 * number can be published.
 *
 * `unreadMerges` is what `git rev-list --min-parents=3` printed for the audited
 * commit: empty when every merge could be read, null when git could not say.
 */
export function checkSecrets(input: ScannerInput & { ignoreFile: string | null; unreadMerges: string | null }): CheckOutcome {
  const didNotFinish = () => outcome('error', 'The scanner did not finish', input.version, 0, 0, []);
  // gitleaks runs with --exit-code 0, so any other code means it broke.
  if (input.exitCode !== 0 || input.json === null || input.unreadMerges === null) return didNotFinish();

  let findings: Finding[];
  try {
    findings = JSON.parse(input.json);
  } catch {
    return didNotFinish();
  }
  if (!Array.isArray(findings)) return didNotFinish();

  const ignore = acceptedFingerprints(input.ignoreFile);
  const details = findings.map((f) => {
    // An ignore entry may leave the commit off: "file:rule:line".
    const withoutCommit = f.Fingerprint.startsWith(`${f.Commit}:`) ? f.Fingerprint.slice(f.Commit.length + 1) : f.Fingerprint;
    return {
      rule: f.RuleID,
      file: f.File,
      line: f.StartLine,
      commit: f.Commit,
      fingerprint: f.Fingerprint,
      accepted: ignore.has(f.Fingerprint) || ignore.has(withoutCommit),
    };
  });

  const found = details.length;
  const accepted = details.filter((d) => d.accepted).length;
  const summary = accepted > 0 ? `${found} found, ${accepted} accepted by the vendor` : `${found} found`;
  if (found - accepted > 0) return outcome('fail', summary, input.version, found, accepted, details);
  // Git shows what was added by hand inside a merge of two branches, but not of
  // three or more, so a secret could sit there unseen.
  if (input.unreadMerges.trim() !== '') {
    const unread = 'The history has a merge of three or more branches, which the scanner cannot read';
    return outcome('unsure', unread, input.version, found, accepted, details);
  }
  if (found === 0) return outcome('pass', 'None found', input.version, 0, 0, details);
  // Every finding was accepted by the vendor. That is not the same as finding nothing.
  return outcome('accepted', summary, input.version, found, accepted, details);
}
