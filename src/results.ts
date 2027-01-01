import { createHash } from 'node:crypto';
import type { CheckOutcome, Report, Results, RunMeta } from './types.ts';

const toText = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');

/**
 * Splits what the checks found in two: the public results (counts and names of
 * outside sources) and the private report (where exactly each finding is). The
 * results carry the report's hash, so a vendor can hand the report to a customer
 * and the customer can check it is the one the audit produced.
 *
 * Each check's part of the report also has a hash of its own in the results, so
 * a vendor can show the details of one check and keep the others back. That hash
 * is of the part as one line of compact JSON followed by a newline, which is
 * what `jq -c '.checks[0]' report.json` prints.
 *
 * `newNonce` gives a fresh random value each time it is called.
 */
export function buildResults(
  meta: RunMeta,
  outcomes: CheckOutcome[],
  newNonce: () => string,
): { results: Results; resultsJson: string; report: Report; reportJson: string } {
  const report: Report = {
    schema: 'closedproof.report/v0',
    // The report's hash is public. Without a random value in the report, anyone
    // could guess likely contents (which package, which advisory) and confirm a
    // guess by hashing it. The nonce makes the hash say nothing on its own.
    nonce: newNonce(),
    subject: meta.subject,
    // A random value in each part too: one part and its value can then be shown
    // without making the hash of any other part guessable.
    checks: outcomes.map((o) => ({ id: o.check.id, nonce: newNonce(), details: o.details })),
  };
  const reportJson = toText(report);
  const results: Results = {
    schema: 'closedproof.results/v0',
    auditor: meta.auditor,
    subject: meta.subject,
    run: meta.run,
    checks: outcomes.map((o, i) => ({ ...o.check, detailsSha256: sha256(`${JSON.stringify(report.checks[i])}\n`) })),
    notAudited: outcomes.flatMap((o) => o.notAudited),
    privateReport: { sha256: sha256(reportJson) },
  };
  return { results, resultsJson: toText(results), report, reportJson };
}
