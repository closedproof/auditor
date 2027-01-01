import { createHash } from 'node:crypto';
import type { CheckOutcome, Report, Results, RunMeta } from './types.ts';

const toText = (value: unknown) => `${JSON.stringify(value, null, 2)}\n`;

/**
 * Splits what the checks found in two: the public results (counts and names of
 * outside sources) and the private report (where exactly each finding is). The
 * results carry the report's hash, so a vendor can hand the report to a customer
 * and the customer can check it is the one the audit produced.
 */
export function buildResults(
  meta: RunMeta,
  outcomes: CheckOutcome[],
  nonce: string,
): { results: Results; resultsJson: string; report: Report; reportJson: string } {
  const report: Report = {
    schema: 'closedproof.report/v0',
    // The report's hash is public. Without a random value in the report, anyone
    // could guess likely contents (which package, which advisory) and confirm a
    // guess by hashing it. The nonce makes the hash say nothing on its own.
    nonce,
    subject: meta.subject,
    checks: outcomes.map((o) => ({ id: o.check.id, details: o.details })),
  };
  const reportJson = toText(report);
  const results: Results = {
    schema: 'closedproof.results/v0',
    auditor: meta.auditor,
    subject: meta.subject,
    run: meta.run,
    checks: outcomes.map((o) => o.check),
    notAudited: outcomes.flatMap((o) => o.notAudited),
    privateReport: { sha256: createHash('sha256').update(reportJson).digest('hex') },
  };
  return { results, resultsJson: toText(results), report, reportJson };
}
