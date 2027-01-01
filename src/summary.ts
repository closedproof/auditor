import type { CheckResult, Results } from './types.ts';

const LABEL: Record<CheckResult, string> = {
  pass: 'Pass',
  fail: 'Fail',
  accepted: 'Accepted',
  unsure: 'Unsure',
  error: 'Error',
};

/** Markdown for the run page, so a vendor sees exactly what the public results say. */
export function renderSummary(results: Results): string {
  const lines = [
    '## Closed Proof audit',
    '',
    `Audited \`${results.subject.repository}\` at commit \`${results.subject.commit}\`.`,
    '',
    '| Result | Check | Finding |',
    '| --- | --- | --- |',
    ...results.checks.map((c) => `| ${LABEL[c.result]} | ${c.title} | ${c.summary} |`),
    '',
  ];
  if (results.notAudited.length > 0) {
    lines.push('### Not audited', '', 'These come from outside the audited commit:', '');
    lines.push(...results.notAudited.map((n) => `- \`${n.name}\` (${n.kind})`), '');
  }
  lines.push('This table is everything the public results say. Where each finding is stays in the private report.', '');
  return lines.join('\n');
}
