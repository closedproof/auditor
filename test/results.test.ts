import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { checkOutsideCode } from '../src/checks/outside-code.ts';
import { checkSecrets } from '../src/checks/secrets.ts';
import { checkVulnerabilities } from '../src/checks/vulnerabilities.ts';
import { buildResults } from '../src/results.ts';
import { renderSummary } from '../src/summary.ts';
import type { RunMeta } from '../src/types.ts';

const fixture = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');

const meta: RunMeta = {
  auditor: { repository: 'closedproof/auditor', commit: 'a'.repeat(40) },
  subject: { repository: 'acme/notes', commit: 'b'.repeat(40), tree: 'c'.repeat(40) },
  run: {
    id: '42',
    number: 7,
    attempt: 1,
    event: 'push',
    callerWorkflow: 'acme/notes/.github/workflows/closedproof.yml@refs/tags/v1.4.0',
    createdAt: '2027-01-02T03:00:00Z',
  },
};
const outcomes = [
  checkVulnerabilities({
    json: fixture('osv-fake-product.json'),
    exitCode: 1,
    version: '2.8.1',
    vendorJson: fixture('osv-fake-product.json'),
    root: '/subject',
    developmentOnly: null,
  }),
  checkSecrets({
    json: fixture('gitleaks-fake-product.json'),
    exitCode: 0,
    version: '8.30.1',
    vendorJson: fixture('gitleaks-fake-product.json'),
    unreadMerges: '',
  }),
  checkOutsideCode({
    pnpmLock: fixture('pnpm-lock-outside.yaml'),
    treeEntries: `100644 blob ${'0'.repeat(40)}\tpackage.json\0`,
    npmrc: null,
    pnpmWorkspace: null,
  }),
];

test('results carry the run, the checks in order, and the outside sources', () => {
  const { results } = buildResults(meta, outcomes, 'n'.repeat(64));
  expect(results.schema).toBe('closedproof.results/v0');
  expect(results.subject).toEqual(meta.subject);
  expect(results.checks.map((c) => [c.id, c.result])).toEqual([
    ['code/dependency-vulnerabilities', 'fail'],
    ['code/committed-secrets', 'fail'],
    ['code/outside-code', 'fail'],
  ]);
  expect(results.notAudited.map((n) => n.name)).toEqual(['is-number', 'left-pad']);
});

test('details stay out of the results and go in the report', () => {
  const { resultsJson, report } = buildResults(meta, outcomes, 'n'.repeat(64));
  expect(resultsJson).not.toMatch(/GHSA|deploy\.pem|codeload|details/);
  expect(report.schema).toBe('closedproof.report/v0');
  expect(report.checks[1]).toMatchObject({ id: 'code/committed-secrets' });
  expect(JSON.stringify(report)).toMatch(/GHSA-xvch-5gv4-984h/);
});

test('the results name the hash of the report, and both are stable text', () => {
  const x = buildResults(meta, outcomes, 'n'.repeat(64));
  expect(x.results.privateReport.sha256).toBe(createHash('sha256').update(x.reportJson).digest('hex'));
  expect(x.resultsJson.endsWith('\n')).toBe(true);
  expect(JSON.parse(x.resultsJson)).toEqual(x.results);
  expect(buildResults(meta, outcomes, 'n'.repeat(64)).resultsJson).toBe(x.resultsJson);
});

test('the summary shows every check and what was not audited', () => {
  const md = renderSummary(buildResults(meta, outcomes, 'n'.repeat(64)).results);
  for (const s of [
    'No known vulnerabilities in dependencies',
    '1 critical, 2 high, 2 moderate',
    'Fail',
    'Not audited',
    'left-pad',
    'b'.repeat(40),
  ]) {
    expect(md).toContain(s);
  }
});

test('the report carries a random value so its public hash cannot be guessed from likely contents', () => {
  const x = buildResults(meta, outcomes, 'n'.repeat(64));
  expect(x.report.nonce).toBe('n'.repeat(64));
  expect(x.resultsJson).not.toContain('n'.repeat(64));
  expect(buildResults(meta, outcomes, 'm'.repeat(64)).results.privateReport.sha256).not.toBe(x.results.privateReport.sha256);
});

test('an accepted result is shown as its own word in the summary', () => {
  const accepted = checkSecrets({
    json: fixture('gitleaks-fake-product.json'),
    exitCode: 0,
    version: '8.30.1',
    vendorJson: '[]',
    unreadMerges: '',
  });
  const md = renderSummary(buildResults(meta, [accepted], 'n'.repeat(64)).results);
  expect(md).toContain('| Accepted | No secrets committed to the repository | 1 found, 1 accepted by the vendor |');
});
