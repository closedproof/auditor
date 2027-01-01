import { expect, test } from 'vitest';
import { checkSecrets } from '../src/checks/secrets.ts';

const a = {
  RuleID: 'private-key',
  StartLine: 1,
  File: 'config/deploy.pem',
  Commit: '816f0af0a053955a04089f710c21dbfae0579459',
  Match: 'REDACTED',
  Secret: 'REDACTED',
  Fingerprint: '816f0af0a053955a04089f710c21dbfae0579459:config/deploy.pem:private-key:1',
};
const b = {
  RuleID: 'generic-api-key',
  StartLine: 7,
  File: 'src/api.ts',
  Commit: '1111111111111111111111111111111111111111',
  Match: 'REDACTED',
  Secret: 'REDACTED',
  Fingerprint: '1111111111111111111111111111111111111111:src/api.ts:generic-api-key:7',
};
const asJson = (value: unknown) => (value === null || typeof value === 'string' ? value : JSON.stringify(value));
// The scanner runs twice: with the auditor's settings (findings) and with the
// vendor's own (vendorFindings). By default the vendor's settings hide nothing.
const run = (findings: unknown, vendorFindings: unknown = findings, exitCode: number | null = 0, unreadMerges: string | null = '') =>
  checkSecrets({ json: asJson(findings), exitCode, version: '8.30.1', vendorJson: asJson(vendorFindings), unreadMerges });

test('one finding fails', () => {
  const o = run([a]);
  expect(o.check).toMatchObject({
    id: 'code/committed-secrets',
    kind: 'rule',
    result: 'fail',
    title: 'No secrets committed to the repository',
    summary: '1 found',
    counts: { found: 1, accepted: 0 },
    tool: { name: 'gitleaks', version: '8.30.1' },
  });
  expect(o.details).toEqual([
    {
      rule: 'private-key',
      file: 'config/deploy.pem',
      line: 1,
      commit: a.Commit,
      fingerprint: a.Fingerprint,
      accepted: false,
    },
  ]);
});

test("what the vendor's own settings leave out is counted as accepted, not hidden", () => {
  const o = run([a, b], [a]);
  expect(o.check).toMatchObject({
    result: 'fail',
    summary: '2 found, 1 accepted by the vendor',
    counts: { found: 2, accepted: 1 },
  });
  expect(o.details.map((d) => (d as { accepted: boolean }).accepted)).toEqual([false, true]);
});

test('when the vendor accepted every finding the result is accepted, not a pass', () => {
  expect(run([a], []).check).toMatchObject({
    result: 'accepted',
    summary: '1 found, 1 accepted by the vendor',
    counts: { found: 1, accepted: 1 },
  });
});

test.each([null, 'not json', '{}'])("a run with the vendor's settings that cannot be read accepts nothing", (vendor) => {
  expect(run([a], vendor).check).toMatchObject({ result: 'fail', summary: '1 found', counts: { found: 1, accepted: 0 } });
});

test("findings only the vendor's settings report change nothing", () => {
  expect(run([a], [a, b]).check).toMatchObject({ result: 'fail', summary: '1 found' });
});

test('nothing found passes', () => {
  expect(run([]).check).toMatchObject({ result: 'pass', summary: 'None found', counts: { found: 0, accepted: 0 } });
});

test.each([
  ['not json', 0],
  ['[]', 1],
  [null, 0],
  ['[]', null],
])('a scanner that did not finish is an error', (json, code) => {
  expect(checkSecrets({ json, exitCode: code, version: '8.30.1', vendorJson: '[]', unreadMerges: '' }).check).toMatchObject({
    result: 'error',
    summary: 'The scanner did not finish',
  });
});

test('details never carry the match or the secret', () => {
  expect(JSON.stringify(run([a]).details)).not.toMatch(/REDACTED|Match|Secret/);
});

// The scanner cannot see what was added by hand inside a merge of three or more branches.
const octopus = '2222222222222222222222222222222222222222\n';

test('a merge the scanner cannot read makes a clean result unsure', () => {
  expect(run([], [], 0, octopus).check).toMatchObject({
    result: 'unsure',
    summary: 'The history has a merge of three or more branches, which the scanner cannot read',
  });
});

test('a merge the scanner cannot read does not hide what was found', () => {
  expect(run([b], [b], 0, octopus).check).toMatchObject({ result: 'fail', summary: '1 found' });
});

test('a history that could not be listed is an error', () => {
  expect(run([], [], 0, null).check).toMatchObject({ result: 'error', summary: 'The scanner did not finish' });
});
