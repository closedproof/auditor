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
const run = (findings: unknown, ignoreFile: string | null = null, exitCode: number | null = 0, unreadMerges: string | null = '') =>
  checkSecrets({
    json: typeof findings === 'string' ? findings : JSON.stringify(findings),
    exitCode,
    version: '8.30.1',
    ignoreFile,
    unreadMerges,
  });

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

test('findings the vendor accepted get their own result, not a pass, and the count is kept', () => {
  expect(run([a], a.Fingerprint + '\n').check).toMatchObject({
    result: 'accepted',
    summary: '1 found, 1 accepted by the vendor',
    counts: { found: 1, accepted: 1 },
  });
});

test('a real ignore file: comments, blanks, CRLF, entry without a commit', () => {
  const ignore = '# reviewed 2026-11-02\r\n\r\nsrc/api.ts:generic-api-key:7\r\n';
  expect(run([a, b], ignore).check).toMatchObject({
    result: 'fail',
    summary: '2 found, 1 accepted by the vendor',
    counts: { found: 2, accepted: 1 },
  });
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
  expect(checkSecrets({ json, exitCode: code, version: '8.30.1', ignoreFile: null, unreadMerges: '' }).check).toMatchObject({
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
  expect(run([], null, 0, octopus).check).toMatchObject({
    result: 'unsure',
    summary: 'The history has a merge of three or more branches, which the scanner cannot read',
  });
});

test('a merge the scanner cannot read does not hide what was found', () => {
  expect(run([b], null, 0, octopus).check).toMatchObject({ result: 'fail', summary: '1 found' });
});

test('a history that could not be listed is an error', () => {
  expect(run([], null, 0, null).check).toMatchObject({ result: 'error', summary: 'The scanner did not finish' });
});
