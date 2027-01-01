import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { checkVulnerabilities, severityOf } from '../src/checks/vulnerabilities.ts';

const fake = readFileSync(new URL('./fixtures/osv-fake-product.json', import.meta.url), 'utf8');
const run = (json: string | null, exitCode: number | null) =>
  checkVulnerabilities({ json, exitCode, version: '2.8.1' });

test('counts findings by severity and fails', () => {
  const o = run(fake, 1);
  expect(o.check).toMatchObject({
    id: 'code/dependency-vulnerabilities',
    kind: 'rule',
    result: 'fail',
    title: 'No known vulnerabilities in dependencies',
    summary: '1 critical, 2 high, 2 moderate',
    counts: { critical: 1, high: 2, moderate: 2, low: 0, unknown: 0 },
    tool: { name: 'osv-scanner', version: '2.8.1' },
  });
  expect(o.details).toHaveLength(5);
  expect(o.details[0]).toEqual({
    package: 'lodash',
    version: '4.17.20',
    ids: ['GHSA-29mw-wpgm-hmr9'],
    severity: 'moderate',
    score: '5.3',
  });
  expect(o.notAudited).toEqual([]);
});

test('passes when nothing is found', () => {
  expect(run('{"results":[]}', 0).check).toMatchObject({ result: 'pass', summary: 'None found' });
});

test('a finding with no score is unknown and still fails', () => {
  const j =
    '{"results":[{"packages":[{"package":{"name":"x","version":"1.0.0"},"groups":[{"ids":["A-1"],"max_severity":""}]}]}]}';
  expect(run(j, 1).check).toMatchObject({
    result: 'fail',
    summary: '1 unknown severity',
    counts: { unknown: 1 },
  });
});

test('no dependency files is unsure', () => {
  expect(run(null, 128).check).toMatchObject({ result: 'unsure', summary: 'No dependency files found' });
});

test.each([
  [null, 2],
  [null, null],
  ['not json', 1],
  [fake, 3],
])('a scanner that did not finish is an error', (json, code) => {
  expect(run(json, code).check).toMatchObject({ result: 'error', summary: 'The scanner did not finish' });
});

test.each([
  ['9.8', 'critical'],
  ['9.0', 'critical'],
  ['8.9', 'high'],
  ['7.0', 'high'],
  ['6.9', 'moderate'],
  ['4.0', 'moderate'],
  ['3.9', 'low'],
  ['0.1', 'low'],
  ['0', 'unknown'],
  ['', 'unknown'],
  ['abc', 'unknown'],
])('severityOf(%s) is %s', (s, want) => {
  expect(severityOf(s)).toBe(want);
});

test('the scanner says it found something but none could be read: an error, never a pass', () => {
  expect(run('{"results":[]}', 1).check).toMatchObject({ result: 'error', summary: 'The scanner did not finish' });
});

test('a package listing vulnerabilities without groups is still counted', () => {
  const j =
    '{"results":[{"packages":[{"package":{"name":"x","version":"1.0.0"},"vulnerabilities":[{"id":"A-1"},{"id":"A-2"}]}]}]}';
  const o = run(j, 1);
  expect(o.check).toMatchObject({ result: 'fail', summary: '2 unknown severity', counts: { unknown: 2 } });
  expect(o.details[0]).toEqual({ package: 'x', version: '1.0.0', ids: ['A-1'], severity: 'unknown', score: '' });
});
