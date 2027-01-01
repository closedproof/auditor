import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { checkVulnerabilities, severityOf } from '../src/checks/vulnerabilities.ts';

const fake = readFileSync(new URL('./fixtures/osv-fake-product.json', import.meta.url), 'utf8');
// The scanner runs twice: with the auditor's settings (json) and with the vendor's
// own (vendorJson). By default the vendor's settings hide nothing.
const run = (json: string | null, exitCode: number | null, vendorJson: string | null = json, developmentOnly: Set<string> | null = null) =>
  checkVulnerabilities({ json, exitCode, version: '2.8.1', vendorJson, root: '/subject', developmentOnly });

test('counts findings by severity and fails', () => {
  const o = run(fake, 1);
  expect(o.check).toMatchObject({
    id: 'code/dependency-vulnerabilities',
    kind: 'rule',
    result: 'fail',
    title: 'No known vulnerabilities in dependencies',
    summary: '1 critical, 2 high, 2 moderate',
    counts: { critical: 1, high: 2, moderate: 2, low: 0, unknown: 0, accepted: 0, developmentOnly: 0 },
    tool: { name: 'osv-scanner', version: '2.8.1' },
  });
  expect(o.details).toHaveLength(5);
  expect(o.details[0]).toEqual({
    package: 'lodash',
    version: '4.17.20',
    ids: ['GHSA-29mw-wpgm-hmr9'],
    severity: 'moderate',
    score: '5.3',
    files: ['pnpm-lock.yaml'],
    accepted: false,
    developmentOnly: false,
    summary: '',
    fixedIn: [],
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
  expect(o.details[0]).toEqual({ package: 'x', version: '1.0.0', ids: ['A-1'], severity: 'unknown', score: '', files: [''], accepted: false, developmentOnly: false, summary: '', fixedIn: [] });
});

const source = (path: string, ...packages: string[]) => `{"source":{"path":"${path}"},"packages":[${packages.join(',')}]}`;
const pkg = (name: string, ...groups: [id: string, score: string][]) =>
  `{"package":{"name":"${name}","version":"1.0.0","ecosystem":"npm"},"groups":[${groups.map(([id, score]) => `{"ids":["${id}"],"max_severity":"${score}"}`).join(',')}]}`;
const output = (...sources: string[]) => `{"results":[${sources.join(',')}]}`;

test('a vulnerability listed by two dependency files is counted once, and both files are named', () => {
  const both = output(
    source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '7.5'], ['A-2', '5.0'])),
    source('/subject/sbom.cdx.json', pkg('x', ['A-1', '7.5'])),
    source('/subject/app/Cargo.lock', pkg('y', ['A-1', '7.5'])),
  );
  const o = run(both, 1);
  expect(o.check).toMatchObject({ result: 'fail', summary: '2 high, 1 moderate', counts: { high: 2, moderate: 1 } });
  expect(o.details).toHaveLength(3);
  expect(o.details[0]).toMatchObject({ package: 'x', ids: ['A-1'], files: ['pnpm-lock.yaml', 'sbom.cdx.json'] });
  expect(o.details[2]).toMatchObject({ package: 'y', files: ['app/Cargo.lock'] });
});

test("what the vendor's own settings leave out is counted as accepted, not hidden", () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'], ['A-2', '5.0'])));
  const vendor = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-2', '5.0'])));
  const o = run(all, 1, vendor);
  expect(o.check).toMatchObject({
    result: 'fail',
    summary: '1 critical, 1 moderate, 1 accepted by the vendor',
    counts: { critical: 1, moderate: 1, accepted: 1 },
  });
  expect(o.details.map((d) => (d as { accepted: boolean }).accepted)).toEqual([true, false]);
});

test('when the vendor accepted every finding the result is accepted, not a pass', () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'])));
  expect(run(all, 1, '{"results":[]}').check).toMatchObject({
    result: 'accepted',
    summary: '1 critical, 1 accepted by the vendor',
    counts: { critical: 1, accepted: 1 },
  });
});

test.each([null, 'not json', '[]'])("a run with the vendor's settings that cannot be read accepts nothing", (vendor) => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'])));
  expect(run(all, 1, vendor).check).toMatchObject({ result: 'fail', summary: '1 critical', counts: { accepted: 0 } });
});

test('a finding is not accepted just because another package has the same advisory left out', () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8']), pkg('y', ['A-1', '9.8'])));
  const vendor = output(source('/subject/pnpm-lock.yaml', pkg('y', ['A-1', '9.8'])));
  expect(run(all, 1, vendor).details.map((d) => (d as { accepted: boolean }).accepted)).toEqual([true, false]);
});

const devOnly = (o: { details: unknown[] }) => o.details.map((d) => (d as { developmentOnly: boolean }).developmentOnly);
const crate = '{"package":{"name":"x","version":"1.0.0","ecosystem":"crates.io"},"groups":[{"ids":["A-1"],"max_severity":"7.5"}]}';

test('a finding in a package the lockfile marks development-only is counted apart', () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8']), pkg('y', ['A-2', '5.0'])));
  const o = run(all, 1, all, new Set(['x@1.0.0']));
  expect(devOnly(o)).toEqual([true, false]);
  expect(o.check).toMatchObject({
    result: 'fail',
    summary: '1 critical, 1 moderate, 1 only in development dependencies',
    counts: { critical: 1, moderate: 1, accepted: 0, developmentOnly: 1 },
  });
});

test('a package another dependency file also lists is not development-only', () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'])), source('/subject/sbom.cdx.json', pkg('x', ['A-1', '9.8'])));
  expect(devOnly(run(all, 1, all, new Set(['x@1.0.0'])))).toEqual([false]);
});

test('only the lockfile at the top of the repository can mark a package development-only', () => {
  const all = output(source('/subject/tools/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'])));
  expect(devOnly(run(all, 1, all, new Set(['x@1.0.0'])))).toEqual([false]);
});

test('a package from another ecosystem with the same name is not development-only', () => {
  const all = output(source('/subject/pnpm-lock.yaml', crate));
  expect(devOnly(run(all, 1, all, new Set(['x@1.0.0'])))).toEqual([false]);
});

test('a finding the vendor accepted is counted as accepted, not as development-only', () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'])));
  const o = run(all, 1, '{"results":[]}', new Set(['x@1.0.0']));
  expect(o.check).toMatchObject({ summary: '1 critical, 1 accepted by the vendor', counts: { accepted: 1, developmentOnly: 0 } });
});

test('findings only in development dependencies do not fail the check, and are never a pass', () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'])));
  expect(run(all, 1, all, new Set(['x@1.0.0'])).check).toMatchObject({
    result: 'accepted',
    summary: '1 critical, 1 only in development dependencies',
    counts: { critical: 1, accepted: 0, developmentOnly: 1 },
  });
});

test('accepted and development-only findings together are still not a pass', () => {
  const all = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8']), pkg('y', ['A-2', '5.0'])));
  const vendor = output(source('/subject/pnpm-lock.yaml', pkg('x', ['A-1', '9.8'])));
  expect(run(all, 1, vendor, new Set(['x@1.0.0'])).check).toMatchObject({
    result: 'accepted',
    summary: '1 critical, 1 moderate, 1 accepted by the vendor, 1 only in development dependencies',
  });
});

/** An advisory as the scanner lists it beside a package: its title and the versions each affected package is fixed in. */
const advisory = (id: string, summary: string | undefined, fixed: Record<string, string[]>) => ({
  id,
  summary,
  affected: Object.entries(fixed).map(([name, versions]) => ({
    package: { name, ecosystem: 'npm' },
    ranges: versions.map((version) => ({ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: version }] })),
  })),
});
const withAdvisories = (groups: string[][], advisories: unknown[]) =>
  JSON.stringify({
    results: [
      {
        source: { path: '/subject/pnpm-lock.yaml' },
        packages: [
          {
            package: { name: 'x', version: '1.0.0', ecosystem: 'npm' },
            groups: groups.map((ids) => ({ ids, max_severity: '7.5' })),
            vulnerabilities: advisories,
          },
        ],
      },
    ],
  });

test("the report says what each vulnerability is and which versions fix it", () => {
  const json = withAdvisories([['A-1'], ['A-2']], [
    advisory('A-1', 'x reads past the end of its input', { x: ['1.0.1', '2.0.3'] }),
    advisory('A-2', 'x can be made to loop for ever', { x: ['1.2.0'] }),
  ]);
  expect(run(json, 1).details).toMatchObject([
    { ids: ['A-1'], summary: 'x reads past the end of its input', fixedIn: ['1.0.1', '2.0.3'] },
    { ids: ['A-2'], summary: 'x can be made to loop for ever', fixedIn: ['1.2.0'] },
  ]);
});

test('versions that fix another package named in the same advisory are left out', () => {
  const json = withAdvisories([['A-1']], [advisory('A-1', 'a flaw in two packages', { y: ['9.9.9'], x: ['1.0.1'] })]);
  expect(run(json, 1).details).toMatchObject([{ fixedIn: ['1.0.1'] }]);
});

test('advisories grouped as one finding share one title and one list of fixes', () => {
  const json = withAdvisories([['A-1', 'B-1']], [
    advisory('A-1', undefined, { x: ['1.0.1'] }),
    advisory('B-1', 'the same flaw, from another database', { x: ['1.0.1', '1.1.0'] }),
  ]);
  expect(run(json, 1).details).toMatchObject([{ summary: 'the same flaw, from another database', fixedIn: ['1.0.1', '1.1.0'] }]);
});

test('a vulnerability with no fixed version says so with an empty list', () => {
  const json = withAdvisories([['A-1']], [{ id: 'A-1', summary: 'no fix yet', affected: [{ package: { name: 'x', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] }]);
  expect(run(json, 1).details).toMatchObject([{ summary: 'no fix yet', fixedIn: [] }]);
});

test('advisory text in an unexpected shape is left out, and the finding still counts', () => {
  const json = withAdvisories([['A-1']], [{ id: 'A-1', summary: { not: 'text' }, affected: 'nothing' }, 'not an advisory']);
  const o = run(json, 1);
  expect(o.check).toMatchObject({ result: 'fail', counts: { high: 1 } });
  expect(o.details).toMatchObject([{ summary: '', fixedIn: [] }]);
});
