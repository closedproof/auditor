import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { beforeEach, expect, test } from 'vitest';
import { stringify } from 'yaml';
import { main } from '../src/cli.ts';
import type { Check } from '../src/types.ts';

const fixtures = fileURLToPath(new URL('./fixtures/', import.meta.url));
const gitlink = '160000 commit 0123456789abcdef0123456789abcdef01234567\tvendor/sync-engine\0';

const env = {
  GITHUB_REPOSITORY: 'acme/notes',
  GITHUB_SHA: 'b'.repeat(40),
  GITHUB_RUN_ID: '42',
  GITHUB_RUN_NUMBER: '7',
  GITHUB_RUN_ATTEMPT: '2',
  GITHUB_EVENT_NAME: 'push',
  GITHUB_WORKFLOW_REF: 'acme/notes/.github/workflows/closedproof.yml@refs/heads/main',
  AUDITOR_REPOSITORY: 'closedproof/auditor',
  AUDITOR_COMMIT: 'a'.repeat(40),
  SUBJECT_COMMIT: 'b'.repeat(40),
  SUBJECT_TREE: 'c'.repeat(40),
  CREATED_AT: '2027-01-02T03:00:00Z',
};

let subject: string;
let raw: string;
let out: string;
const args = () => ['--subject', subject, '--raw', raw, '--out', out];
const results = () => JSON.parse(readFileSync(join(out, 'results.json'), 'utf8'));

beforeEach(() => {
  const root = mkdtempSync(join(tmpdir(), 'closedproof-'));
  [subject, raw, out] = ['subject', 'raw', 'out'].map((d) => join(root, d)) as [string, string, string];
  mkdirSync(subject);
  mkdirSync(raw);
});

/** What the workflow leaves behind after scanning the fake product. */
function fakeProduct() {
  copyFileSync(join(fixtures, 'osv-fake-product.json'), join(raw, 'osv.json'));
  copyFileSync(join(fixtures, 'osv-fake-product.json'), join(raw, 'osv-vendor.json'));
  writeFileSync(join(raw, 'osv.exit'), '1\n');
  writeFileSync(join(raw, 'osv.version'), '2.8.1\n');
  copyFileSync(join(fixtures, 'gitleaks-fake-product.json'), join(raw, 'gitleaks.json'));
  copyFileSync(join(fixtures, 'gitleaks-fake-product.json'), join(raw, 'gitleaks-vendor.json'));
  writeFileSync(join(raw, 'gitleaks.exit'), '0\n');
  writeFileSync(join(raw, 'gitleaks.version'), '8.30.1\n');
  copyFileSync(join(fixtures, 'pnpm-lock-outside.yaml'), join(subject, 'pnpm-lock.yaml'));
  writeFileSync(join(raw, 'tree.txt'), `100644 blob 0123456789abcdef0123456789abcdef01234567\tpackage.json\0${gitlink}`);
  writeFileSync(join(raw, 'unread-merges.txt'), '');
}

test('writes the three files for the fake product', () => {
  fakeProduct();
  expect(main(args(), env)).toBe(0);
  const r = results();
  expect(r.checks.map((c: Check) => c.result)).toEqual(['fail', 'fail', 'fail']);
  expect(r.checks[0].tool).toEqual({ name: 'osv-scanner', version: '2.8.1' });
  expect(r.run).toEqual({
    id: '42',
    number: 7,
    attempt: 2,
    event: 'push',
    callerWorkflow: env.GITHUB_WORKFLOW_REF,
    createdAt: env.CREATED_AT,
  });
  expect(existsSync(join(out, 'report.json'))).toBe(true);
  expect(readFileSync(join(out, 'summary.md'), 'utf8')).toContain('1 found');
});

test("the runs with the vendor's own settings are read from the raw folder", () => {
  fakeProduct();
  writeFileSync(join(raw, 'gitleaks-vendor.json'), '[]');
  writeFileSync(join(raw, 'osv-vendor.json'), '{"results":[]}');
  expect(main(args(), env)).toBe(0);
  expect(results().checks[0]).toMatchObject({ result: 'accepted', counts: { accepted: 5 } });
  expect(results().checks[1]).toMatchObject({ result: 'accepted', summary: '1 found, 1 accepted by the vendor' });
});

test('the lockfile at the top of the repository says which findings are development-only', () => {
  fakeProduct();
  // The scanner names each dependency file by its full path on the machine.
  const osv = readFileSync(join(fixtures, 'osv-fake-product.json'), 'utf8').replaceAll('/subject/', `${subject}/`);
  writeFileSync(join(raw, 'osv.json'), osv);
  writeFileSync(join(raw, 'osv-vendor.json'), osv);
  const at = (version: string) => ({ specifier: version, version });
  const lock = {
    lockfileVersion: '9.0',
    importers: { '.': { dependencies: { lodash: at('4.17.20') }, devDependencies: { minimist: at('1.2.5') } } },
    packages: { 'lodash@4.17.20': { resolution: { integrity: 'sha512-x' } }, 'minimist@1.2.5': { resolution: { integrity: 'sha512-x' } } },
    snapshots: { 'lodash@4.17.20': {}, 'minimist@1.2.5': {} },
  };
  writeFileSync(join(subject, 'pnpm-lock.yaml'), stringify(lock));
  const blob = `100644 blob ${'d'.repeat(40)}`;
  writeFileSync(join(raw, 'tree.txt'), `${blob}\tpackage.json\0${blob}\tpnpm-lock.yaml\0`);
  expect(main(args(), env)).toBe(0);
  expect(results().checks[0]).toMatchObject({
    summary: '1 critical, 2 high, 2 moderate, 1 only in development dependencies',
    counts: { accepted: 0, developmentOnly: 1 },
  });
});

test('scanners that wrote nothing give errors, not passes, and results are still written', () => {
  expect(main(args(), env)).toBe(0);
  expect(results().checks.map((c: Check) => c.result)).toEqual(['error', 'error', 'error']);
});

test('the three checks read their own files', () => {
  fakeProduct();
  writeFileSync(join(subject, '.npmrc'), '@acme:registry=https://npm.acme.example/\n');
  expect(main(args(), env)).toBe(0);
  const r = results();
  expect(r.checks[2].summary).toBe('2 packages and 1 registry come from outside. 1 submodule not audited');
  expect(r.notAudited.map((n: { name: string }) => n.name)).toEqual(['is-number', 'left-pad', 'vendor/sync-engine', '@acme']);
});

test('refuses when the checked-out commit is not the one the run was started for', () => {
  fakeProduct();
  expect(main(args(), { ...env, SUBJECT_COMMIT: 'd'.repeat(40) })).toBe(1);
  expect(existsSync(join(out, 'results.json'))).toBe(false);
});

test('refuses when a required value is missing', () => {
  fakeProduct();
  expect(main(args(), { ...env, AUDITOR_COMMIT: undefined })).toBe(1);
  expect(existsSync(join(out, 'results.json'))).toBe(false);
});

test('refuses when an argument is missing', () => {
  expect(main(['--subject', subject, '--raw', raw], env)).toBe(1);
});

test('each run gives the report a different random value', () => {
  fakeProduct();
  main(args(), env);
  const first = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')).nonce;
  main(args(), env);
  const second = JSON.parse(readFileSync(join(out, 'report.json'), 'utf8')).nonce;
  expect(first).toMatch(/^[0-9a-f]{64}$/);
  expect(second).not.toBe(first);
});

test('a merge the scanner cannot read is passed on to the secrets check', () => {
  fakeProduct();
  writeFileSync(join(raw, 'gitleaks.json'), '[]');
  writeFileSync(join(raw, 'unread-merges.txt'), `${'2'.repeat(40)}\n`);
  expect(main(args(), env)).toBe(0);
  expect(results().checks[1].result).toBe('unsure');
});
