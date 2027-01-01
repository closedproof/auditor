import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { checkOutsideCode } from '../src/checks/outside-code.ts';

const fixture = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const outside = fixture('pnpm-lock-outside.yaml');
const clean = fixture('pnpm-lock-clean.yaml');
// What `git ls-tree -r HEAD` prints for a submodule. Git itself says what is one,
// so a vendor cannot hide a submodule with an oddly written .gitmodules file.
const gitlink = '160000 commit 0123456789abcdef0123456789abcdef01234567\tvendor/sync-engine\n';

type Input = Parameters<typeof checkOutsideCode>[0];
const run = (input: Partial<Input>) =>
  checkOutsideCode({ pnpmLock: clean, gitlinks: '', npmrc: null, pnpmWorkspace: null, ...input });

test('lists packages and submodules that come from outside, and fails', () => {
  const o = run({ pnpmLock: outside, gitlinks: gitlink });
  expect(o.check).toMatchObject({
    id: 'code/outside-code',
    kind: 'rule',
    result: 'fail',
    tool: null,
    title: 'Dependencies come only from the audited commit or a public registry',
    summary: '2 packages and 1 submodule come from outside',
    counts: { packages: 2, submodules: 1, registries: 0 },
  });
  expect(o.notAudited).toEqual([
    { kind: 'tarball', name: 'is-number' },
    { kind: 'git', name: 'left-pad' },
    { kind: 'submodule', name: 'vendor/sync-engine' },
  ]);
  expect(o.details[1]).toEqual({
    kind: 'git',
    name: 'left-pad',
    source: 'https://codeload.github.com/left-pad/left-pad/tar.gz/ff8e7ba8b4122829cf66125ca8445cac7f073bce',
  });
  expect(o.details[2]).toEqual({
    kind: 'submodule',
    name: 'vendor/sync-engine',
    source: '0123456789abcdef0123456789abcdef01234567',
  });
});

test('registry-only dependencies pass', () => {
  expect(run({}).check).toMatchObject({
    result: 'pass',
    summary: 'None',
    counts: { packages: 0, submodules: 0, registries: 0 },
  });
});

test('no pnpm lockfile is unsure', () => {
  expect(run({ pnpmLock: null }).check).toMatchObject({
    result: 'unsure',
    summary: 'No pnpm lockfile found. Other package managers are not supported yet',
  });
});

test('a submodule alone still fails', () => {
  expect(run({ pnpmLock: null, gitlinks: gitlink }).check).toMatchObject({
    result: 'fail',
    summary: '1 submodule comes from outside',
  });
});

test('one package reads in the singular', () => {
  const one = outside.replace(/\n  left-pad@[\s\S]*?version: 1\.3\.0\n/, '\n');
  expect(run({ pnpmLock: one }).check.summary).toBe('1 package comes from outside');
});

test('a lockfile that cannot be read is an error', () => {
  expect(run({ pnpmLock: 'packages: [unclosed' }).check).toMatchObject({
    result: 'error',
    summary: 'The lockfile could not be read',
  });
});

test.each([["lockfileVersion: '9.0'\npackages:\n  - a\n"], ['just a string'], ["lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: 4.17.20\n        version: 4.17.20\n"]])(
  'a lockfile of the wrong shape is an error, never a pass',
  (pnpmLock) => {
    expect(run({ pnpmLock }).check.result).toBe('error');
  },
);

test('a missing submodule list is an error, never a pass', () => {
  expect(run({ gitlinks: null }).check).toMatchObject({
    result: 'error',
    summary: 'The list of submodules could not be read',
  });
  expect(run({ gitlinks: 'garbage line\n' }).check.result).toBe('error');
});

test('only a plain registry entry counts as from the registry', () => {
  const lock = (resolution: string) => `lockfileVersion: '9.0'\npackages:\n  thing@1.0.0:\n    resolution: ${resolution}\n`;
  const kindOf = (resolution: string) => run({ pnpmLock: lock(resolution) }).notAudited[0]?.kind;
  expect(kindOf('{integrity: sha512-abc}')).toBeUndefined();
  expect(kindOf('{integrity: sha512-abc, tarball: https://registry.npmjs.org/thing/-/thing-1.0.0.tgz}')).toBeUndefined();
  expect(kindOf('{integrity: sha512-abc, tarball: https://npm.example.com/thing-1.0.0.tgz}')).toBe('tarball');
  expect(kindOf('{type: git, repo: https://example.com/thing.git, commit: abc}')).toBe('git');
  expect(kindOf('{type: something-new, integrity: sha512-abc}')).toBe('tarball');
  expect(kindOf('{url: https://example.com/thing.tgz}')).toBe('tarball');
  expect(kindOf('{directory: ../thing, type: directory}')).toBe('tarball');
  expect(kindOf('{}')).toBe('tarball');
  expect(run({ pnpmLock: `lockfileVersion: '9.0'\npackages:\n  thing@1.0.0: {}\n` }).notAudited[0]?.kind).toBe('tarball');
});

test('a linked folder outside the repository is outside code', () => {
  const lock = (version: string, importer = '.') =>
    `lockfileVersion: '9.0'\nimporters:\n  ${importer}:\n    dependencies:\n      shared:\n        specifier: ${version}\n        version: ${version}\n`;
  expect(run({ pnpmLock: lock('link:../shared') })).toMatchObject({
    check: { result: 'fail', summary: '1 package comes from outside' },
    notAudited: [{ kind: 'path', name: 'shared' }],
  });
  expect(run({ pnpmLock: lock('file:/opt/shared') }).check.result).toBe('fail');
  expect(run({ pnpmLock: lock('link:../../../shared', 'packages/app') }).check.result).toBe('fail');
  expect(run({ pnpmLock: lock('link:../shared', 'packages/app') }).check.result).toBe('pass');
  expect(run({ pnpmLock: lock('link:packages/shared') }).check.result).toBe('pass');
});

test('a lockfile version that is not understood is unsure', () => {
  expect(run({ pnpmLock: "lockfileVersion: '6.0'\npackages: {}\n" }).check).toMatchObject({
    result: 'unsure',
    summary: 'This pnpm lockfile version is not supported yet',
  });
});

test('a registry that is not the public one is outside code', () => {
  const npmrc = '# settings\nminimum-release-age=10080\nregistry=https://registry.npmjs.org/\n@acme:registry = "https://npm.acme.example/"\n';
  const o = run({ npmrc });
  expect(o.check).toMatchObject({
    result: 'fail',
    summary: '1 registry comes from outside',
    counts: { packages: 0, submodules: 0, registries: 1 },
  });
  expect(o.notAudited).toEqual([{ kind: 'registry', name: '@acme' }]);
  expect(run({ npmrc: 'registry=https://npm.acme.example\n' }).notAudited).toEqual([
    { kind: 'registry', name: 'default registry' },
  ]);
  expect(run({ npmrc: 'registry=${NPM_REGISTRY}\n' }).check.result).toBe('fail');
  expect(run({ npmrc: 'minimum-release-age=10080\n' }).check.result).toBe('pass');
});

test('registry settings in the workspace file are not read yet, so the check is unsure', () => {
  expect(run({ pnpmWorkspace: 'packages:\n  - packages/*\nregistries:\n  default: https://npm.acme.example\n' }).check).toMatchObject({
    result: 'unsure',
    summary: 'Registry settings in pnpm-workspace.yaml are not read yet',
  });
  expect(run({ pnpmWorkspace: 'packages:\n  - packages/*\n' }).check.result).toBe('pass');
});

test('everything found is listed together', () => {
  const o = run({ pnpmLock: outside, gitlinks: gitlink, npmrc: '@acme:registry=https://npm.acme.example/\n' });
  expect(o.check.summary).toBe('2 packages, 1 submodule and 1 registry come from outside');
});
