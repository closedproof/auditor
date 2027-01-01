import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { checkOutsideCode } from '../src/checks/outside-code.ts';

const fixture = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const outside = fixture('pnpm-lock-outside.yaml');
const clean = fixture('pnpm-lock-clean.yaml');
const modules =
  '[submodule "vendor/sync-engine"]\n\tpath = vendor/sync-engine\n\turl = https://github.com/acme-notes/sync-engine.git\n';

test('lists packages and submodules that come from outside, and fails', () => {
  const o = checkOutsideCode({ pnpmLock: outside, gitmodules: modules });
  expect(o.check).toMatchObject({
    id: 'code/outside-code',
    kind: 'rule',
    result: 'fail',
    tool: null,
    title: 'Dependencies come only from the audited commit or a public registry',
    summary: '2 packages and 1 submodule come from outside',
    counts: { packages: 2, submodules: 1 },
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
    source: 'https://github.com/acme-notes/sync-engine.git',
  });
});

test('registry-only dependencies pass', () => {
  expect(checkOutsideCode({ pnpmLock: clean, gitmodules: null }).check).toMatchObject({
    result: 'pass',
    summary: 'None',
    counts: { packages: 0, submodules: 0 },
  });
});

test('no pnpm lockfile is unsure', () => {
  expect(checkOutsideCode({ pnpmLock: null, gitmodules: null }).check).toMatchObject({
    result: 'unsure',
    summary: 'No pnpm lockfile found. Other package managers are not supported yet',
  });
});

test('a submodule alone still fails', () => {
  expect(checkOutsideCode({ pnpmLock: null, gitmodules: modules }).check).toMatchObject({
    result: 'fail',
    summary: '1 submodule comes from outside',
  });
});

test('one package reads in the singular', () => {
  const one = outside.replace(/\n  left-pad@[\s\S]*?version: 1\.3\.0\n/, '\n');
  expect(checkOutsideCode({ pnpmLock: one, gitmodules: null }).check.summary).toBe('1 package comes from outside');
});

test('a lockfile that cannot be read is an error', () => {
  expect(checkOutsideCode({ pnpmLock: 'packages: [unclosed', gitmodules: null }).check).toMatchObject({
    result: 'error',
    summary: 'The lockfile could not be read',
  });
});
