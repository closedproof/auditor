import { expect, test } from 'vitest';
import { stringify } from 'yaml';
import { developmentOnlyPackages } from '../src/development-only.ts';

const HASH = 'a'.repeat(40);
const committed = `100644 blob ${HASH}\tpnpm-lock.yaml\0`;
const dep = (version: string) => ({ specifier: version, version });

/** A lockfile in the shape pnpm writes: what each folder asks for, and what each package pulls in. */
const lockfile = (importers: Record<string, unknown>, snapshots: Record<string, unknown>, lockfileVersion = '9.0') =>
  stringify({ lockfileVersion, importers, snapshots });

const product = lockfile(
  { '.': { dependencies: { app: dep('1.0.0') }, devDependencies: { builder: dep('2.0.0') } } },
  {
    'app@1.0.0': { dependencies: { shared: '1.0.0' } },
    'builder@2.0.0': { dependencies: { shared: '1.0.0', 'builder-helper': '3.0.0' } },
    'shared@1.0.0': {},
    'builder-helper@3.0.0': {},
  },
);

test('only packages that no shipped dependency pulls in are development-only', () => {
  expect(developmentOnlyPackages(product, committed)).toEqual(new Set(['builder@2.0.0', 'builder-helper@3.0.0']));
});

test('optional dependencies count as shipped', () => {
  const lock = lockfile({ '.': { optionalDependencies: { extra: dep('1.0.0') }, devDependencies: { builder: dep('2.0.0') } } }, {
    'extra@1.0.0': { optionalDependencies: { deeper: '1.0.0' } },
    'deeper@1.0.0': {},
    'builder@2.0.0': {},
  });
  expect(developmentOnlyPackages(lock, committed)).toEqual(new Set(['builder@2.0.0']));
});

test('a package shipped by any folder of the workspace is not development-only', () => {
  const lock = lockfile(
    { '.': { devDependencies: { tool: dep('1.0.0') } }, 'packages/app': { dependencies: { tool: dep('1.0.0'), lib: dep('link:../lib') } } },
    { 'tool@1.0.0': {} },
  );
  expect(developmentOnlyPackages(lock, committed)).toEqual(new Set());
});

test('a package is followed through the variants pnpm keeps for different peers', () => {
  const lock = lockfile({ '.': { dependencies: { app: dep('1.0.0(peer@1.0.0)') }, devDependencies: { app2: dep('1.0.0') } } }, {
    'app@1.0.0(peer@1.0.0)': { dependencies: { peer: '1.0.0', inner: '1.0.0(peer@1.0.0)' } },
    'inner@1.0.0(peer@1.0.0)': {},
    'inner@1.0.0(peer@2.0.0)': {},
    'peer@1.0.0': {},
    'peer@2.0.0': {},
    'app2@1.0.0': { dependencies: { inner: '1.0.0(peer@2.0.0)', peer: '2.0.0' } },
  });
  // inner@1.0.0 is shipped through one variant, so it is not development-only.
  expect(developmentOnlyPackages(lock, committed)).toEqual(new Set(['app2@1.0.0', 'peer@2.0.0']));
});

test('a dependency installed under another name is followed to the real package', () => {
  const lock = lockfile({ '.': { dependencies: { 'real-legacy': dep('real@1.0.0') }, devDependencies: { builder: dep('2.0.0') } } }, {
    'real@1.0.0': { dependencies: { 'inner-cjs': 'inner@4.0.0' } },
    'inner@4.0.0': {},
    'builder@2.0.0': {},
  });
  expect(developmentOnlyPackages(lock, committed)).toEqual(new Set(['builder@2.0.0']));
});

test('a reference that cannot be followed means nothing is called development-only', () => {
  const lock = lockfile({ '.': { dependencies: { app: dep('1.0.0') }, devDependencies: { builder: dep('2.0.0') } } }, {
    'app@1.0.0': { dependencies: { missing: '9.9.9' } },
    'builder@2.0.0': {},
  });
  expect(developmentOnlyPackages(lock, committed)).toBeNull();
});

test.each([
  ['no lockfile', null],
  ['not YAML', ': : :\n\t- ['],
  ['a lockfile version the auditor does not read', lockfile({ '.': {} }, {}, '6.0')],
  ['no list of folders', stringify({ lockfileVersion: '9.0', snapshots: {} })],
  ['a folder entry that is not a list of dependencies', lockfile({ '.': { devDependencies: 'builder' } }, {})],
])('%s means nothing is called development-only', (_name, lock) => {
  expect(developmentOnlyPackages(lock, committed)).toBeNull();
});

test.each([
  ['a symlink', `120000 blob ${HASH}\tpnpm-lock.yaml\0`],
  ['not in the commit', `100644 blob ${HASH}\tpackage.json\0`],
  ['unknown, because the list of files is missing', null],
])('a lockfile that is %s is not trusted', (_name, tree) => {
  expect(developmentOnlyPackages(product, tree)).toBeNull();
});
