import { expect, test } from 'vitest';
import { stringify } from 'yaml';
import { developmentOnlyPackages } from '../src/development-only.ts';

const HASH = 'a'.repeat(40);
const committed = `100644 blob ${HASH}\tpnpm-lock.yaml\0`;
const dep = (version: string) => ({ specifier: version, version });

/** A lockfile in the shape pnpm writes: what each folder asks for, and what each package pulls in. */
const lockfile = (
  importers: Record<string, unknown>,
  snapshots: Record<string, unknown>,
  lockfileVersion = '9.0',
  packages: Record<string, unknown> = {},
) => {
  // pnpm describes every package once, whatever peers it was installed with. A test
  // passes its own description to change one, or undefined to leave one out.
  const described = Object.fromEntries(Object.keys(snapshots).map((key) => [key.replace(/\(.*$/, ''), { resolution: { integrity: 'sha512-x' } }]));
  return stringify({ lockfileVersion, importers, packages: { ...described, ...packages }, snapshots });
};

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
    {
      '.': { devDependencies: { tool: dep('1.0.0') } },
      'packages/app': { dependencies: { tool: dep('1.0.0'), lib: dep('link:../lib') } },
      'packages/lib': {},
    },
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

test('a dependency installed under another name is followed the way pnpm follows it, not to a decoy', () => {
  // pnpm reads "real@1.0.0" as the package real, whatever else is in the lockfile.
  const lock = lockfile(
    { '.': { dependencies: { alias: dep('real@1.0.0') }, devDependencies: { builder: dep('2.0.0') } } },
    { 'alias@real@1.0.0': {}, 'real@1.0.0': { dependencies: { inner: '1.0.0' } }, 'inner@1.0.0': {}, 'builder@2.0.0': { dependencies: { inner: '1.0.0' } } },
    '9.0',
    { 'alias@real@1.0.0': undefined },
  );
  expect(developmentOnlyPackages(lock, committed)).toEqual(new Set(['builder@2.0.0']));
});

test('a scoped package installed under another name is followed to the real package', () => {
  const lock = lockfile({ '.': { dependencies: { alias: dep('@scope/real@1.0.0') }, devDependencies: { builder: dep('2.0.0') } } }, {
    '@scope/real@1.0.0': {},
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

test('a package that nothing asks for is not called development-only', () => {
  // A lockfile edited by hand could list a shipped package and leave it out of every folder's dependencies.
  const lock = lockfile({ '.': { devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': {}, 'orphan@1.0.0': {} });
  expect(developmentOnlyPackages(lock, committed)).toEqual(new Set(['builder@2.0.0']));
});

test('a package shipped from a download address is known by its real version', () => {
  // The scanner reports both entries as "lib 7.0.0", so the shipped one must not be missed.
  const lock = lockfile(
    { '.': { dependencies: { lib: dep('https://example.com/lib-7.0.0.tgz') }, devDependencies: { builder: dep('2.0.0') } } },
    { 'lib@https://example.com/lib-7.0.0.tgz': {}, 'builder@2.0.0': { dependencies: { lib: '7.0.0' } }, 'lib@7.0.0': {} },
    '9.0',
    { 'lib@https://example.com/lib-7.0.0.tgz': { version: '7.0.0' } },
  );
  expect(developmentOnlyPackages(lock, committed)).toEqual(new Set(['builder@2.0.0']));
});

test.each([
  ['a package from a download address with no version recorded', lockfile(
    { '.': { dependencies: { lib: dep('https://example.com/lib-7.0.0.tgz') } } },
    { 'lib@https://example.com/lib-7.0.0.tgz': {} },
  )],
  ['a dependency group pnpm does not write', lockfile({ '.': { shippedDependencies: { app: dep('1.0.0') }, devDependencies: { builder: dep('2.0.0') } } }, { 'app@1.0.0': {}, 'builder@2.0.0': {} })],
  ['a link to a folder that is not part of the workspace', lockfile({ '.': { dependencies: { lib: dep('link:../elsewhere') }, devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': {} })],
  ['a link inside a package', lockfile({ '.': { dependencies: { app: dep('1.0.0') } } }, { 'app@1.0.0': { dependencies: { lib: 'link:../lib' } } })],
  ['a package entry with a key pnpm does not write', lockfile({ '.': { devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': { shippedDependencies: { app: '1.0.0' } }, 'app@1.0.0': {} })],
  ['a YAML merge key, which pnpm never writes', lockfile({ '.': { devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': {} }, '9.0', { 'builder@2.0.0': { '<<': { version: '3.0.0' } } })],
  ['dependencies written in the wrong section, where pnpm would still follow them', lockfile({ '.': { dependencies: { app: dep('1.0.0') }, devDependencies: { builder: dep('2.0.0') } } }, { 'app@1.0.0': {}, 'builder@2.0.0': {} }, '9.0', { 'app@1.0.0': { dependencies: { builder: '2.0.0' } } })],
  ['a package description that is not a list of fields', lockfile({ '.': { dependencies: { app: dep('1.0.0') } } }, { 'app@1.0.0': {} }, '9.0', { 'app@1.0.0': 'anything' })],
  ['a package that is not described', lockfile({ '.': { dependencies: { app: dep('1.0.0') } } }, { 'app@1.0.0': {} }, '9.0', { 'app@1.0.0': undefined })],
  ['dependencies written in the wrong section of a package nothing asks for', lockfile({ '.': { devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': {} }, '9.0', { 'other@1.0.0': { dependencies: { builder: '2.0.0' } } })],
  ['a package entry with brackets that are not a list of peers', lockfile({ '.': { dependencies: { 'app(x)': dep('1.0.0') } } }, { 'app(x)@1.0.0': {} }, '9.0', { 'app(x)@1.0.0': {}, app: {} })],
  ['an entry whose brackets are not one run of peers at the end', lockfile({ '.': { dependencies: { app: dep('1.0.0(x)y(z)') } } }, { 'app@1.0.0(x)y(z)': {} })],
  ['an entry with an unclosed bracket', lockfile({ '.': { dependencies: { app: dep('1.0.0((x)') } } }, { 'app@1.0.0((x)': {} })],
  ['a description keyed with a list of peers', lockfile({ '.': { devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': {} }, '9.0', { 'other@1.0.0(x)': {} })],
  ['a description nothing asks for, recorded under a different name', lockfile({ '.': { devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': {} }, '9.0', { 'other@1.0.0': { name: 'lodash', version: '4.17.20' } })],
  ['a description whose version holds another package name', lockfile({ '.': { devDependencies: { builder: dep('2.0.0') } } }, { 'builder@2.0.0': {} }, '9.0', { 'alias@real@1.0.0': {} })],
  ['a package recorded under a different name', lockfile({ '.': { dependencies: { harmless: dep('1.0.0') } } }, { 'harmless@1.0.0': {} }, '9.0', { 'harmless@1.0.0': { name: 'lodash', version: '4.17.20' } })],
  ['a package recorded under a different version', lockfile({ '.': { dependencies: { lib: dep('1.0.0') } } }, { 'lib@1.0.0': {} }, '9.0', { 'lib@1.0.0': { version: '2.0.0' } })],
  ['a recorded version that is not a version', lockfile({ '.': { dependencies: { lib: dep('https://example.com/lib.tgz') } } }, { 'lib@https://example.com/lib.tgz': {} }, '9.0', { 'lib@https://example.com/lib.tgz': { version: '' } })],
])('%s means nothing is called development-only', (_name, lock) => {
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
