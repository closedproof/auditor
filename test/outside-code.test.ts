import { readFileSync } from 'node:fs';
import { expect, test } from 'vitest';
import { checkOutsideCode } from '../src/checks/outside-code.ts';

const fixture = (name: string) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const outside = fixture('pnpm-lock-outside.yaml');
const clean = fixture('pnpm-lock-clean.yaml');
// What `git ls-tree -r HEAD` prints for a submodule. Git itself says what is one,
// so a vendor cannot hide a submodule with an oddly written .gitmodules file.
const gitlink = '160000 commit 0123456789abcdef0123456789abcdef01234567\tvendor/sync-engine\0';

const HASH = '0123456789abcdef0123456789abcdef01234567';
const fileAt = (path: string) => `100644 blob ${HASH}\t${path}\0`;
const symlinkAt = (path: string) => `120000 blob ${HASH}\t${path}\0`;
const rootPackage = fileAt('package.json');

type Input = Parameters<typeof checkOutsideCode>[0];
const run = (input: Partial<Input>) =>
  checkOutsideCode({ pnpmLock: clean, treeEntries: '', npmrc: null, pnpmWorkspace: null, ...input });

test('packages from outside fail the check, and a submodule is listed beside them', () => {
  const o = run({ pnpmLock: outside, treeEntries: rootPackage + gitlink });
  expect(o.check).toMatchObject({
    id: 'code/outside-code',
    kind: 'rule',
    result: 'fail',
    tool: null,
    title: 'Dependencies come only from the audited commit or a public registry',
    summary: '2 packages come from outside. 1 submodule not audited',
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

test('a submodule is listed as not audited, and makes a clean result unsure, not a fail', () => {
  expect(run({ treeEntries: gitlink })).toMatchObject({
    check: { result: 'unsure', summary: 'None. 1 submodule not audited', counts: { packages: 0, submodules: 1, registries: 0 } },
    notAudited: [{ kind: 'submodule', name: 'vendor/sync-engine' }],
  });
  const two = gitlink + gitlink.replace('sync-engine', 'docs');
  expect(run({ treeEntries: two }).check.summary).toBe('None. 2 submodules not audited');
  expect(run({ pnpmLock: null, treeEntries: gitlink })).toMatchObject({
    check: { result: 'unsure' },
    notAudited: [{ kind: 'submodule', name: 'vendor/sync-engine' }],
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
  expect(run({ treeEntries: null }).check).toMatchObject({
    result: 'error',
    summary: 'The list of submodules could not be read',
  });
  expect(run({ treeEntries: 'garbage line\n' }).check.result).toBe('error');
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

const linked = (version: string, importer = '.') =>
  `lockfileVersion: '9.0'\nimporters:\n  ${importer}:\n    dependencies:\n      shared:\n        specifier: ${version}\n        version: ${version}\n`;
const appAndShared = fileAt('packages/app/package.json') + fileAt('packages/shared/package.json');

test('a linked folder outside the repository is outside code', () => {
  expect(run({ pnpmLock: linked('link:../shared'), treeEntries: rootPackage })).toMatchObject({
    check: { result: 'fail', summary: '1 package comes from outside' },
    notAudited: [{ kind: 'path', name: 'shared' }],
  });
  expect(run({ pnpmLock: linked('file:/opt/shared'), treeEntries: rootPackage }).check.result).toBe('fail');
  expect(run({ pnpmLock: linked('link:../../../shared', 'packages/app'), treeEntries: appAndShared }).check.result).toBe('fail');
  expect(run({ pnpmLock: linked('link:D:/libs/shared'), treeEntries: rootPackage }).check.result).toBe('fail');
  expect(run({ pnpmLock: linked('link:..\\shared', 'packages/app'), treeEntries: appAndShared }).check.result).toBe('fail');
});

test('a linked folder counts as inside only when its package.json is in the audited commit', () => {
  expect(run({ pnpmLock: linked('link:../shared', 'packages/app'), treeEntries: appAndShared }).check.result).toBe('pass');
  expect(run({ pnpmLock: linked('link:packages/shared'), treeEntries: rootPackage + appAndShared }).check.result).toBe('pass');
  // The folder is on the vendor's build machine but was never committed.
  expect(run({ pnpmLock: linked('link:private-lib'), treeEntries: rootPackage })).toMatchObject({
    check: { result: 'fail', summary: '1 package comes from outside' },
    notAudited: [{ kind: 'path', name: 'shared' }],
  });
  // Its package.json is a symlink, so the real file is somewhere else.
  const throughLink = rootPackage + symlinkAt('packages/shared/package.json');
  expect(run({ pnpmLock: linked('link:packages/shared'), treeEntries: throughLink }).check.result).toBe('fail');
  // The folder itself is a symlink.
  expect(run({ pnpmLock: linked('link:packages/shared'), treeEntries: rootPackage + symlinkAt('packages/shared') }).check.result).toBe('fail');
});

test('a workspace package that is not in the audited commit is outside code', () => {
  const lock = `lockfileVersion: '9.0'\nimporters:\n  .: {}\n  packages/hidden: {}\n`;
  expect(run({ pnpmLock: lock, treeEntries: rootPackage })).toMatchObject({
    check: { result: 'fail', summary: '1 package comes from outside' },
    notAudited: [{ kind: 'path', name: 'packages/hidden' }],
  });
  expect(run({ pnpmLock: lock, treeEntries: rootPackage + fileAt('packages/hidden/package.json') }).check.result).toBe('pass');
});

test('a key in a workspace package entry that is not understood is an error', () => {
  const lock = (key: string) => `lockfileVersion: '9.0'\nimporters:\n  .:\n    ${key}: {}\n`;
  expect(run({ pnpmLock: lock('surprise'), treeEntries: rootPackage }).check).toMatchObject({
    result: 'error',
    summary: 'The lockfile could not be read',
  });
  expect(run({ pnpmLock: lock('"<<"'), treeEntries: rootPackage }).check.result).toBe('error');
  expect(run({ pnpmLock: lock('dependenciesMeta'), treeEntries: rootPackage }).check.result).toBe('pass');
});

test('a symlink named like a settings file in another case does not stop the real file being read', () => {
  const o = run({ pnpmLock: outside, treeEntries: rootPackage + symlinkAt('PNPM-LOCK.YAML') });
  expect(o.check).toMatchObject({ result: 'fail', summary: '2 packages come from outside' });
  expect(run({ treeEntries: symlinkAt('PNPM-LOCK.YAML') }).check.result).toBe('unsure');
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
  const o = run({ pnpmLock: outside, treeEntries: rootPackage + gitlink, npmrc: '@acme:registry=https://npm.acme.example/\n' });
  expect(o.check.summary).toBe('2 packages and 1 registry come from outside. 1 submodule not audited');
});

// The cases below are ways a vendor could word a file so a naive reader misses it.

test('a registry key written with quotes, or on an old Mac line ending, is still seen', () => {
  expect(run({ npmrc: '"registry"=https://npm.acme.example\n' }).check.result).toBe('fail');
  expect(run({ npmrc: "'@acme:registry' = https://npm.acme.example\n" }).notAudited).toEqual([
    { kind: 'registry', name: '@acme' },
  ]);
  expect(run({ npmrc: 'save-exact=true\rregistry=https://npm.acme.example\r' }).check.result).toBe('fail');
});

test('a line in .npmrc that is not a setting makes the check unsure', () => {
  expect(run({ npmrc: '[section]\nsave-exact=true\n' }).check).toMatchObject({
    result: 'unsure',
    summary: 'A line in .npmrc could not be read',
  });
  expect(run({ npmrc: '; a comment\n# another\n\nsave-exact=true\n' }).check.result).toBe('pass');
});

test('a dependency with no entry saying where it comes from is an error', () => {
  const lock = (packages: string) =>
    `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      thing:\n        specifier: ^1.0.0\n        version: 1.0.0(peer@2.0.0)\n      other:\n        specifier: npm:renamed@3.0.0\n        version: renamed@3.0.0\npackages:\n${packages}`;
  const entry = (key: string) => `  ${key}:\n    resolution: {integrity: sha512-abc}\n`;
  expect(run({ pnpmLock: lock(entry('thing@1.0.0') + entry('renamed@3.0.0')), treeEntries: rootPackage }).check.result).toBe('pass');
  expect(run({ pnpmLock: lock(entry('renamed@3.0.0')), treeEntries: rootPackage }).check).toMatchObject({
    result: 'error',
    summary: 'The lockfile could not be read',
  });
});

test("the auditor's own lockfile is read without trouble", () => {
  const own = readFileSync(new URL('../pnpm-lock.yaml', import.meta.url), 'utf8');
  expect(run({ pnpmLock: own, treeEntries: rootPackage }).check).toMatchObject({ result: 'pass', summary: 'None' });
});

test('registry settings in the workspace file are found however the key is written', () => {
  const unsure = (pnpmWorkspace: string) => run({ pnpmWorkspace }).check.result;
  expect(unsure('"r\\u0065gistries":\n  default: https://npm.acme.example\n')).toBe('unsure');
  expect(unsure('settings:\n  registry: https://npm.acme.example\n')).toBe('unsure');
  expect(unsure('packages: [unclosed')).toBe('unsure');
  expect(unsure('packages:\n  - registry-tools\n')).toBe('pass');
});

test('addresses are recorded without any sign-in details', () => {
  const o = run({
    npmrc: 'registry=https://user:tok3n@npm.acme.example/path/?auth=tok3n\n',
    pnpmLock: `lockfileVersion: '9.0'\npackages:\n  thing@1.0.0:\n    resolution: {integrity: sha512-abc, tarball: 'https://user:tok3n@dl.acme.example/thing.tgz?key=tok3n'}\n`,
  });
  expect(o.details).toEqual([
    { kind: 'tarball', name: 'thing', source: 'https://dl.acme.example/thing.tgz' },
    { kind: 'registry', name: 'default registry', source: 'https://npm.acme.example/path' },
  ]);
  expect(JSON.stringify(o)).not.toContain('tok3n');
});


test('the whole list from git is read, and ordinary files in it are ignored', () => {
  const whole = `100644 blob ${HASH}\tREADME.md\0${gitlink}100755 blob ${HASH}\tbin/run\0`;
  expect(run({ treeEntries: whole }).check).toMatchObject({ result: 'unsure', summary: 'None. 1 submodule not audited' });
  expect(run({ treeEntries: `100644 blob ${HASH}\tREADME.md\0` }).check.result).toBe('pass');
  expect(run({ treeEntries: symlinkAt('docs/line\nbreak') }).check.result).toBe('pass');
});

test('a list that is not in the form asked of git is an error', () => {
  const byLine = `160000 commit ${HASH}\tvendor/sync-engine\n`;
  expect(run({ treeEntries: byLine }).check.result).toBe('error');
  expect(run({ treeEntries: `100644 blob ${HASH}\tREADME.md\0half a record` }).check.result).toBe('error');
});

test('a settings file that is a symlink is not followed, so the check is unsure', () => {
  for (const name of ['pnpm-lock.yaml', '.npmrc', 'pnpm-workspace.yaml']) {
    expect(run({ treeEntries: symlinkAt(name) }).check).toMatchObject({
      result: 'unsure',
      summary: `${name} is a symlink, which is not followed`,
    });
  }
  expect(run({ treeEntries: symlinkAt('docs/.npmrc') }).check.result).toBe('pass');
});

test('a key in .npmrc written in a way npm may read differently makes the check unsure', () => {
  const result = (npmrc: string) => run({ npmrc }).check.result;
  expect(result('reg\\istry=https://npm.acme.example\n')).toBe('unsure');
  expect(result('${REG}=https://npm.acme.example\n')).toBe('unsure');
  expect(result('registry[]=https://npm.acme.example\n')).toBe('unsure');
  expect(result('re"gis"try=https://npm.acme.example\n')).toBe('unsure');
  expect(result('//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n@acme:registry=https://registry.npmjs.org/\nsave-exact=true\n')).toBe('pass');
});

test('a dependency cannot borrow a built-in name to look as if it has an entry', () => {
  const lock = (version: string) =>
    `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      thing:\n        specifier: '*'\n        version: ${version}\n`;
  expect(run({ pnpmLock: lock('constructor') }).check.result).toBe('error');
  expect(run({ pnpmLock: lock('toString') }).check.result).toBe('error');
});

test('a symlinked settings file does not hide what else was found', () => {
  expect(run({ pnpmLock: outside, treeEntries: rootPackage + symlinkAt('.npmrc') }).check).toMatchObject({
    result: 'fail',
    summary: '2 packages come from outside',
  });
  const o = run({ treeEntries: symlinkAt('pnpm-lock.yaml'), npmrc: 'registry=https://npm.acme.example/\n' });
  expect(o.check).toMatchObject({ result: 'fail', summary: '1 registry comes from outside' });
});

test('a symlinked settings file is not read', () => {
  const o = run({ treeEntries: symlinkAt('.npmrc'), npmrc: 'registry=https://npm.acme.example/\n' });
  expect(o.check).toMatchObject({ result: 'unsure', summary: '.npmrc is a symlink, which is not followed' });
  expect(o.notAudited).toEqual([]);
});

test('a settings file named in another case is not read, so the check is unsure', () => {
  const file = (path: string) => `100644 blob ${HASH}\t${path}\0`;
  expect(run({ treeEntries: file('.NPMRC') }).check).toMatchObject({
    result: 'unsure',
    summary: '.NPMRC could be read as .npmrc on some machines, and was not read',
  });
  expect(run({ treeEntries: file('Pnpm-Lock.yaml') }).check.result).toBe('unsure');
  expect(run({ treeEntries: file('.npmrc') + file('docs/.NPMRC') }).check.result).toBe('pass');
});


test('an absolute link target is outside code even when a folder of the same name is committed', () => {
  const fails = (version: string, decoy: string, importer = '.') =>
    expect(run({ pnpmLock: linked(version, importer), treeEntries: rootPackage + appAndShared + fileAt(decoy) }).check.result).toBe('fail');
  fails('file:/opt/shared', 'opt/shared/package.json');
  fails('link:D:/libs/shared', 'D:/libs/shared/package.json');
  fails('link:..\\shared', 'packages/app/..\\shared/package.json', 'packages/app');
  fails('link:\\\\server\\share', '\\\\server\\share/package.json');
});

test('a workspace package with an absolute path is outside code', () => {
  const lock = `lockfileVersion: '9.0'\nimporters:\n  /opt/hidden: {}\n`;
  expect(run({ pnpmLock: lock, treeEntries: fileAt('opt/hidden/package.json') }).check.result).toBe('fail');
});

test('a linked folder is outside code when a symlink has the same name in another spelling', () => {
  const fails = (target: string, symlink: string) =>
    expect(
      run({
        pnpmLock: linked(`link:${target}`),
        treeEntries: rootPackage + fileAt(`${target}/package.json`) + symlinkAt(symlink),
      }).check.result,
    ).toBe('fail');
  fails('packages/Shared', 'packages/shared');
  fails('packages/stra\u00dfe', 'packages/STRASSE');
  fails('packages/sh\u00e4red/lib', 'packages/sha\u0308red');
  expect(
    run({ pnpmLock: linked('link:packages/shared'), treeEntries: rootPackage + appAndShared + symlinkAt('docs/latest') }).check.result,
  ).toBe('pass');
});
