import { posix } from 'node:path';
import { parse } from 'yaml';

/** The one lockfile that can mark a package development-only: the one at the top of the repository. */
export const DEVELOPMENT_ONLY_LOCKFILE = 'pnpm-lock.yaml';
const SUPPORTED_LOCKFILE_VERSION = '9.0';
const SHIPPED_GROUPS = ['dependencies', 'optionalDependencies'] as const;
// The same keys the outside code check allows in a folder's entry.
const IMPORTER_KEYS = ['dependencies', 'devDependencies', 'optionalDependencies', 'dependenciesMeta', 'publishDirectory'];
// Every key pnpm writes for a package in the "snapshots" section.
const SNAPSHOT_KEYS = ['dependencies', 'optionalDependencies', 'transitivePeerDependencies', 'optional'];
// Every key pnpm writes for a package in the "packages" section. pnpm reads the two
// sections as one entry, so dependencies written here would be installed too.
const PACKAGE_KEYS = [
  'resolution',
  'name',
  'version',
  'engines',
  'cpu',
  'os',
  'libc',
  'hasBin',
  'deprecated',
  'peerDependencies',
  'peerDependenciesMeta',
  'bundledDependencies',
];

/** pnpm never writes a YAML merge key. Another reader could take one to mean more than this one does. */
function hasMergeKey(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(hasMergeKey);
  if (!isMapping(value)) return false;
  return Object.hasOwn(value, '<<') || Object.values(value).some(hasMergeKey);
}

/** Thrown for a lockfile whose shape is not what pnpm writes. */
class Unreadable extends Error {}

const isMapping = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function mapping(value: unknown): Record<string, unknown> {
  if (value === undefined) return {};
  if (!isMapping(value)) throw new Unreadable();
  return value;
}

/**
 * Splits a lockfile entry's key. pnpm keeps one entry per set of peers, so
 * "name@1.0.0(peer@2.0.0)" is the package name@1.0.0. Brackets anywhere else are
 * not something pnpm writes, and are refused so that no two readers can split a
 * key differently.
 */
function splitKey(entry: string): { key: string; name: string; version: string } {
  const m = entry.match(/^((@?[^@()\s]+)@([^()\s]+))(\(.*\))?$/);
  if (!m) throw new Unreadable();
  const [, key, name, version] = m as unknown as [string, string, string, string];
  return { key, name, version };
}

/**
 * The packages ("name@version") in the pnpm lockfile at the top of the repository
 * that a devDependency pulls in and nothing shipped does.
 *
 * This is the vendor's own statement, read from their package files. The auditor
 * cannot see what a build really puts in the product, so these findings are
 * counted apart and never dropped.
 *
 * Null means the lockfile cannot say, and then nothing is called development-only:
 * no lockfile, one the auditor does not read, one that is not an ordinary file in
 * the audited commit, or one with anything in it that cannot be followed.
 */
export function developmentOnlyPackages(pnpmLock: string | null, treeEntries: string | null): Set<string> | null {
  if (pnpmLock === null || treeEntries === null) return null;
  // Read only as an ordinary committed file: a symlink could show the auditor one
  // lockfile and the scanner another.
  const committed = treeEntries.split('\0').some((entry) => /^100(644|755) blob [0-9a-f]{40,64}\tpnpm-lock\.yaml$/.test(entry));
  if (!committed) return null;
  try {
    const lock: unknown = parse(pnpmLock);
    if (!isMapping(lock) || String(lock.lockfileVersion) !== SUPPORTED_LOCKFILE_VERSION) return null;
    if (!isMapping(lock.importers) || !isMapping(lock.snapshots) || hasMergeKey(lock)) return null;
    const importers = lock.importers;
    const snapshots = lock.snapshots;
    const packages = mapping(lock.packages);

    /**
     * The lockfile entry a dependency points at, or null for a folder of the workspace,
     * whose own dependencies are read from the list of folders. `folder` is the folder
     * asking, or null when a package is asking.
     */
    const entryFor = (name: string, version: unknown, folder: string | null): string | null => {
      if (typeof version !== 'string') throw new Unreadable();
      if (version.startsWith('link:')) {
        // A link that does not lead to a folder of the workspace leads to code this
        // lockfile says nothing about.
        if (folder === null) throw new Unreadable();
        if (!Object.hasOwn(importers, posix.normalize(posix.join(folder, version.slice('link:'.length))))) throw new Unreadable();
        return null;
      }
      if (Object.hasOwn(snapshots, `${name}@${version}`)) return `${name}@${version}`;
      // Installed under another name: the version is then the real "name@version".
      if (Object.hasOwn(snapshots, version)) return version;
      throw new Unreadable();
    };

    /** Every lockfile entry reached from the given dependency groups of every folder. */
    const reachedFrom = (groups: readonly string[]): Set<string> => {
      const toVisit: string[] = [];
      for (const [folder, importer] of Object.entries(importers)) {
        if (!isMapping(importer)) throw new Unreadable();
        for (const group of groups) {
          for (const [name, dependency] of Object.entries(mapping(importer[group]))) {
            if (!isMapping(dependency)) throw new Unreadable();
            const entry = entryFor(name, dependency.version, folder);
            if (entry !== null) toVisit.push(entry);
          }
        }
      }
      const reached = new Set<string>();
      for (let entry = toVisit.pop(); entry !== undefined; entry = toVisit.pop()) {
        if (reached.has(entry)) continue;
        reached.add(entry);
        const snapshot = snapshots[entry];
        // A key pnpm does not write could hold dependencies that are never followed here.
        if (!isMapping(snapshot) || Object.keys(snapshot).some((key) => !SNAPSHOT_KEYS.includes(key))) throw new Unreadable();
        for (const group of SHIPPED_GROUPS) {
          for (const [name, version] of Object.entries(mapping(snapshot[group]))) {
            const next = entryFor(name, version, null);
            if (next !== null) toVisit.push(next);
          }
        }
      }
      return reached;
    };

    /**
     * The "name@version" the scanner reports for a lockfile entry. An entry fetched
     * from a git repository or a download address is keyed by that address, and its
     * real version is recorded beside it.
     */
    const reportedAs = (entry: string): string => {
      const { key, name, version: inKey } = splitKey(entry);
      // Every package that is reached must be described.
      const recorded = Object.hasOwn(packages, key) ? packages[key] : undefined;
      if (!isMapping(recorded)) throw new Unreadable();
      // The entry may repeat its name and give its version. Anything that disagrees
      // with the key could make the scanner and this reader see two different packages.
      if (recorded.name !== undefined && recorded.name !== name) throw new Unreadable();
      const fromAddress = /[:/]/.test(inKey);
      if (recorded.version === undefined) {
        if (fromAddress) throw new Unreadable();
        return `${name}@${inKey}`;
      }
      if (typeof recorded.version !== 'string' || !/^[0-9A-Za-z.+_-]+$/.test(recorded.version)) throw new Unreadable();
      if (!fromAddress && recorded.version !== inKey) throw new Unreadable();
      return `${name}@${recorded.version}`;
    };

    // Checked for every description, reached or not, so it does not matter which one another reader pairs with an entry.
    for (const described of Object.values(packages)) {
      if (!isMapping(described) || Object.keys(described).some((field) => !PACKAGE_KEYS.includes(field))) throw new Unreadable();
    }
    // A folder entry with a key pnpm does not write could hold dependencies that are never followed here.
    for (const importer of Object.values(importers)) {
      if (!isMapping(importer) || Object.keys(importer).some((key) => !IMPORTER_KEYS.includes(key))) throw new Unreadable();
    }

    const shipped = new Set([...reachedFrom(SHIPPED_GROUPS)].map(reportedAs));
    // Only what a devDependency pulls in can be development-only. A package that
    // nothing asks for is not: a lockfile edited by hand could hide a shipped one that way.
    const development = [...reachedFrom(['devDependencies'])].map(reportedAs);
    return new Set(development.filter((name) => !shipped.has(name)));
  } catch {
    return null;
  }
}
