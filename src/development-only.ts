import { parse } from 'yaml';

/** The one lockfile that can mark a package development-only: the one at the top of the repository. */
export const DEVELOPMENT_ONLY_LOCKFILE = 'pnpm-lock.yaml';
const SUPPORTED_LOCKFILE_VERSION = '9.0';
const SHIPPED_GROUPS = ['dependencies', 'optionalDependencies'] as const;

/** Thrown for a lockfile whose shape is not what pnpm writes. */
class Unreadable extends Error {}

const isMapping = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function mapping(value: unknown): Record<string, unknown> {
  if (value === undefined) return {};
  if (!isMapping(value)) throw new Unreadable();
  return value;
}

// pnpm keeps one entry per set of peers: "name@1.0.0(peer@2.0.0)" is the package name@1.0.0.
const withoutPeers = (key: string) => (key.includes('(') ? key.slice(0, key.indexOf('(')) : key);

/**
 * The packages ("name@version") in the pnpm lockfile at the top of the repository
 * that nothing shipped pulls in: they are reached only through devDependencies.
 *
 * This is the vendor's own statement, read from their package files. The auditor
 * cannot see what a build really puts in the product, so these findings are
 * counted apart and never dropped.
 *
 * Null means the lockfile cannot say, and then nothing is called development-only:
 * no lockfile, one the auditor does not read, one that is not an ordinary file in
 * the audited commit, or one with a reference that cannot be followed.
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
    if (!isMapping(lock.importers) || !isMapping(lock.snapshots)) return null;
    const snapshots = lock.snapshots;

    /** The lockfile entry a dependency points at, or null for a folder of the workspace. */
    const entryFor = (name: string, version: unknown): string | null => {
      if (typeof version !== 'string') throw new Unreadable();
      // A folder of the workspace. Its own dependencies are in the list of folders.
      if (version.startsWith('link:')) return null;
      if (Object.hasOwn(snapshots, `${name}@${version}`)) return `${name}@${version}`;
      // Installed under another name: the version is then the real "name@version".
      if (Object.hasOwn(snapshots, version)) return version;
      throw new Unreadable();
    };

    const toVisit: string[] = [];
    for (const importer of Object.values(lock.importers)) {
      if (!isMapping(importer)) throw new Unreadable();
      mapping(importer.devDependencies);
      for (const group of SHIPPED_GROUPS) {
        for (const [name, dependency] of Object.entries(mapping(importer[group]))) {
          if (!isMapping(dependency)) throw new Unreadable();
          const entry = entryFor(name, dependency.version);
          if (entry !== null) toVisit.push(entry);
        }
      }
    }

    const shipped = new Set<string>();
    for (let entry = toVisit.pop(); entry !== undefined; entry = toVisit.pop()) {
      if (shipped.has(entry)) continue;
      shipped.add(entry);
      const snapshot = snapshots[entry];
      if (!isMapping(snapshot)) throw new Unreadable();
      for (const group of SHIPPED_GROUPS) {
        for (const [name, version] of Object.entries(mapping(snapshot[group]))) {
          const next = entryFor(name, version);
          if (next !== null) toVisit.push(next);
        }
      }
    }

    const shippedPackages = new Set([...shipped].map(withoutPeers));
    return new Set(Object.keys(snapshots).map(withoutPeers).filter((key) => !shippedPackages.has(key)));
  } catch {
    return null;
  }
}
