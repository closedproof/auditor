import { posix } from 'node:path';
import { parse } from 'yaml';
import type { CheckOutcome, CheckResult, NotAudited } from '../types.ts';

// The vendor chooses what goes in these files, so every rule here is an allowlist:
// an entry counts as "from the public registry" or "inside the repository" only
// when it is plainly so. Anything not understood is reported, never passed.

interface Detail extends NotAudited {
  source: string;
}

const PUBLIC_REGISTRY = 'https://registry.npmjs.org';
const SUPPORTED_LOCKFILE_VERSIONS = ['9.0'];
const DEPENDENCY_GROUPS = ['dependencies', 'devDependencies', 'optionalDependencies'] as const;
const SETTINGS_FILES = ['pnpm-lock.yaml', '.npmrc', 'pnpm-workspace.yaml'];

/**
 * Two paths that a Mac or Windows machine would treat as the same folder compare
 * equal here, so a symlink cannot be missed by spelling its name another way.
 */
// Lower, upper, then lower again folds letters such as the long s and both sharp s forms.
const samePathKey = (path: string) => path.normalize('NFC').toLowerCase().toUpperCase().toLowerCase().normalize('NFC');

/** Thrown for a file whose shape is not what pnpm or git writes. */
class Unreadable extends Error {}

const isMapping = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function outcome(result: CheckResult, summary: string, details: Detail[]): CheckOutcome {
  const count = (...kinds: NotAudited['kind'][]) => details.filter((d) => kinds.includes(d.kind)).length;
  return {
    check: {
      id: 'code/outside-code',
      title: 'Dependencies come only from the audited commit or a public registry',
      kind: 'rule',
      result,
      summary,
      counts: { packages: count('git', 'tarball', 'path'), submodules: count('submodule'), registries: count('registry') },
      tool: null,
    },
    notAudited: details.map(({ kind, name }) => ({ kind, name })),
    details,
  };
}

/**
 * Addresses go in the private report, which a vendor may hand to a customer. A
 * sign-in name, token or query string in an address must not travel with it.
 */
function safeSource(value: unknown): string {
  const text = String(value ?? '');
  if (!text.includes('://')) return text;
  try {
    const url = new URL(text);
    return `${url.origin}${url.pathname}`.replace(/\/+$/, '');
  } catch {
    return 'an address that could not be read';
  }
}

/** "left-pad@https://..." and "@scope/thing@1.0.0" both name the package before the version. */
function packageName(key: string): string {
  const at = key.indexOf('@', 1);
  return at === -1 ? key : key.slice(0, at);
}

/** True only for the two shapes pnpm writes for a package from the public registry. */
function isFromPublicRegistry(resolution: unknown): boolean {
  if (!isMapping(resolution) || typeof resolution.integrity !== 'string') return false;
  const others = Object.keys(resolution).filter((k) => k !== 'integrity');
  if (others.length === 0) return true;
  return others.length === 1 && others[0] === 'tarball' && String(resolution.tarball).startsWith(`${PUBLIC_REGISTRY}/`);
}

function outsidePackages(packages: Record<string, unknown>): Detail[] {
  const found: Detail[] = [];
  for (const [key, entry] of Object.entries(packages)) {
    const r = isMapping(entry) ? entry.resolution : undefined;
    if (isFromPublicRegistry(r)) continue;
    const fields = isMapping(r) ? r : {};
    found.push({
      kind: fields.gitHosted === true || fields.type === 'git' ? 'git' : 'tarball',
      name: packageName(key),
      source: safeSource(fields.tarball ?? fields.url ?? fields.repo ?? fields.directory),
    });
  }
  return found;
}

/**
 * A linked or file dependency never appears under "packages". It is inside the
 * audited commit only if its folder is inside the repository.
 */
function linkedFromOutside(importers: Record<string, unknown>, packages: Record<string, unknown>, symlinks: Set<string>): Detail[] {
  const outside: Detail[] = [];
  // A folder reached through a symlink can point anywhere on the vendor's machine.
  const throughSymlink = (target: string) => {
    const parts = samePathKey(target).split('/');
    return parts.some((_, i) => symlinks.has(parts.slice(0, i + 1).join('/')));
  };
  for (const [importer, entry] of Object.entries(importers)) {
    if (!isMapping(entry)) throw new Unreadable();
    for (const group of DEPENDENCY_GROUPS) {
      const deps = entry[group];
      if (deps === undefined) continue;
      if (!isMapping(deps)) throw new Unreadable();
      for (const [name, dep] of Object.entries(deps)) {
        const version = isMapping(dep) ? String(dep.version ?? '') : '';
        const link = version.match(/^(?:link|file):(.*)$/);
        if (!link) {
          // Every other dependency must have an entry under "packages" saying where
          // it comes from. Without one, nothing here can vouch for it.
          const plain = version.replace(/\(.*$/, '');
          if (!Object.hasOwn(packages, `${name}@${plain}`) && !Object.hasOwn(packages, plain)) throw new Unreadable();
          continue;
        }
        const target = posix.normalize(posix.join(importer, link[1]!));
        if (posix.isAbsolute(link[1]!) || target === '..' || target.startsWith('../') || throughSymlink(target)) {
          outside.push({ kind: 'path', name, source: safeSource(version) });
        }
      }
    }
  }
  return outside;
}

function readLockfile(pnpmLock: string, symlinks: Set<string>): { outside: Detail[]; supported: boolean } {
  let lock: unknown;
  try {
    lock = parse(pnpmLock);
  } catch {
    throw new Unreadable();
  }
  if (!isMapping(lock)) throw new Unreadable();
  if (!SUPPORTED_LOCKFILE_VERSIONS.includes(String(lock.lockfileVersion))) return { outside: [], supported: false };

  const importers = lock.importers ?? {};
  const packages = lock.packages ?? {};
  if (!isMapping(importers) || !isMapping(packages)) throw new Unreadable();
  return { outside: [...outsidePackages(packages), ...linkedFromOutside(importers, packages, symlinks)], supported: true };
}

/**
 * Reads the output of `git ls-tree -r -z HEAD` and keeps the submodules (mode
 * 160000) and symlinks (mode 120000). Git decides what is a submodule or a
 * symlink, not a file the vendor writes. The -z form ends each entry with a NUL
 * and never puts a path in quotes, so every name arrives exactly as committed.
 */
function readTreeEntries(treeEntries: string): { modules: Detail[]; symlinks: Set<string>; lookalikes: string[] } {
  const modules: Detail[] = [];
  const symlinks = new Set<string>();
  // A file such as ".NPMRC" is a settings file on a Mac or Windows machine, but
  // is not the file the auditor reads.
  const lookalikes: string[] = [];
  const settingsKeys = new Map(SETTINGS_FILES.map((name) => [samePathKey(name), name]));
  if (treeEntries !== '' && !treeEntries.endsWith('\0')) throw new Unreadable();
  for (const record of treeEntries.split('\0').slice(0, -1)) {
    const m = record.match(/^(\d{6}) (blob|commit) ([0-9a-f]{40,64})\t([\s\S]+)$/);
    if (!m) throw new Unreadable();
    if (m[1] === '120000') symlinks.add(samePathKey(m[4]!));
    else if (m[1] === '160000') modules.push({ kind: 'submodule', name: m[4]!, source: m[3]! });
    const settingsName = settingsKeys.get(samePathKey(m[4]!));
    if (settingsName !== undefined && settingsName !== m[4]) lookalikes.push(m[4]!);
  }
  return { modules, symlinks, lookalikes };
}

const unquote = (text: string) => text.trim().replace(/^(["'])(.*)\1$/, '$2').trim();

/**
 * Any registry set in .npmrc that is not the public npm registry. A line that is
 * not a comment and not a plain "key = value" is reported, because npm may read
 * it in a way this does not.
 */
function readNpmrc(npmrc: string): { registries: Detail[]; understood: boolean } {
  const registries: Detail[] = [];
  let understood = true;
  for (const line of npmrc.split(/[\r\n]+/)) {
    if (/^\s*([#;].*)?$/.test(line)) continue;
    const eq = line.indexOf('=');
    const key = eq === -1 ? '' : unquote(line.slice(0, eq));
    // npm reads escapes, ${...} and [] in a key. Only plainly written keys are trusted.
    if (!/^[@A-Za-z0-9_.\/:-]+$/.test(key)) {
      understood = false;
      continue;
    }
    if (key !== 'registry' && !key.endsWith(':registry')) continue;
    const url = unquote(line.slice(eq + 1)).replace(/\/+$/, '');
    if (url === PUBLIC_REGISTRY) continue;
    registries.push({
      kind: 'registry',
      name: key === 'registry' ? 'default registry' : key.slice(0, -':registry'.length),
      source: safeSource(url),
    });
  }
  return { registries, understood };
}

/** True when pnpm-workspace.yaml has a registry setting under any key, or cannot be read. */
function workspaceSetsRegistry(pnpmWorkspace: string): boolean {
  const mentions = (value: unknown): boolean =>
    Array.isArray(value)
      ? value.some(mentions)
      : isMapping(value) && Object.entries(value).some(([key, inner]) => /registr/i.test(key) || mentions(inner));
  try {
    return mentions(parse(pnpmWorkspace));
  } catch {
    return true;
  }
}

function describe(details: Detail[]): string {
  const counts: [number, string, string][] = [
    [details.filter((d) => d.kind === 'git' || d.kind === 'tarball' || d.kind === 'path').length, 'package', 'packages'],
    [details.filter((d) => d.kind === 'submodule').length, 'submodule', 'submodules'],
    [details.filter((d) => d.kind === 'registry').length, 'registry', 'registries'],
  ];
  const parts = counts.filter(([n]) => n > 0).map(([n, one, many]) => `${n} ${n === 1 ? one : many}`);
  const list = parts.length > 1 ? `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}` : parts[0];
  return `${list} ${details.length === 1 ? 'comes' : 'come'} from outside`;
}

export function checkOutsideCode(input: {
  pnpmLock: string | null;
  treeEntries: string | null;
  npmrc: string | null;
  pnpmWorkspace: string | null;
}): CheckOutcome {
  let tree: ReturnType<typeof readTreeEntries>;
  try {
    if (input.treeEntries === null) throw new Unreadable();
    tree = readTreeEntries(input.treeEntries);
  } catch {
    return outcome('error', 'The list of submodules could not be read', []);
  }
  // The auditor reads these files as they sit in the checkout. A symlink could
  // show it one file and show the vendor's own machine another, so a symlinked
  // file is not read at all. Everything else is still checked.
  const isLinked = (name: string) => tree.symlinks.has(samePathKey(name));
  const unlessLinked = (name: string, text: string | null) => (isLinked(name) ? null : text);
  const pnpmLock = unlessLinked('pnpm-lock.yaml', input.pnpmLock);
  const pnpmWorkspace = unlessLinked('pnpm-workspace.yaml', input.pnpmWorkspace);

  let lock = { outside: [] as Detail[], supported: true };
  if (pnpmLock !== null) {
    try {
      lock = readLockfile(pnpmLock, tree.symlinks);
    } catch {
      return outcome('error', 'The lockfile could not be read', []);
    }
  }
  const npmrc = readNpmrc(unlessLinked('.npmrc', input.npmrc) ?? '');

  const details = [...lock.outside, ...tree.modules, ...npmrc.registries];
  if (details.length > 0) return outcome('fail', describe(details), details);

  // Nothing was found, but only say "pass" when everything could be read.
  const linked = SETTINGS_FILES.find(isLinked);
  if (linked) return outcome('unsure', `${linked} is a symlink, which is not followed`, []);
  const lookalike = tree.lookalikes[0];
  if (lookalike !== undefined) {
    const name = SETTINGS_FILES.find((n) => samePathKey(n) === samePathKey(lookalike));
    return outcome('unsure', `${lookalike} could be read as ${name} on some machines, and was not read`, []);
  }
  if (pnpmLock === null) {
    return outcome('unsure', 'No pnpm lockfile found. Other package managers are not supported yet', []);
  }
  if (!lock.supported) return outcome('unsure', 'This pnpm lockfile version is not supported yet', []);
  if (!npmrc.understood) return outcome('unsure', 'A line in .npmrc could not be read', []);
  if (pnpmWorkspace !== null && workspaceSetsRegistry(pnpmWorkspace)) {
    return outcome('unsure', 'Registry settings in pnpm-workspace.yaml are not read yet', []);
  }
  return outcome('pass', 'None', []);
}
