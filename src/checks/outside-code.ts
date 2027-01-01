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
    const source = fields.tarball ?? fields.url ?? fields.repo ?? fields.directory ?? '';
    found.push({
      kind: fields.gitHosted === true || fields.type === 'git' ? 'git' : 'tarball',
      name: packageName(key),
      source: String(source),
    });
  }
  return found;
}

/**
 * A linked or file dependency never appears under "packages". It is inside the
 * audited commit only if its folder is inside the repository.
 */
function linkedFromOutside(importers: Record<string, unknown>): { outside: Detail[]; hasRegistryDependency: boolean } {
  const outside: Detail[] = [];
  let hasRegistryDependency = false;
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
          hasRegistryDependency = true;
          continue;
        }
        const target = posix.normalize(posix.join(importer, link[1]!));
        if (posix.isAbsolute(link[1]!) || target === '..' || target.startsWith('../')) {
          outside.push({ kind: 'path', name, source: version });
        }
      }
    }
  }
  return { outside, hasRegistryDependency };
}

function readLockfile(pnpmLock: string): { outside: Detail[]; supported: boolean } {
  let lock: unknown;
  try {
    lock = parse(pnpmLock);
  } catch {
    throw new Unreadable();
  }
  if (!isMapping(lock)) throw new Unreadable();
  if (!SUPPORTED_LOCKFILE_VERSIONS.includes(String(lock.lockfileVersion))) return { outside: [], supported: false };

  const importers = lock.importers ?? {};
  const packages = lock.packages;
  if (!isMapping(importers) || (packages !== undefined && !isMapping(packages))) throw new Unreadable();
  const linked = linkedFromOutside(importers);
  // Dependencies are declared but nothing says where they come from.
  if (packages === undefined && linked.hasRegistryDependency) throw new Unreadable();
  return { outside: [...outsidePackages(packages ?? {}), ...linked.outside], supported: true };
}

/** Reads the submodule lines of `git ls-tree -r HEAD`. Git decides what is a submodule. */
function readGitlinks(gitlinks: string): Detail[] {
  return gitlinks
    .split('\n')
    .filter((line) => line.trim() !== '')
    .map((line) => {
      const m = line.match(/^160000 commit ([0-9a-f]{40,64})\t(.+)$/);
      if (!m) throw new Unreadable();
      return { kind: 'submodule', name: m[2]!, source: m[1]! } satisfies Detail;
    });
}

/** Any registry set in .npmrc that is not the public npm registry. */
function otherRegistries(npmrc: string): Detail[] {
  const found: Detail[] = [];
  for (const line of npmrc.split(/\r?\n/)) {
    const m = line.match(/^\s*([^#;=\s][^=]*?)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    const key = m[1]!;
    if (key !== 'registry' && !key.endsWith(':registry')) continue;
    const url = m[2]!.replace(/^["']|["']$/g, '').replace(/\/+$/, '');
    if (url === PUBLIC_REGISTRY) continue;
    found.push({ kind: 'registry', name: key === 'registry' ? 'default registry' : key.slice(0, -':registry'.length), source: url });
  }
  return found;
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
  gitlinks: string | null;
  npmrc: string | null;
  pnpmWorkspace: string | null;
}): CheckOutcome {
  let lock = { outside: [] as Detail[], supported: true };
  if (input.pnpmLock !== null) {
    try {
      lock = readLockfile(input.pnpmLock);
    } catch {
      return outcome('error', 'The lockfile could not be read', []);
    }
  }
  let modules: Detail[];
  try {
    if (input.gitlinks === null) throw new Unreadable();
    modules = readGitlinks(input.gitlinks);
  } catch {
    return outcome('error', 'The list of submodules could not be read', []);
  }

  const details = [...lock.outside, ...modules, ...otherRegistries(input.npmrc ?? '')];
  if (details.length > 0) return outcome('fail', describe(details), details);

  // Nothing was found, but only say "pass" when everything could be read.
  if (input.pnpmLock === null) {
    return outcome('unsure', 'No pnpm lockfile found. Other package managers are not supported yet', []);
  }
  if (!lock.supported) return outcome('unsure', 'This pnpm lockfile version is not supported yet', []);
  if (/registr/i.test(input.pnpmWorkspace ?? '')) {
    return outcome('unsure', 'Registry settings in pnpm-workspace.yaml are not read yet', []);
  }
  return outcome('pass', 'None', []);
}
