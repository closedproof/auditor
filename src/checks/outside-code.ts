import { parse } from 'yaml';
import type { CheckOutcome, CheckResult, NotAudited } from '../types.ts';

interface Detail extends NotAudited {
  source: string;
}

interface Resolution {
  tarball?: string;
  type?: string;
  repo?: string;
  directory?: string;
  gitHosted?: boolean;
}

function outcome(result: CheckResult, summary: string, details: Detail[]): CheckOutcome {
  return {
    check: {
      id: 'code/outside-code',
      title: 'Dependencies come only from the audited commit or a public registry',
      kind: 'rule',
      result,
      summary,
      counts: {
        packages: details.filter((d) => d.kind !== 'submodule').length,
        submodules: details.filter((d) => d.kind === 'submodule').length,
      },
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

/**
 * A registry package has only an integrity hash in its resolution. Anything pnpm
 * had to be told where to fetch (a tarball address, a git repo, a folder) came
 * from somewhere this audit did not read.
 */
function outsidePackages(pnpmLock: string): Detail[] {
  const lock = parse(pnpmLock) as { packages?: Record<string, { resolution?: Resolution }> } | null;
  if (lock === null || typeof lock !== 'object') throw new Error('not a lockfile');
  const found: Detail[] = [];
  for (const [key, entry] of Object.entries(lock.packages ?? {})) {
    const r = entry?.resolution ?? {};
    const isGit = r.gitHosted === true || r.type === 'git';
    if (!isGit && r.tarball === undefined && r.directory === undefined) continue;
    found.push({
      kind: isGit ? 'git' : 'tarball',
      name: packageName(key),
      source: r.tarball ?? r.repo ?? r.directory ?? '',
    });
  }
  return found;
}

function submodules(gitmodules: string): Detail[] {
  const found: Detail[] = [];
  let current: Detail | null = null;
  for (const line of gitmodules.split(/\r?\n/)) {
    const section = line.match(/^\s*\[submodule\s+"(.+)"\]\s*$/);
    if (section) {
      current = { kind: 'submodule', name: section[1]!, source: '' };
      found.push(current);
      continue;
    }
    const pair = line.match(/^\s*(path|url)\s*=\s*(.+?)\s*$/);
    if (!pair || !current) continue;
    if (pair[1] === 'path') current.name = pair[2]!;
    else current.source = pair[2]!;
  }
  return found;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

export function checkOutsideCode(input: { pnpmLock: string | null; gitmodules: string | null }): CheckOutcome {
  let packages: Detail[] = [];
  if (input.pnpmLock !== null) {
    try {
      packages = outsidePackages(input.pnpmLock);
    } catch {
      return outcome('error', 'The lockfile could not be read', []);
    }
  }
  const modules = input.gitmodules === null ? [] : submodules(input.gitmodules);
  const details = [...packages, ...modules];

  if (details.length > 0) {
    const parts = [];
    if (packages.length > 0) parts.push(plural(packages.length, 'package'));
    if (modules.length > 0) parts.push(plural(modules.length, 'submodule'));
    const verb = details.length === 1 ? 'comes' : 'come';
    return outcome('fail', `${parts.join(' and ')} ${verb} from outside`, details);
  }
  if (input.pnpmLock === null) {
    return outcome('unsure', 'No pnpm lockfile found. Other package managers are not supported yet', []);
  }
  return outcome('pass', 'None', []);
}
