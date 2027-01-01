import { DEVELOPMENT_ONLY_LOCKFILE } from '../development-only.ts';
import type { CheckOutcome, CheckResult, ScannerInput } from '../types.ts';

export type Severity = 'critical' | 'high' | 'moderate' | 'low' | 'unknown';

const ORDER: Severity[] = ['critical', 'high', 'moderate', 'low', 'unknown'];

// osv-scanner exit codes: 0 nothing found, 1 vulnerabilities found,
// 128 no dependency files found. Anything else means it did not finish.
const NO_DEPENDENCY_FILES = 128;

export function severityOf(score: string): Severity {
  const n = Number.parseFloat(score);
  if (!Number.isFinite(n) || n <= 0) return 'unknown';
  if (n >= 9) return 'critical';
  if (n >= 7) return 'high';
  if (n >= 4) return 'moderate';
  return 'low';
}

interface OsvPackage {
  package: { name: string; version: string; ecosystem?: string };
  groups?: { ids: string[]; max_severity?: string }[];
  /** The advisories themselves. Text from the advisory database, so every part is checked before use. */
  vulnerabilities?: { id: string }[];
}

const isMapping = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const listOf = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

/**
 * What the advisories behind one finding say: a title, and every version of this
 * package they name as fixed. Which of those versions suits the vendor is for the
 * vendor to judge. Anything in an unexpected shape is left out.
 */
function advisoryText(pkg: OsvPackage, ids: string[]): { summary: string; fixedIn: string[] } {
  let summary = '';
  const fixedIn: string[] = [];
  for (const advisory of listOf(pkg.vulnerabilities)) {
    if (!isMapping(advisory) || typeof advisory.id !== 'string' || !ids.includes(advisory.id)) continue;
    if (summary === '' && typeof advisory.summary === 'string') summary = advisory.summary;
    for (const affected of listOf(advisory.affected)) {
      // One advisory can cover several packages, each with fixes of its own.
      if (!isMapping(affected) || !isMapping(affected.package) || affected.package.name !== pkg.package.name) continue;
      if (pkg.package.ecosystem !== undefined && affected.package.ecosystem !== pkg.package.ecosystem) continue;
      for (const range of listOf(affected.ranges)) {
        // A GIT range names commits, not versions.
        if (!isMapping(range) || range.type === 'GIT') continue;
        for (const event of listOf(range.events)) {
          if (isMapping(event) && typeof event.fixed === 'string' && !fixedIn.includes(event.fixed)) fixedIn.push(event.fixed);
        }
      }
    }
  }
  return { summary, fixedIn };
}

interface OsvOutput {
  results: { source?: { path?: string }; packages?: OsvPackage[] }[];
}

type Counts = Record<Severity | 'accepted' | 'developmentOnly', number>;

interface Detail {
  package: string;
  version: string;
  ids: string[];
  severity: Severity;
  score: string;
  files: string[];
  accepted: boolean;
  developmentOnly: boolean;
  summary: string;
  fixedIn: string[];
}

function parse(json: string | null): OsvOutput | null {
  try {
    const parsed = JSON.parse(json ?? '');
    return Array.isArray(parsed?.results) ? parsed : null;
  } catch {
    return null;
  }
}

// Findings normally arrive grouped. If a package lists vulnerabilities with no
// groups, each one is its own group, so a change in the scanner's output cannot hide them.
const groupsOf = (pkg: OsvPackage) => (pkg.groups?.length ? pkg.groups : (pkg.vulnerabilities ?? []).map((v) => ({ ids: [v.id], max_severity: '' })));

// JSON.stringify keeps the parts apart whatever characters a name holds.
const packageKey = (pkg: OsvPackage) => JSON.stringify([pkg.package.ecosystem ?? '', pkg.package.name, pkg.package.version]);

/** Every advisory the scanner still reported, per package, when it ran with the vendor's own settings. */
function reportedWithVendorSettings(vendorJson: string | null): Map<string, Set<string>> | null {
  const parsed = parse(vendorJson);
  if (parsed === null) return null;
  const reported = new Map<string, Set<string>>();
  for (const source of parsed.results) {
    for (const pkg of source.packages ?? []) {
      const ids = reported.get(packageKey(pkg)) ?? new Set<string>();
      for (const group of groupsOf(pkg)) for (const id of group.ids) ids.add(id);
      reported.set(packageKey(pkg), ids);
    }
  }
  return reported;
}

function outcome(result: CheckResult, summary: string, version: string, counts: Counts, details: unknown[]): CheckOutcome {
  return {
    check: {
      id: 'code/dependency-vulnerabilities',
      title: 'No known vulnerabilities in dependencies',
      kind: 'rule',
      result,
      summary,
      counts,
      tool: { name: 'osv-scanner', version },
    },
    notAudited: [],
    details,
  };
}

/**
 * The scanner runs twice. `json` is the run with the auditor's settings, which
 * reports everything. `vendorJson` is the run with the vendor's own settings.
 * What only the first run reports is what the vendor accepted: it is counted
 * and published, never hidden. If the vendor's run cannot be read, nothing is
 * accepted.
 *
 * `root` is the folder that was scanned, so files can be named from its top.
 *
 * `developmentOnly` is the packages the vendor's pnpm lockfile marks as used in
 * development only (see development-only.ts). A finding in one of them is counted
 * apart, unless another dependency file lists the package too.
 */
export function checkVulnerabilities(
  input: ScannerInput & { vendorJson: string | null; root: string; developmentOnly: Set<string> | null },
): CheckOutcome {
  const counts: Counts = { critical: 0, high: 0, moderate: 0, low: 0, unknown: 0, accepted: 0, developmentOnly: 0 };
  if (input.exitCode === NO_DEPENDENCY_FILES) {
    return outcome('unsure', 'No dependency files found', input.version, counts, []);
  }
  const didNotFinish = () => outcome('error', 'The scanner did not finish', input.version, counts, []);
  if ((input.exitCode !== 0 && input.exitCode !== 1) || input.json === null) return didNotFinish();
  const parsed = parse(input.json);
  if (parsed === null) return didNotFinish();

  const reported = reportedWithVendorSettings(input.vendorJson);
  const prefix = input.root.endsWith('/') ? input.root : `${input.root}/`;
  // One entry per package, version and advisory, however many dependency files list it.
  const found = new Map<string, Detail>();
  for (const source of parsed.results) {
    const path = source.source?.path ?? '';
    const file = path.startsWith(prefix) ? path.slice(prefix.length) : path;
    for (const pkg of source.packages ?? []) {
      for (const group of groupsOf(pkg)) {
        const key = JSON.stringify([packageKey(pkg), [...group.ids].sort()]);
        const known = found.get(key);
        if (known) {
          if (!known.files.includes(file)) known.files.push(file);
          continue;
        }
        const score = group.max_severity ?? '';
        const stillReported = reported?.get(packageKey(pkg));
        found.set(key, {
          package: pkg.package.name,
          version: pkg.package.version,
          ids: group.ids,
          severity: severityOf(score),
          score,
          files: [file],
          accepted: reported !== null && !group.ids.some((id) => stillReported?.has(id)),
          // Settled below, once every file that lists the package is known.
          developmentOnly: pkg.package.ecosystem === 'npm' && (input.developmentOnly?.has(`${pkg.package.name}@${pkg.package.version}`) ?? false),
          ...advisoryText(pkg, group.ids),
        });
      }
    }
  }

  const details = [...found.values()];
  if (details.length === 0) {
    // Exit code 1 means the scanner found something. If none of it could be read
    // here, that is a broken audit, not a clean one.
    if (input.exitCode !== 0) return didNotFinish();
    return outcome('pass', 'None found', input.version, counts, details);
  }
  for (const d of details) {
    d.files.sort();
    d.developmentOnly = d.developmentOnly && d.files.length === 1 && d.files[0] === DEVELOPMENT_ONLY_LOCKFILE;
    counts[d.severity] += 1;
    // Each finding is counted in one place: accepted, development-only, or neither.
    if (d.accepted) counts.accepted += 1;
    else if (d.developmentOnly) counts.developmentOnly += 1;
  }
  const bySeverity = ORDER.filter((s) => counts[s] > 0)
    .map((s) => (s === 'unknown' ? `${counts[s]} unknown severity` : `${counts[s]} ${s}`))
    .join(', ');
  const summary = [
    bySeverity,
    ...(counts.accepted > 0 ? [`${counts.accepted} accepted by the vendor`] : []),
    ...(counts.developmentOnly > 0 ? [`${counts.developmentOnly} only in development dependencies`] : []),
  ].join(', ');
  // Only a finding that is neither accepted nor development-only fails the check.
  // With none of those left the result is still not a pass: every finding was set
  // aside on the vendor's word, which is not the same as finding nothing.
  const open = details.length - counts.accepted - counts.developmentOnly;
  return outcome(open > 0 ? 'fail' : 'accepted', summary, input.version, counts, details);
}
