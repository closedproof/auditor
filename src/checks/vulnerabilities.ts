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
  vulnerabilities?: { id: string }[];
}

interface OsvOutput {
  results: { source?: { path?: string }; packages?: OsvPackage[] }[];
}

type Counts = Record<Severity | 'accepted', number>;

interface Detail {
  package: string;
  version: string;
  ids: string[];
  severity: Severity;
  score: string;
  files: string[];
  accepted: boolean;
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
 */
export function checkVulnerabilities(input: ScannerInput & { vendorJson: string | null; root: string }): CheckOutcome {
  const counts: Counts = { critical: 0, high: 0, moderate: 0, low: 0, unknown: 0, accepted: 0 };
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
    counts[d.severity] += 1;
    if (d.accepted) counts.accepted += 1;
  }
  const bySeverity = ORDER.filter((s) => counts[s] > 0)
    .map((s) => (s === 'unknown' ? `${counts[s]} unknown severity` : `${counts[s]} ${s}`))
    .join(', ');
  const summary = counts.accepted > 0 ? `${bySeverity}, ${counts.accepted} accepted by the vendor` : bySeverity;
  // Every finding accepted by the vendor is not the same as finding nothing.
  return outcome(counts.accepted === details.length ? 'accepted' : 'fail', summary, input.version, counts, details);
}
