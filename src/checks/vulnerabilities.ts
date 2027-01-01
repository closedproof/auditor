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

interface OsvOutput {
  results: {
    packages?: {
      package: { name: string; version: string };
      groups?: { ids: string[]; max_severity?: string }[];
      vulnerabilities?: { id: string }[];
    }[];
  }[];
}

function outcome(result: CheckResult, summary: string, version: string, counts: Record<Severity, number>, details: unknown[]): CheckOutcome {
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

export function checkVulnerabilities(input: ScannerInput): CheckOutcome {
  const counts: Record<Severity, number> = { critical: 0, high: 0, moderate: 0, low: 0, unknown: 0 };
  if (input.exitCode === NO_DEPENDENCY_FILES) {
    return outcome('unsure', 'No dependency files found', input.version, counts, []);
  }
  const didNotFinish = () => outcome('error', 'The scanner did not finish', input.version, counts, []);
  if ((input.exitCode !== 0 && input.exitCode !== 1) || input.json === null) return didNotFinish();

  let parsed: OsvOutput;
  try {
    parsed = JSON.parse(input.json);
  } catch {
    return didNotFinish();
  }
  if (!Array.isArray(parsed?.results)) return didNotFinish();

  const details: unknown[] = [];
  for (const source of parsed.results) {
    for (const pkg of source.packages ?? []) {
      // Findings normally arrive grouped. If a package lists vulnerabilities with no
      // groups, count each one, so a change in the scanner's output cannot hide them.
      const groups = pkg.groups?.length ? pkg.groups : (pkg.vulnerabilities ?? []).map((v) => ({ ids: [v.id], max_severity: '' }));
      for (const group of groups) {
        const score = group.max_severity ?? '';
        const severity = severityOf(score);
        counts[severity] += 1;
        details.push({ package: pkg.package.name, version: pkg.package.version, ids: group.ids, severity, score });
      }
    }
  }

  if (details.length === 0) {
    // Exit code 1 means the scanner found something. If none of it could be read
    // here, that is a broken audit, not a clean one.
    if (input.exitCode !== 0) return didNotFinish();
    return outcome('pass', 'None found', input.version, counts, details);
  }
  const summary = ORDER.filter((s) => counts[s] > 0)
    .map((s) => (s === 'unknown' ? `${counts[s]} unknown severity` : `${counts[s]} ${s}`))
    .join(', ');
  return outcome('fail', summary, input.version, counts, details);
}
