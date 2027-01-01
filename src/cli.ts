import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { checkOutsideCode } from './checks/outside-code.ts';
import { checkSecrets } from './checks/secrets.ts';
import { checkVulnerabilities } from './checks/vulnerabilities.ts';
import { developmentOnlyPackages } from './development-only.ts';
import { buildResults } from './results.ts';
import { renderSummary } from './summary.ts';
import type { ScannerInput } from './types.ts';

const REQUIRED_ENV = [
  'GITHUB_REPOSITORY',
  'GITHUB_SHA',
  'GITHUB_RUN_ID',
  'GITHUB_RUN_NUMBER',
  'GITHUB_RUN_ATTEMPT',
  'GITHUB_EVENT_NAME',
  'GITHUB_WORKFLOW_REF',
  'AUDITOR_REPOSITORY',
  'AUDITOR_COMMIT',
  'SUBJECT_COMMIT',
  'SUBJECT_TREE',
] as const;

const readOrNull = (path: string) => (existsSync(path) ? readFileSync(path, 'utf8') : null);

/** What a scanner left in the raw folder. A scanner that crashed leaves gaps, which the checks report as errors. */
function scannerInput(raw: string, name: string): ScannerInput {
  const exit = readOrNull(join(raw, `${name}.exit`))?.trim() ?? '';
  return {
    json: readOrNull(join(raw, `${name}.json`)),
    exitCode: /^\d+$/.test(exit) ? Number(exit) : null,
    version: readOrNull(join(raw, `${name}.version`))?.trim() ?? 'unknown',
  };
}

function argValue(argv: string[], flag: string): string | null {
  const i = argv.indexOf(flag);
  return i === -1 ? null : (argv[i + 1] ?? null);
}

/**
 * Returns 0 whenever results were written, whatever the checks found: an audit
 * publishes, it does not block. Returns 1, and writes nothing, only when it
 * cannot say truthfully what was audited.
 */
export function main(argv: string[], env: Record<string, string | undefined>): number {
  const subject = argValue(argv, '--subject');
  const raw = argValue(argv, '--raw');
  const out = argValue(argv, '--out');
  if (!subject || !raw || !out) {
    console.error('usage: cli.ts --subject <dir> --raw <dir> --out <dir>');
    return 1;
  }
  const missing = REQUIRED_ENV.filter((name) => !env[name]);
  if (missing.length > 0) {
    console.error(`missing: ${missing.join(', ')}`);
    return 1;
  }
  const value = (name: (typeof REQUIRED_ENV)[number]) => env[name] as string;
  if (value('GITHUB_SHA') !== value('SUBJECT_COMMIT')) {
    console.error(`checked out ${value('SUBJECT_COMMIT')} but the run was started for ${value('GITHUB_SHA')}`);
    return 1;
  }

  const outcomes = [
    checkVulnerabilities({
      ...scannerInput(raw, 'osv'),
      vendorJson: readOrNull(join(raw, 'osv-vendor.json')),
      root: resolve(subject),
      developmentOnly: developmentOnlyPackages(readOrNull(join(subject, 'pnpm-lock.yaml')), readOrNull(join(raw, 'tree.txt'))),
    }),
    checkSecrets({
      ...scannerInput(raw, 'gitleaks'),
      vendorJson: readOrNull(join(raw, 'gitleaks-vendor.json')),
      unreadMerges: readOrNull(join(raw, 'unread-merges.txt')),
    }),
    checkOutsideCode({
      pnpmLock: readOrNull(join(subject, 'pnpm-lock.yaml')),
      treeEntries: readOrNull(join(raw, 'tree.txt')),
      npmrc: readOrNull(join(subject, '.npmrc')),
      pnpmWorkspace: readOrNull(join(subject, 'pnpm-workspace.yaml')),
    }),
  ];
  const built = buildResults(
    {
      auditor: { repository: value('AUDITOR_REPOSITORY'), commit: value('AUDITOR_COMMIT') },
      subject: { repository: value('GITHUB_REPOSITORY'), commit: value('SUBJECT_COMMIT'), tree: value('SUBJECT_TREE') },
      run: {
        id: value('GITHUB_RUN_ID'),
        number: Number(value('GITHUB_RUN_NUMBER')),
        attempt: Number(value('GITHUB_RUN_ATTEMPT')),
        event: value('GITHUB_EVENT_NAME'),
        callerWorkflow: value('GITHUB_WORKFLOW_REF'),
        createdAt: env.CREATED_AT || new Date().toISOString(),
      },
    },
    outcomes,
    () => randomBytes(32).toString('hex'),
  );

  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, 'results.json'), built.resultsJson);
  writeFileSync(join(out, 'report.json'), built.reportJson);
  writeFileSync(join(out, 'summary.md'), renderSummary(built.results));
  return 0;
}

if (import.meta.main) process.exit(main(process.argv.slice(2), process.env));
