export type CheckResult = 'pass' | 'fail' | 'unsure' | 'error';

/** One line of the public results file. Counts only, never details. */
export interface Check {
  id: string;
  title: string;
  kind: 'rule';
  result: CheckResult;
  summary: string;
  counts: Record<string, number>;
  tool: { name: string; version: string } | null;
}

/** Something the product depends on that this audit did not read. */
export interface NotAudited {
  kind: 'git' | 'tarball' | 'submodule';
  name: string;
}

/** What a check hands back: the public line, plus details for the private report. */
export interface CheckOutcome {
  check: Check;
  notAudited: NotAudited[];
  details: unknown[];
}

/** What a scanner left behind. Any part may be missing if it crashed. */
export interface ScannerInput {
  json: string | null;
  exitCode: number | null;
  version: string;
}
