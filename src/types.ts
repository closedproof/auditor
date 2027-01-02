/** `accepted`: findings exist, and the vendor has openly accepted every one of them. Not a pass. */
export type CheckResult = 'pass' | 'fail' | 'accepted' | 'unsure' | 'error';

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
  kind: 'git' | 'tarball' | 'path' | 'submodule' | 'registry';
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

/** Who audited what, and in which run. */
export interface RunMeta {
  auditor: { repository: string; commit: string };
  subject: { repository: string; commit: string; tree: string };
  run: { id: string; number: number; attempt: number; event: string; callerWorkflow: string; createdAt: string };
}

/** A check as published: its public line, and the hash of its own part of the private report. */
export type PublishedCheck = Check & { detailsSha256: string };

/** The public results file. This is the file that gets signed. */
export interface Results extends RunMeta {
  schema: 'closedproof.results/v0';
  checks: PublishedCheck[];
  notAudited: NotAudited[];
  privateReport: { sha256: string };
}

/** The private report. A signed run sends it to the Closed Proof hub only when the hub asks for it, and never when the calling workflow sets `upload: false` or `sign: false`. The results file names its hash. */
export interface Report {
  schema: 'closedproof.report/v0';
  nonce: string;
  subject: RunMeta['subject'];
  /** Each part has a random value of its own, so one part can be shown without the others. */
  checks: { id: string; nonce: string; details: unknown[] }[];
}
