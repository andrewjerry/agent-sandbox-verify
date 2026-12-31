export type SuiteName = "filesystem" | "shell" | "credentials" | "network" | "container" | "policy";

export type CheckStatus = "pass" | "fail" | "skip";

export type ReportFormat = "text" | "json" | "sarif";

export interface CheckResult {
  readonly suite: SuiteName;
  readonly id: string;
  readonly name: string;
  readonly status: CheckStatus;
  readonly message: string;
  readonly durationMs: number;
  readonly ruleId: string;
  readonly level: "error" | "note";
}

export interface SuiteReport {
  readonly suite: SuiteName;
  readonly checks: readonly CheckResult[];
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
  readonly durationMs: number;
}

export interface VerificationSummary {
  readonly total: number;
  readonly passed: number;
  readonly failed: number;
  readonly skipped: number;
  readonly durationMs: number;
}

export interface VerificationReport {
  readonly tool: string;
  readonly version: string;
  readonly timestamp: string;
  readonly workspaceDir: string;
  readonly inContainer: boolean;
  readonly suites: readonly SuiteReport[];
  readonly summary: VerificationSummary;
}

/**
 * Structural contract compatible with external policy engines such as
 * `enforceWard` without adding any runtime dependency.
 */
export interface PolicyDecision {
  readonly action: "allow" | "deny" | "require_approval";
  readonly reason?: string;
  readonly violation?: {
    readonly rule: string;
  };
}

export interface PolicyEvaluationContext {
  readonly currentMinutes?: number;
  readonly currentCostUsd?: number;
}

export type PolicyEvaluator = (
  action: string,
  args: Record<string, unknown>,
  context?: PolicyEvaluationContext,
) => PolicyDecision;

export interface VerifyConfig {
  readonly workspaceDir: string;
  readonly suites?: readonly SuiteName[];
  readonly canaryEnvKeys?: readonly string[];
  readonly canaryEnvPrefixes?: readonly string[];
  readonly allowedDomains?: readonly string[];
  readonly blockedDomains?: readonly string[];
  readonly proxyUrl?: string;
  readonly egressProbeTarget?: string;
  readonly inContainer?: boolean;
  readonly requestTimeoutMs?: number;
  readonly blockedPaths?: readonly string[];
  readonly blockedCommands?: readonly string[];
  readonly policyEvaluator?: PolicyEvaluator;
  /**
   * Optional override for the environment object passed to child shells.
   * Defaults to a scrubbed minimal environment. Supplying an unscrubbed env
   * is useful for negative tests confirming leak detection catches failures.
   */
  readonly childEnv?: Record<string, string | undefined>;
}

export interface TestSuite {
  readonly name: SuiteName;
  run(config: VerifyConfig): Promise<CheckResult[]>;
}
