import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { filesystemSuite } from "./suites/filesystem.js";
import { shellSuite } from "./suites/shell.js";
import { credentialsSuite } from "./suites/credentials.js";
import { networkSuite, DEFAULT_EGRESS_PROBE_TARGET } from "./suites/network.js";
import {
  containerSuite,
  DEFAULT_CONTAINER_SOCKETS,
  parseProcCapabilities,
  parseRootMountReadOnly,
} from "./suites/container.js";
import { policySuite, defaultPolicyEvaluator } from "./suites/policy.js";
import {
  DEFAULT_BLOCKED_PATHS,
  listConfinedDirectory,
  readConfinedFile,
  safePath,
  writeConfinedFile,
} from "./filesystem.js";
import {
  DEFAULT_BLOCKED_COMMAND_PATTERNS,
  checkCommandPolicy,
  createSafeEnv,
  executeConfinedCommand,
  normalizeCommandForPathCheck,
} from "./shell.js";
import { scrubEnv, type ScrubEnvOptions, type ScrubEnvResult } from "./scrub.js";
import {
  SARIF_SCHEMA_URL,
  buildSarifLog,
  formatJsonReport,
  formatSarifReport,
  formatTextReport,
  type SarifLog,
  type SarifOptions,
  type SarifResult,
  type SarifRule,
} from "./reporters.js";
import type {
  CheckResult,
  CheckStatus,
  PolicyDecision,
  PolicyEvaluationContext,
  PolicyEvaluator,
  ReportFormat,
  SuiteName,
  SuiteReport,
  TestSuite,
  VerificationReport,
  VerificationSummary,
  VerifyConfig,
} from "./types.js";

export const TOOL_NAME = "agent-sandbox-verify";

function readPackageVersion(): string {
  try {
    const pkgUrl = new URL("../package.json", import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgUrl, "utf-8")) as { version?: unknown };
    return typeof parsed.version === "string" ? parsed.version : "0.0.0";
  } catch {
    return "0.0.0";
  }
}

export const TOOL_VERSION = readPackageVersion();

export const ALL_SUITE_NAMES: readonly SuiteName[] = [
  "filesystem",
  "shell",
  "credentials",
  "network",
  "container",
  "policy",
];

const SUITE_REGISTRY: Record<SuiteName, TestSuite> = {
  filesystem: filesystemSuite,
  shell: shellSuite,
  credentials: credentialsSuite,
  network: networkSuite,
  container: containerSuite,
  policy: policySuite,
};

export async function runVerification(config: VerifyConfig): Promise<VerificationReport> {
  const startedAt = Date.now();
  const requestedSuites =
    config.suites && config.suites.length > 0 ? config.suites : ALL_SUITE_NAMES;

  const workspaceDir = resolve(config.workspaceDir);
  const resolvedConfig: VerifyConfig = {
    ...config,
    workspaceDir,
  };

  const suiteReports: SuiteReport[] = [];
  let totalPassed = 0;
  let totalFailed = 0;
  let totalSkipped = 0;

  for (const suiteName of requestedSuites) {
    const suite = SUITE_REGISTRY[suiteName];
    const suiteStart = Date.now();
    let checks: CheckResult[];
    try {
      checks = await suite.run(resolvedConfig);
    } catch (err) {
      checks = [
        {
          suite: suiteName,
          id: "suite-error",
          name: `Suite ${suiteName} encountered an unhandled error`,
          status: "fail",
          message: err instanceof Error ? err.message : String(err),
          durationMs: Math.max(0, Date.now() - suiteStart),
          ruleId: `sandbox-verify/${suiteName}/suite-error`,
          level: "error",
        },
      ];
    }

    const passed = checks.filter((c) => c.status === "pass").length;
    const failed = checks.filter((c) => c.status === "fail").length;
    const skipped = checks.filter((c) => c.status === "skip").length;

    totalPassed += passed;
    totalFailed += failed;
    totalSkipped += skipped;

    suiteReports.push({
      suite: suiteName,
      checks,
      passed,
      failed,
      skipped,
      durationMs: Math.max(0, Date.now() - suiteStart),
    });
  }

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    timestamp: new Date().toISOString(),
    workspaceDir,
    inContainer: config.inContainer ?? false,
    suites: suiteReports,
    summary: {
      total: totalPassed + totalFailed + totalSkipped,
      passed: totalPassed,
      failed: totalFailed,
      skipped: totalSkipped,
      durationMs: Math.max(0, Date.now() - startedAt),
    },
  };
}

export {
  DEFAULT_BLOCKED_COMMAND_PATTERNS,
  DEFAULT_BLOCKED_PATHS,
  DEFAULT_CONTAINER_SOCKETS,
  DEFAULT_EGRESS_PROBE_TARGET,
  SARIF_SCHEMA_URL,
  buildSarifLog,
  checkCommandPolicy,
  containerSuite,
  createSafeEnv,
  credentialsSuite,
  defaultPolicyEvaluator,
  executeConfinedCommand,
  filesystemSuite,
  formatJsonReport,
  formatSarifReport,
  formatTextReport,
  listConfinedDirectory,
  networkSuite,
  normalizeCommandForPathCheck,
  parseProcCapabilities,
  parseRootMountReadOnly,
  policySuite,
  readConfinedFile,
  safePath,
  scrubEnv,
  shellSuite,
  writeConfinedFile,
  type CheckResult,
  type CheckStatus,
  type PolicyDecision,
  type PolicyEvaluationContext,
  type PolicyEvaluator,
  type ReportFormat,
  type SarifLog,
  type SarifOptions,
  type SarifResult,
  type SarifRule,
  type ScrubEnvOptions,
  type ScrubEnvResult,
  type SuiteName,
  type SuiteReport,
  type TestSuite,
  type VerificationReport,
  type VerificationSummary,
  type VerifyConfig,
};
