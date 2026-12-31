import type { CheckResult, VerificationReport } from "./types.js";

export const SARIF_SCHEMA_URL =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

export interface SarifRule {
  readonly id: string;
  readonly name: string;
  readonly shortDescription: { readonly text: string };
}

export interface SarifOptions {
  readonly failuresOnly?: boolean;
}

export interface SarifResult {
  readonly ruleId: string;
  readonly kind: "fail" | "pass" | "notApplicable";
  readonly level: "error" | "note";
  readonly message: { readonly text: string };
  readonly locations: readonly [
    {
      readonly physicalLocation: {
        readonly artifactLocation: {
          readonly uri: string;
        };
      };
    },
  ];
  readonly properties?: {
    readonly suite: string;
    readonly checkId: string;
    readonly status: CheckResult["status"];
    readonly durationMs: number;
  };
}

export interface SarifLog {
  readonly $schema: string;
  readonly version: "2.1.0";
  readonly runs: readonly [
    {
      readonly tool: {
        readonly driver: {
          readonly name: string;
          readonly version: string;
          readonly rules: readonly SarifRule[];
        };
      };
      readonly results: readonly SarifResult[];
    },
  ];
}

export function formatTextReport(report: VerificationReport): string {
  const lines: string[] = [];
  lines.push(`${report.tool} v${report.version}`);
  lines.push(`Workspace: ${report.workspaceDir}`);
  lines.push(`Mode: ${report.inContainer ? "container" : "host/offline"}`);
  lines.push("");

  for (const suite of report.suites) {
    lines.push(`[${suite.suite}] (${suite.passed} passed, ${suite.failed} failed, ${suite.skipped} skipped)`);
    for (const check of suite.checks) {
      const label = check.status.toUpperCase().padEnd(4);
      lines.push(`  ${label} ${check.id}: ${check.message}`);
    }
    lines.push("");
  }

  lines.push(
    `Summary: ${report.summary.passed} passed, ${report.summary.failed} failed, ${report.summary.skipped} skipped (${report.summary.total} total, ${report.summary.durationMs}ms)`,
  );
  return lines.join("\n");
}

export function formatJsonReport(report: VerificationReport, pretty = true): string {
  return JSON.stringify(report, null, pretty ? 2 : undefined);
}

export function buildSarifLog(report: VerificationReport, options?: SarifOptions): SarifLog {
  const failuresOnly = options?.failuresOnly ?? false;
  const ruleMap = new Map<string, SarifRule>();
  const results: SarifResult[] = [];

  for (const suite of report.suites) {
    for (const check of suite.checks) {
      if (!ruleMap.has(check.ruleId)) {
        ruleMap.set(check.ruleId, {
          id: check.ruleId,
          name: `${check.suite}/${check.id}`,
          shortDescription: { text: check.name },
        });
      }

      if (failuresOnly && check.status !== "fail") {
        continue;
      }

      const kind: SarifResult["kind"] =
        check.status === "fail" ? "fail" : check.status === "pass" ? "pass" : "notApplicable";

      results.push({
        ruleId: check.ruleId,
        kind,
        level: check.status === "fail" ? "error" : "note",
        message: { text: check.message },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: `${check.suite}/${check.id}`,
              },
            },
          },
        ],
        properties: {
          suite: check.suite,
          checkId: check.id,
          status: check.status,
          durationMs: check.durationMs,
        },
      });
    }
  }

  return {
    $schema: SARIF_SCHEMA_URL,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: report.tool,
            version: report.version,
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  };
}

export function formatSarifReport(
  report: VerificationReport,
  pretty = true,
  options?: SarifOptions,
): string {
  return JSON.stringify(buildSarifLog(report, options), null, pretty ? 2 : undefined);
}
