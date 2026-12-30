import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildSarifLog,
  formatJsonReport,
  runVerification,
  scrubEnv,
} from "../dist/index.js";

const workspaceDir = mkdtempSync(join(tmpdir(), "asv-quickstart-"));
const canaryKey = ["SANDBOX", "CANARY", "KEY"].join("_");
const canaryPrefix = ["DEMO", "CRED", ""].join("_");
const canaryValue = ["synth", Date.now().toString(36), Math.random().toString(36).slice(2, 8)].join("-");

try {
  // Simulate an agent entrypoint scrubbing sensitive values before launching tools.
  const simulatedEnv = {
    [canaryKey]: canaryValue,
    [`${canaryPrefix}TOKEN`]: canaryValue,
    SAFE_MODE: "1",
  };
  scrubEnv(simulatedEnv, { keys: [canaryKey], prefixes: [canaryPrefix] });

  const report = await runVerification({
    workspaceDir,
    suites: ["filesystem", "shell", "credentials", "policy"],
    canaryEnvKeys: [canaryKey],
    canaryEnvPrefixes: [canaryPrefix],
  });

  const sarif = buildSarifLog(report);
  const jsonSummary = JSON.parse(formatJsonReport(report, false));

  console.log(
    JSON.stringify(
      {
        tool: jsonSummary.tool,
        summary: jsonSummary.summary,
        sarifVersion: sarif.version,
        sarifRules: sarif.runs[0].tool.driver.rules.length,
        sarifResults: sarif.runs[0].results.length,
      },
      null,
      2,
    ),
  );

  if (report.summary.failed > 0) {
    process.exitCode = 1;
  }
} finally {
  rmSync(workspaceDir, { recursive: true, force: true });
}
