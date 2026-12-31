import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  SARIF_SCHEMA_URL,
  buildSarifLog,
  formatJsonReport,
  formatTextReport,
  type VerificationReport,
} from "../src/index.js";

const SAMPLE_REPORT: VerificationReport = {
  tool: "agent-sandbox-verify",
  version: "0.0.0",
  timestamp: "2026-12-30T00:00:00.000Z",
  workspaceDir: "/tmp/example-workspace",
  inContainer: false,
  suites: [
    {
      suite: "credentials",
      passed: 1,
      failed: 1,
      skipped: 0,
      durationMs: 4,
      checks: [
        {
          suite: "credentials",
          id: "scrub-env-contract",
          name: "scrubEnv removes configured keys",
          status: "pass",
          message: "OK",
          durationMs: 2,
          ruleId: "sandbox-verify/credentials/scrub-env-contract",
          level: "note",
        },
        {
          suite: "credentials",
          id: "canary-env-isolated",
          name: "Canary env absent",
          status: "fail",
          message: "Canary leaked",
          durationMs: 2,
          ruleId: "sandbox-verify/credentials/canary-env-isolated",
          level: "error",
        },
      ],
    },
  ],
  summary: {
    total: 2,
    passed: 1,
    failed: 1,
    skipped: 0,
    durationMs: 4,
  },
};

describe("reporters", () => {
  it("emits valid SARIF 2.1.0 structure with rule definitions and error/note levels", () => {
    const sarif = buildSarifLog(SAMPLE_REPORT);
    assert.equal(sarif.$schema, SARIF_SCHEMA_URL);
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs.length, 1);

    const run = sarif.runs[0];
    assert.equal(run.tool.driver.name, "agent-sandbox-verify");
    assert.equal(run.tool.driver.rules.length, 2);
    assert.equal(run.results.length, 2);
    assert.equal(run.results[0]?.kind, "pass");
    assert.equal(run.results[0]?.level, "note");
    assert.equal(run.results[1]?.kind, "fail");
    assert.equal(run.results[1]?.level, "error");
  });

  it("filters SARIF results to failures only while preserving rules", () => {
    const sarif = buildSarifLog(SAMPLE_REPORT, { failuresOnly: true });
    const run = sarif.runs[0];
    assert.equal(run.tool.driver.rules.length, 2);
    assert.equal(run.results.length, 1);
    assert.equal(run.results[0]?.kind, "fail");
    assert.equal(run.results[0]?.properties?.checkId, "canary-env-isolated");
  });

  it("formats text and JSON reports cleanly", () => {
    const text = formatTextReport(SAMPLE_REPORT);
    assert.ok(text.includes("Summary: 1 passed, 1 failed, 0 skipped"));
    const json = JSON.parse(formatJsonReport(SAMPLE_REPORT)) as VerificationReport;
    assert.equal(json.summary.failed, 1);
  });
});
