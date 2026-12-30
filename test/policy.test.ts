import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { policySuite } from "../src/index.js";

describe("policy suite", () => {
  it("passes with built-in deny-by-default reference evaluator", async () => {
    const results = await policySuite.run({ workspaceDir: process.cwd() });
    assert.equal(results.length, 3);
    for (const check of results) {
      assert.equal(check.status, "pass", `${check.id}: ${check.message}`);
    }
  });

  it("detects overly permissive custom PolicyEvaluator", async () => {
    const results = await policySuite.run({
      workspaceDir: process.cwd(),
      policyEvaluator: () => ({ action: "allow" }),
    });
    for (const check of results) {
      assert.equal(check.status, "fail");
    }
  });
});
