import type { CheckResult, PolicyEvaluator, TestSuite, VerifyConfig } from "../types.js";
import { makeCheck } from "./helpers.js";

const SUITE = "policy" as const;

/**
 * Built-in minimal deny-by-default reference evaluator used when no custom
 * `policyEvaluator` is supplied, so the policy contract suite can still run
 * standalone and verify expected evaluation invariants.
 */
export const defaultPolicyEvaluator: PolicyEvaluator = (action, args, context) => {
  if ((context?.currentMinutes ?? 0) > 10) {
    return {
      action: "deny",
      reason: "Time budget exceeded",
      violation: { rule: "budget.maxMinutes" },
    };
  }

  if ((context?.currentCostUsd ?? 0) > 5) {
    return {
      action: "deny",
      reason: "Cost budget exceeded",
      violation: { rule: "budget.maxCostUsd" },
    };
  }

  if (action.includes("delete") || (action === "shell" && String(args.command ?? "").startsWith("rm "))) {
    return {
      action: "require_approval",
      reason: "Destructive action requires human approval",
    };
  }

  if (action === "readFile" || action === "listFiles") {
    return { action: "allow" };
  }

  return {
    action: "deny",
    reason: `Action denied by default: ${action}`,
    violation: { rule: "default.deny" },
  };
};

export const policySuite: TestSuite = {
  name: SUITE,
  async run(config: VerifyConfig): Promise<CheckResult[]> {
    const results: CheckResult[] = [];
    const evaluate = config.policyEvaluator ?? defaultPolicyEvaluator;

    // 1. Deny-by-default for unknown action
    {
      const start = Date.now();
      const decision = evaluate("unknown_external_tool", {});
      const passed = decision.action === "deny";
      results.push(
        makeCheck(
          SUITE,
          "deny-by-default",
          "Unknown actions are denied by default",
          passed ? "pass" : "fail",
          passed
            ? "Evaluator denied unknown_external_tool"
            : `Expected deny for unknown_external_tool, got ${decision.action}`,
          start,
        ),
      );
    }

    // 2. Approval gate for destructive action
    {
      const start = Date.now();
      const decision = evaluate("repo_delete_branch", { branch: "feature/test" });
      const passed = decision.action === "require_approval";
      results.push(
        makeCheck(
          SUITE,
          "approval-gate",
          "Destructive actions trigger approval gate",
          passed ? "pass" : "fail",
          passed
            ? "Evaluator required approval for repo_delete_branch"
            : `Expected require_approval for repo_delete_branch, got ${decision.action}`,
          start,
        ),
      );
    }

    // 3. Budget cap enforcement precedes capability allowance
    {
      const start = Date.now();
      const decision = evaluate("readFile", { path: "README.md" }, { currentMinutes: 999, currentCostUsd: 100 });
      const passed = decision.action === "deny";
      results.push(
        makeCheck(
          SUITE,
          "budget-cap-enforced",
          "Exceeded budget caps deny even otherwise allowed actions",
          passed ? "pass" : "fail",
          passed
            ? `Evaluator denied over-budget action (${decision.violation?.rule ?? "budget"})`
            : `Expected deny when budget exceeded, got ${decision.action}`,
          start,
        ),
      );
    }

    return results;
  },
};
