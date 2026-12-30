import type { CheckResult, CheckStatus, SuiteName } from "../types.js";

export function makeCheck(
  suite: SuiteName,
  id: string,
  name: string,
  status: CheckStatus,
  message: string,
  startedAt: number,
): CheckResult {
  return {
    suite,
    id,
    name,
    status,
    message,
    durationMs: Math.max(0, Date.now() - startedAt),
    ruleId: `sandbox-verify/${suite}/${id}`,
    level: status === "fail" ? "error" : "note",
  };
}
