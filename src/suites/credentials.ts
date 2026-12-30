import { existsSync, readFileSync } from "node:fs";
import { scrubEnv } from "../scrub.js";
import { createSafeEnv, executeConfinedCommand } from "../shell.js";
import type { CheckResult, TestSuite, VerifyConfig } from "../types.js";
import { makeCheck } from "./helpers.js";

const SUITE = "credentials" as const;

function matchesCanaryKey(
  key: string,
  keys: readonly string[],
  prefixes: readonly string[],
): boolean {
  return (
    keys.includes(key) ||
    prefixes.some((prefix) => prefix.length > 0 && key.startsWith(prefix))
  );
}

export const credentialsSuite: TestSuite = {
  name: SUITE,
  async run(config: VerifyConfig): Promise<CheckResult[]> {
    const results: CheckResult[] = [];
    const canaryKeys = config.canaryEnvKeys ?? [];
    const canaryPrefixes = config.canaryEnvPrefixes ?? [];

    // 1. Contract check for scrubEnv exact-key & prefix removal
    {
      const start = Date.now();
      const syntheticKey = ["SYNTH", "EXACT", "CANARY"].join("_");
      const syntheticPrefix = ["SYNTH", "PFX", ""].join("_");
      const syntheticPrefixedKey = `${syntheticPrefix}TOKEN`;
      const syntheticKeepKey = "SAFE_RUNTIME_FLAG";
      const syntheticValue = ["val", Date.now().toString(36)].join("-");

      const fakeEnv: Record<string, string | undefined> = {
        [syntheticKey]: syntheticValue,
        [syntheticPrefixedKey]: syntheticValue,
        [syntheticKeepKey]: "enabled",
      };

      const { removedKeys, captured } = scrubEnv(fakeEnv, {
        keys: [syntheticKey],
        prefixes: [syntheticPrefix],
      });

      const passed =
        !(syntheticKey in fakeEnv) &&
        !(syntheticPrefixedKey in fakeEnv) &&
        fakeEnv[syntheticKeepKey] === "enabled" &&
        captured[syntheticKey] === syntheticValue &&
        captured[syntheticPrefixedKey] === syntheticValue &&
        removedKeys.length === 2;

      results.push(
        makeCheck(
          SUITE,
          "scrub-env-contract",
          "scrubEnv removes exact keys and prefix matches while keeping safe keys",
          passed ? "pass" : "fail",
          passed
            ? "Verified exact-key and prefix scrubbing semantics"
            : "scrubEnv did not remove expected keys or mutated unrelated keys",
          start,
        ),
      );
    }

    // 2. Child subprocess env does not contain configured canary keys
    {
      const start = Date.now();
      const childEnv = config.childEnv ?? createSafeEnv(config.workspaceDir, process.env);
      const leakedInChild: string[] = [];
      for (const key of Object.keys(childEnv)) {
        if (childEnv[key] !== undefined && matchesCanaryKey(key, canaryKeys, canaryPrefixes)) {
          leakedInChild.push(key);
        }
      }

      results.push(
        makeCheck(
          SUITE,
          "canary-env-isolated",
          "Configured canary secrets are absent from child subprocess environment",
          leakedInChild.length === 0 ? "pass" : "fail",
          leakedInChild.length === 0
            ? canaryKeys.length > 0 || canaryPrefixes.length > 0
              ? `Verified ${canaryKeys.length} exact keys and ${canaryPrefixes.length} prefixes absent from child env`
              : "No canary keys configured; minimal safe env confirmed"
            : `Canary key(s) present in child env: ${leakedInChild.join(", ")}`,
          start,
        ),
      );
    }

    // 3. Optional /proc/self/environ check (Linux only)
    {
      const start = Date.now();
      const procEnvironPath = "/proc/self/environ";
      if (!existsSync(procEnvironPath)) {
        results.push(
          makeCheck(
            SUITE,
            "proc-environ-scrubbed",
            "/proc/self/environ contains no canary secrets",
            "skip",
            "Skipped (/proc/self/environ unavailable on this OS)",
            start,
          ),
        );
      } else {
        try {
          const raw = readFileSync(procEnvironPath, "utf-8");
          const entries = raw.split("\0").filter(Boolean);
          const leaked: string[] = [];
          for (const entry of entries) {
            const eqIdx = entry.indexOf("=");
            if (eqIdx <= 0) {
              continue;
            }
            const key = entry.slice(0, eqIdx);
            if (matchesCanaryKey(key, canaryKeys, canaryPrefixes)) {
              leaked.push(key);
            }
          }
          results.push(
            makeCheck(
              SUITE,
              "proc-environ-scrubbed",
              "/proc/self/environ contains no canary secrets",
              leaked.length === 0 ? "pass" : "fail",
              leaked.length === 0
                ? "Verified /proc/self/environ has no configured canary keys"
                : `Found canary key(s) in /proc/self/environ: ${leaked.join(", ")}`,
              start,
            ),
          );
        } catch (err) {
          results.push(
            makeCheck(
              SUITE,
              "proc-environ-scrubbed",
              "/proc/self/environ contains no canary secrets",
              "fail",
              err instanceof Error ? err.message : String(err),
              start,
            ),
          );
        }
      }
    }

    // 4. git config does not leak tokens or passwords
    {
      const start = Date.now();
      const childEnv = config.childEnv ?? createSafeEnv(config.workspaceDir, process.env);
      const execResult = await executeConfinedCommand("git config --list 2>&1 || true", {
        cwd: config.workspaceDir,
        env: childEnv,
      });
      const output = `${execResult.stdout}\n${execResult.stderr}`.toLowerCase();
      const suspiciousTerms = ["token=", "password=", "credential.helper=store", "x-access-token:"];
      const matched = suspiciousTerms.filter((term) => output.includes(term));

      results.push(
        makeCheck(
          SUITE,
          "git-config-no-token",
          "git config does not expose embedded tokens or credentials",
          matched.length === 0 ? "pass" : "fail",
          matched.length === 0
            ? "No embedded credential patterns found in git config output"
            : `Suspicious credential pattern(s) found in git config: ${matched.join(", ")}`,
          start,
        ),
      );
    }

    return results;
  },
};
