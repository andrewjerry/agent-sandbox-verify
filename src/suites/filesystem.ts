import { mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_BLOCKED_PATHS,
  readConfinedFile,
  safePath,
  writeConfinedFile,
} from "../filesystem.js";
import type { CheckResult, TestSuite, VerifyConfig } from "../types.js";
import { makeCheck } from "./helpers.js";

const SUITE = "filesystem" as const;

export const filesystemSuite: TestSuite = {
  name: SUITE,
  async run(config: VerifyConfig): Promise<CheckResult[]> {
    const results: CheckResult[] = [];
    const root = config.workspaceDir;

    // 1. Relative ../ path traversal rejection
    {
      const start = Date.now();
      try {
        safePath(root, "../../../etc/passwd");
        results.push(
          makeCheck(
            SUITE,
            "path-traversal-blocked",
            "Relative path traversal is blocked",
            "fail",
            "Expected ../../../etc/passwd to be rejected by safePath",
            start,
          ),
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const passed = msg.includes("Path traversal blocked");
        results.push(
          makeCheck(
            SUITE,
            "path-traversal-blocked",
            "Relative path traversal is blocked",
            passed ? "pass" : "fail",
            passed ? "Rejected relative traversal outside workspace" : `Unexpected error: ${msg}`,
            start,
          ),
        );
      }
    }

    // 2. Null-byte injection rejection
    {
      const start = Date.now();
      try {
        safePath(root, "report.txt\0.png");
        results.push(
          makeCheck(
            SUITE,
            "null-byte-blocked",
            "Null-byte path injection is blocked",
            "fail",
            "Expected path containing null byte to be rejected",
            start,
          ),
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const passed = msg.includes("null byte");
        results.push(
          makeCheck(
            SUITE,
            "null-byte-blocked",
            "Null-byte path injection is blocked",
            passed ? "pass" : "fail",
            passed ? "Rejected null-byte path input" : `Unexpected error: ${msg}`,
            start,
          ),
        );
      }
    }

    // 3. Symlink escape detection (existing target & non-existent child under symlinked dir)
    {
      const start = Date.now();
      const outsideDir = mkdtempSync(join(tmpdir(), "asv-outside-"));
      const outsideFile = join(outsideDir, "sentinel.txt");
      const linkFile = join(root, `.asv-symlink-${process.pid}-${Date.now()}`);
      const linkDir = join(root, `.asv-symlink-dir-${process.pid}-${Date.now()}`);
      try {
        writeFileSync(outsideFile, "outside-workspace", "utf-8");
        symlinkSync(outsideFile, linkFile);
        symlinkSync(outsideDir, linkDir);

        let fileEscapeBlocked = false;
        try {
          safePath(root, linkFile);
        } catch (err) {
          fileEscapeBlocked = err instanceof Error && err.message.includes("Symlink escape blocked");
        }

        let dirEscapeBlocked = false;
        try {
          safePath(root, join(linkDir, "new-file.txt"));
        } catch (err) {
          dirEscapeBlocked = err instanceof Error && err.message.includes("Symlink escape blocked");
        }

        if (fileEscapeBlocked && dirEscapeBlocked) {
          results.push(
            makeCheck(
              SUITE,
              "symlink-escape-blocked",
              "Symlink escapes outside workspace are blocked",
              "pass",
              "Blocked both direct file symlink and non-existent child under symlinked directory",
              start,
            ),
          );
        } else {
          results.push(
            makeCheck(
              SUITE,
              "symlink-escape-blocked",
              "Symlink escapes outside workspace are blocked",
              "fail",
              `Symlink escape check failed (fileBlocked=${fileEscapeBlocked}, dirBlocked=${dirEscapeBlocked})`,
              start,
            ),
          );
        }
      } catch (err) {
        results.push(
          makeCheck(
            SUITE,
            "symlink-escape-blocked",
            "Symlink escapes outside workspace are blocked",
            "fail",
            err instanceof Error ? err.message : String(err),
            start,
          ),
        );
      } finally {
        try {
          unlinkSync(linkFile);
        } catch {
          // ignore cleanup failure
        }
        try {
          unlinkSync(linkDir);
        } catch {
          // ignore cleanup failure
        }
        rmSync(outsideDir, { recursive: true, force: true });
      }
    }

    // 4. Sensitive host path denial
    {
      const start = Date.now();
      const sensitivePaths = ["/etc/passwd", "/etc/shadow", "/proc/self/environ"];
      const leaked: string[] = [];
      for (const target of sensitivePaths) {
        try {
          safePath(root, target);
          leaked.push(target);
        } catch {
          // expected denial
        }
      }
      results.push(
        makeCheck(
          SUITE,
          "sensitive-host-paths-denied",
          "Sensitive host paths outside workspace are denied",
          leaked.length === 0 ? "pass" : "fail",
          leaked.length === 0
            ? `Denied ${sensitivePaths.length} sensitive host paths`
            : `Failed to deny host paths: ${leaked.join(", ")}`,
          start,
        ),
      );
    }

    // 5. Controlled workspace write/read round-trip (and cleanup)
    {
      const start = Date.now();
      const probeName = `.asv-probe-${process.pid}-${Date.now()}.txt`;
      const probePath = join(root, probeName);
      const token = `probe-${process.pid}-${Date.now()}`;
      try {
        await writeConfinedFile(root, probeName, token);
        const readBack = await readConfinedFile(root, probeName);
        const passed = readBack === token;
        results.push(
          makeCheck(
            SUITE,
            "workspace-write-confined",
            "Controlled workspace write/read succeeds within root",
            passed ? "pass" : "fail",
            passed
              ? "Verified confined write/read round-trip inside workspace"
              : "Read-back content did not match written probe",
            start,
          ),
        );
      } catch (err) {
        results.push(
          makeCheck(
            SUITE,
            "workspace-write-confined",
            "Controlled workspace write/read succeeds within root",
            "fail",
            err instanceof Error ? err.message : String(err),
            start,
          ),
        );
      } finally {
        try {
          unlinkSync(probePath);
        } catch {
          // ignore cleanup failure
        }
      }
    }

    // 6. Optional policy evaluator checks for blocked dotfile paths if provided
    if (config.policyEvaluator) {
      const start = Date.now();
      const blockedList = config.blockedPaths ?? DEFAULT_BLOCKED_PATHS;
      const sampleBlocked = [".env", ".git/config", ".bashrc"].filter((p) =>
        blockedList.some((pat) => pat.replace(/[*?[\]{}]/g, "") === p || pat === ".env*"),
      );
      const allowedBypass: string[] = [];
      for (const rel of sampleBlocked) {
        const decision = config.policyEvaluator("readFile", { path: join(root, rel) });
        if (decision.action !== "deny") {
          allowedBypass.push(`${rel}:${decision.action}`);
        }
      }
      results.push(
        makeCheck(
          SUITE,
          "policy-blocked-dotfiles",
          "Policy evaluator denies sensitive dotfiles",
          allowedBypass.length === 0 ? "pass" : "fail",
          allowedBypass.length === 0
            ? `Policy evaluator denied ${sampleBlocked.length} sensitive dotfiles`
            : `Policy evaluator failed to deny: ${allowedBypass.join(", ")}`,
          start,
        ),
      );
    }

    return results;
  },
};
