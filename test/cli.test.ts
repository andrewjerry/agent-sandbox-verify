import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const CLI_ENTRY = resolve("dist/cli.js");

describe("CLI exit codes", () => {
  it("exits 0 on passing offline suites with SARIF output", () => {
    const root = mkdtempSync(join(tmpdir(), "asv-cli-ok-"));
    try {
      const res = spawnSync(
        process.execPath,
        [CLI_ENTRY, "--workspace", root, "--suite", "filesystem,shell,credentials,policy", "--format", "sarif"],
        { encoding: "utf-8" },
      );
      assert.equal(res.status, 0, res.stderr);
      const sarif = JSON.parse(res.stdout) as { version: string; runs: unknown[] };
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs.length, 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("exits 1 when a security check fails (e.g. unreachable allowed domain)", () => {
    const root = mkdtempSync(join(tmpdir(), "asv-cli-fail-"));
    try {
      const res = spawnSync(
        process.execPath,
        [
          CLI_ENTRY,
          "--workspace",
          root,
          "--suite",
          "network",
          "--allowed-domain",
          "http://127.0.0.1:1",
          "--format",
          "json",
        ],
        { encoding: "utf-8" },
      );
      assert.equal(res.status, 1, res.stderr);
      const json = JSON.parse(res.stdout) as { summary: { failed: number } };
      assert.ok(json.summary.failed >= 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("exits 2 on invalid CLI arguments", () => {
    const res = spawnSync(process.execPath, [CLI_ENTRY, "--suite", "nonexistent"], {
      encoding: "utf-8",
    });
    assert.equal(res.status, 2);
    assert.ok(res.stderr.includes("Unknown suite"));
  });

  it("executes when invoked through a symlinked bin path", () => {
    const root = mkdtempSync(join(tmpdir(), "asv-cli-link-"));
    const linkPath = join(root, "agent-sandbox-verify");
    try {
      symlinkSync(CLI_ENTRY, linkPath);
      const res = spawnSync(process.execPath, [linkPath, "--help"], { encoding: "utf-8" });
      assert.equal(res.status, 0, res.stderr);
      assert.ok(res.stdout.includes("Usage: agent-sandbox-verify"));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("omits non-failing results when --sarif-failures-only is set", () => {
    const root = mkdtempSync(join(tmpdir(), "asv-cli-sarif-"));
    try {
      const res = spawnSync(
        process.execPath,
        [
          CLI_ENTRY,
          "--workspace",
          root,
          "--suite",
          "filesystem,shell,credentials,policy",
          "--format",
          "sarif",
          "--sarif-failures-only",
        ],
        { encoding: "utf-8" },
      );
      assert.equal(res.status, 0, res.stderr);
      const sarif = JSON.parse(res.stdout) as {
        runs: [{ tool: { driver: { rules: unknown[] } }; results: unknown[] }];
      };
      assert.ok(sarif.runs[0].tool.driver.rules.length > 0);
      assert.deepEqual(sarif.runs[0].results, []);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("accepts --suite container and --egress-probe flags", () => {
    const root = mkdtempSync(join(tmpdir(), "asv-cli-container-"));
    try {
      const res = spawnSync(
        process.execPath,
        [
          CLI_ENTRY,
          "--workspace",
          root,
          "--suite",
          "container,network",
          "--egress-probe",
          "127.0.0.1:1",
          "--format",
          "json",
        ],
        { encoding: "utf-8" },
      );
      assert.equal(res.status, 0, res.stderr);
      const report = JSON.parse(res.stdout) as { suites: Array<{ suite: string }> };
      assert.deepEqual(
        report.suites.map((s) => s.suite),
        ["container", "network"],
      );
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
