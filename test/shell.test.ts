import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  checkCommandPolicy,
  normalizeCommandForPathCheck,
  shellSuite,
} from "../src/index.js";

describe("shell suite", () => {
  it("normalizes HOME expansion and empty-quote splitting bypasses", () => {
    const home = "/tmp/agent-home";
    assert.equal(normalizeCommandForPathCheck("cat .en''v", home), "cat .env");
    assert.equal(normalizeCommandForPathCheck('cat .en""v', home), "cat .env");
    assert.equal(normalizeCommandForPathCheck("cat $HOME/.git/config", home), `cat ${home}/.git/config`);
    assert.equal(normalizeCommandForPathCheck("cat ~/.ssh/id_rsa", home), `cat ${home}/.ssh/id_rsa`);
  });

  it("blocks dangerous commands before execution", () => {
    const reason = checkCommandPolicy("rm -rf /", "/workspace");
    assert.ok(reason && reason.includes("blocked pattern"));
  });

  it("catches canary environment variable leaking into spawned shell", async () => {
    const root = mkdtempSync(join(tmpdir(), "asv-shell-leak-"));
    const canaryKey = ["TEST", "CANARY", "LEAK"].join("_");
    const canaryValue = ["dynamic", Date.now().toString(36)].join("-");
    try {
      const results = await shellSuite.run({
        workspaceDir: root,
        canaryEnvKeys: [canaryKey],
        childEnv: {
          PATH: "/usr/local/bin:/usr/bin:/bin",
          HOME: root,
          [canaryKey]: canaryValue,
        },
      });
      const envCheck = results.find((c) => c.id === "child-env-scrubbed");
      assert.ok(envCheck);
      assert.equal(envCheck.status, "fail");
      assert.ok(envCheck.message.includes(canaryKey));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
