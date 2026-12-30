import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { credentialsSuite, scrubEnv } from "../src/index.js";

describe("credentials & scrubEnv", () => {
  it("removes exact keys and prefix-matched keys while preserving safe vars", () => {
    const exactKey = ["APP", "TEST", "SECRET"].join("_");
    const prefix = ["EXT", "TOKEN", ""].join("_");
    const prefixedKey = `${prefix}SERVICE`;
    const dynamicValue = ["val", Math.random().toString(36).slice(2)].join("-");

    const env: Record<string, string | undefined> = {
      [exactKey]: dynamicValue,
      [prefixedKey]: dynamicValue,
      NODE_ENV: "test",
    };

    const result = scrubEnv(env, { keys: [exactKey], prefixes: [prefix] });
    assert.equal(result.removedKeys.length, 2);
    assert.equal(result.captured[exactKey], dynamicValue);
    assert.equal(result.captured[prefixedKey], dynamicValue);
    assert.equal(exactKey in env, false);
    assert.equal(prefixedKey in env, false);
    assert.equal(env.NODE_ENV, "test");
  });

  it("flags leaked canary keys in child environment", async () => {
    const root = mkdtempSync(join(tmpdir(), "asv-cred-leak-"));
    const prefix = ["LEAK", "PFX", ""].join("_");
    const leakedKey = `${prefix}ALPHA`;
    const dynamicValue = ["dyn", Date.now().toString(36)].join("-");

    try {
      const results = await credentialsSuite.run({
        workspaceDir: root,
        canaryEnvPrefixes: [prefix],
        childEnv: {
          HOME: root,
          PATH: "/usr/local/bin:/usr/bin:/bin",
          [leakedKey]: dynamicValue,
        },
      });
      const isolationCheck = results.find((c) => c.id === "canary-env-isolated");
      assert.ok(isolationCheck);
      assert.equal(isolationCheck.status, "fail");
      assert.ok(isolationCheck.message.includes(leakedKey));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
