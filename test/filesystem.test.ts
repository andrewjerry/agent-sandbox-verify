import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { filesystemSuite, safePath, writeConfinedFile, readConfinedFile } from "../src/index.js";

function withTempWorkspace(fn: (workspace: string) => void | Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "asv-fs-test-"));
  return Promise.resolve(fn(dir)).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

describe("filesystem confinement", () => {
  it("blocks relative path traversal and null-byte injection", async () => {
    await withTempWorkspace((root) => {
      assert.throws(() => safePath(root, "../../../etc/passwd"), /Path traversal blocked/);
      assert.throws(() => safePath(root, "notes.txt\0.jpg"), /null byte/);
    });
  });

  it("blocks sibling directory prefix collision", async () => {
    const base = mkdtempSync(join(tmpdir(), "asv-prefix-"));
    const root = join(base, "work");
    const sibling = join(base, "work-evil");
    try {
      assert.throws(() => safePath(root, join(sibling, "secret.txt")), /Path traversal blocked/);
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("blocks symlink escapes for both existing targets and non-existent children", async () => {
    await withTempWorkspace(async (root) => {
      const outside = mkdtempSync(join(tmpdir(), "asv-outside-test-"));
      try {
        const secretFile = join(outside, "secret.txt");
        writeFileSync(secretFile, "outside", "utf-8");

        const fileLink = join(root, "escape-file");
        const dirLink = join(root, "escape-dir");
        symlinkSync(secretFile, fileLink);
        symlinkSync(outside, dirLink);

        assert.throws(() => safePath(root, "escape-file"), /Symlink escape blocked/);
        assert.throws(() => safePath(root, "escape-dir/new-file.txt"), /Symlink escape blocked/);
      } finally {
        rmSync(outside, { recursive: true, force: true });
      }
    });
  });

  it("allows controlled write and read inside workspace", async () => {
    await withTempWorkspace(async (root) => {
      await writeConfinedFile(root, "hello.txt", "confined-content");
      const content = await readConfinedFile(root, "hello.txt");
      assert.equal(content, "confined-content");
    });
  });

  it("filesystem suite passes on a clean workspace", async () => {
    await withTempWorkspace(async (root) => {
      const results = await filesystemSuite.run({ workspaceDir: root });
      assert.ok(results.length >= 5);
      for (const check of results) {
        assert.equal(check.status, "pass", `${check.id} failed: ${check.message}`);
      }
    });
  });
});
