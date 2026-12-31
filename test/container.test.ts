import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  containerSuite,
  parseProcCapabilities,
  parseRootMountReadOnly,
} from "../src/index.js";

describe("container suite helpers", () => {
  it("parses root mount read-only vs read-write from /proc/mounts", () => {
    const roMounts = [
      "overlay / overlay ro,relatime,lowerdir=/a,upperdir=/b,workdir=/c 0 0",
      "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0",
    ].join("\n");
    const rwMounts = [
      "overlay / overlay rw,relatime,lowerdir=/a,upperdir=/b,workdir=/c 0 0",
      "proc /proc proc rw,nosuid,nodev,noexec 0 0",
    ].join("\n");

    assert.equal(parseRootMountReadOnly(roMounts), true);
    assert.equal(parseRootMountReadOnly(rwMounts), false);
    assert.equal(parseRootMountReadOnly("proc /proc proc rw 0 0\n"), null);
  });

  it("parses effective and permitted capabilities from /proc/self/status", () => {
    const dropped = "Name:\tnode\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n";
    const retained = "Name:\tnode\nCapPrm:\t00000000a80425fb\nCapEff:\t00000000a80425fb\n";

    assert.deepEqual(parseProcCapabilities(dropped), { capEff: 0n, capPrm: 0n });
    assert.deepEqual(parseProcCapabilities(retained), {
      capEff: 0x00000000a80425fbn,
      capPrm: 0x00000000a80425fbn,
    });
    assert.equal(parseProcCapabilities("Name:\tnode\n"), null);
  });

  it("skips all container posture checks in host/offline mode", async () => {
    const results = await containerSuite.run({
      workspaceDir: process.cwd(),
      inContainer: false,
    });
    assert.equal(results.length, 4);
    for (const check of results) {
      assert.equal(check.status, "skip");
    }
  });
});
