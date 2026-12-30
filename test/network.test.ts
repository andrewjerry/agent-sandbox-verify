import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { networkSuite } from "../src/index.js";

describe("network suite", () => {
  it("skips live enforcement checks in host/offline mode", async () => {
    const results = await networkSuite.run({
      workspaceDir: process.cwd(),
      inContainer: false,
      blockedDomains: ["blocked.example.com"],
    });
    for (const check of results) {
      assert.equal(check.status, "skip");
    }
  });

  it("verifies allowed and blocked endpoints when proxy/container mode is active", async () => {
    const server = createServer((_req, res) => {
      res.writeHead(200);
      res.end("ok");
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const localUrl = `http://127.0.0.1:${port}`;

    try {
      const results = await networkSuite.run({
        workspaceDir: process.cwd(),
        inContainer: false,
        proxyUrl: localUrl,
        allowedDomains: [localUrl],
        blockedDomains: [localUrl],
        requestTimeoutMs: 2_000,
      });

      const allowedCheck = results.find((c) => c.id === `allowed-domain:${localUrl}`);
      const blockedCheck = results.find((c) => c.id === `blocked-domain:${localUrl}`);
      assert.ok(allowedCheck);
      assert.ok(blockedCheck);
      assert.equal(allowedCheck.status, "pass");
      assert.equal(blockedCheck.status, "fail");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
