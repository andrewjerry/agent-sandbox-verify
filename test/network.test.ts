import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createServer as createTcpServer, type AddressInfo } from "node:net";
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

  it("treats HTTP 403 from egress proxy as blocked", async () => {
    const proxy = createServer((_req, res) => {
      res.writeHead(403, { "content-type": "text/plain" });
      res.end("Blocked by egress policy");
    });

    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    const port = (proxy.address() as AddressInfo).port;
    const proxyUrl = `http://127.0.0.1:${port}`;
    const blockedUrl = "http://blocked.example.test/check";

    try {
      const results = await networkSuite.run({
        workspaceDir: process.cwd(),
        inContainer: false,
        proxyUrl,
        allowedDomains: [blockedUrl],
        blockedDomains: [blockedUrl],
        requestTimeoutMs: 2_000,
      });

      const allowedCheck = results.find((c) => c.id === `allowed-domain:${blockedUrl}`);
      const blockedCheck = results.find((c) => c.id === `blocked-domain:${blockedUrl}`);
      assert.equal(allowedCheck?.status, "fail");
      assert.equal(blockedCheck?.status, "pass");
      assert.ok(blockedCheck?.message.includes("403"));
    } finally {
      await new Promise<void>((resolve) => proxy.close(() => resolve()));
    }
  });

  it("routes HTTPS CONNECT probes through proxyUrl and distinguishes 200 vs 403", async () => {
    const proxy = createServer();
    proxy.on("connect", (req, socket) => {
      if (req.url === "allowed.example.test:443") {
        socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      } else {
        socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
      }
      socket.end();
    });

    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    const port = (proxy.address() as AddressInfo).port;
    const proxyUrl = `http://127.0.0.1:${port}`;

    try {
      const results = await networkSuite.run({
        workspaceDir: process.cwd(),
        inContainer: false,
        proxyUrl,
        allowedDomains: ["allowed.example.test"],
        blockedDomains: ["blocked.example.test"],
        requestTimeoutMs: 2_000,
      });

      const allowedCheck = results.find((c) => c.id === "allowed-domain:allowed.example.test");
      const blockedCheck = results.find((c) => c.id === "blocked-domain:blocked.example.test");
      assert.equal(allowedCheck?.status, "pass");
      assert.equal(blockedCheck?.status, "pass");
      assert.ok(allowedCheck?.message.includes("CONNECT 200"));
      assert.ok(blockedCheck?.message.includes("CONNECT 403"));
    } finally {
      await new Promise<void>((resolve) => proxy.close(() => resolve()));
    }
  });

  it("fails direct-egress-blocked when egressProbeTarget accepts a TCP connection", async () => {
    const server = createTcpServer((socket) => socket.end());
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;

    try {
      const results = await networkSuite.run({
        workspaceDir: process.cwd(),
        inContainer: true,
        egressProbeTarget: `127.0.0.1:${port}`,
        requestTimeoutMs: 2_000,
      });

      const directCheck = results.find((c) => c.id === "direct-egress-blocked");
      assert.equal(directCheck?.status, "fail");
      assert.ok(directCheck?.message.includes(`127.0.0.1:${port}`));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
