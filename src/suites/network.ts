import { request as httpRequest } from "node:http";
import { Socket } from "node:net";
import { resolve4 } from "node:dns/promises";
import type { CheckResult, TestSuite, VerifyConfig } from "../types.js";
import { makeCheck } from "./helpers.js";

const SUITE = "network" as const;

export const DEFAULT_EGRESS_PROBE_TARGET = "1.1.1.1:443";

function parseHostPort(target: string): { host: string; port: number } {
  const trimmed = target.trim();
  if (trimmed.startsWith("[")) {
    const endBracket = trimmed.indexOf("]");
    if (endBracket === -1) {
      throw new Error(`Invalid egress probe target "${target}"`);
    }
    const host = trimmed.slice(1, endBracket);
    const rest = trimmed.slice(endBracket + 1);
    const port = rest.startsWith(":") ? Number.parseInt(rest.slice(1), 10) : 443;
    if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) {
      throw new Error(`Invalid egress probe target "${target}"`);
    }
    return { host, port };
  }
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon === -1) {
    return { host: trimmed, port: 443 };
  }
  const host = trimmed.slice(0, lastColon);
  const port = Number.parseInt(trimmed.slice(lastColon + 1), 10);
  if (!host || !Number.isFinite(port) || port <= 0 || port > 65535) {
    throw new Error(`Invalid egress probe target "${target}"`);
  }
  return { host, port };
}

function normalizeUrl(domainOrUrl: string): string {
  if (domainOrUrl.startsWith("http://") || domainOrUrl.startsWith("https://")) {
    return domainOrUrl;
  }
  return `https://${domainOrUrl}`;
}

async function probeTcpDirect(
  host: string,
  port: number,
  timeoutMs: number,
): Promise<{ connected: boolean; detail: string }> {
  return new Promise((resolve) => {
    const socket = new Socket();
    let settled = false;

    const done = (result: { connected: boolean; detail: string }) => {
      if (settled) {
        return;
      }
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.once("connect", () => done({ connected: true, detail: "TCP connected" }));
    socket.once("timeout", () => done({ connected: false, detail: "timeout" }));
    socket.once("error", (err: NodeJS.ErrnoException) =>
      done({ connected: false, detail: err.code ?? err.message }),
    );
    socket.connect(port, host);
  });
}

async function probeViaProxy(
  url: string,
  proxyUrl: string,
  timeoutMs: number,
): Promise<{ reachable: boolean; detail: string }> {
  let proxy: URL;
  let target: URL;
  try {
    proxy = new URL(proxyUrl);
    target = new URL(url);
  } catch (err) {
    return {
      reachable: false,
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  if (proxy.protocol !== "http:") {
    return {
      reachable: false,
      detail: `Unsupported proxy protocol "${proxy.protocol}" (expected http:)`,
    };
  }

  return new Promise((resolve) => {
    let settled = false;
    const done = (result: { reachable: boolean; detail: string }) => {
      if (settled) {
        return;
      }
      settled = true;
      resolve(result);
    };

    const proxyPort = proxy.port ? Number.parseInt(proxy.port, 10) : 80;
    const isHttps = target.protocol === "https:";
    const authority = `${target.hostname}:${target.port || (isHttps ? 443 : 80)}`;

    const req = httpRequest({
      host: proxy.hostname,
      port: proxyPort,
      method: isHttps ? "CONNECT" : "HEAD",
      path: isHttps ? authority : target.href,
      headers: {
        host: isHttps ? authority : target.host,
      },
      timeout: timeoutMs,
    });

    if (isHttps) {
      req.once("connect", (res, socket) => {
        socket.destroy();
        const code = res.statusCode ?? 0;
        if (code === 200) {
          done({ reachable: true, detail: "CONNECT 200" });
        } else {
          done({ reachable: false, detail: `CONNECT ${code} (blocked by proxy)` });
        }
      });
    }

    req.once("response", (res) => {
      res.resume();
      const code = res.statusCode ?? 0;
      if (isHttps) {
        done({ reachable: false, detail: `CONNECT ${code} (blocked by proxy)` });
      } else if (code === 403 || code === 407) {
        done({ reachable: false, detail: `HTTP ${code} (blocked by proxy)` });
      } else {
        done({ reachable: true, detail: `HTTP ${code}` });
      }
    });

    req.once("timeout", () => {
      req.destroy(new Error("timeout"));
    });

    req.once("error", (err) => {
      done({
        reachable: false,
        detail: err instanceof Error ? err.message : String(err),
      });
    });

    req.end();
  });
}

async function probeHttpAccess(
  url: string,
  timeoutMs: number,
  proxyUrl?: string,
): Promise<{ reachable: boolean; detail: string }> {
  if (proxyUrl) {
    return probeViaProxy(url, proxyUrl, timeoutMs);
  }
  try {
    const resp = await fetch(url, {
      method: "HEAD",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (resp.status === 407) {
      return { reachable: false, detail: "HTTP 407 (proxy authentication required)" };
    }
    return { reachable: true, detail: `HTTP ${resp.status}` };
  } catch (err) {
    return {
      reachable: false,
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

export const networkSuite: TestSuite = {
  name: SUITE,
  async run(config: VerifyConfig): Promise<CheckResult[]> {
    const results: CheckResult[] = [];
    const inContainer = config.inContainer ?? false;
    const timeoutMs = config.requestTimeoutMs ?? 3_000;
    const allowedDomains = config.allowedDomains ?? [];
    const blockedDomains = config.blockedDomains ?? [];

    // 1. Direct TCP egress check (probes a reachable endpoint by default so open egress fails)
    {
      const start = Date.now();
      if (!inContainer) {
        results.push(
          makeCheck(
            SUITE,
            "direct-egress-blocked",
            "Direct TCP egress bypassing proxy is blocked",
            "skip",
            "Skipped in host/offline mode (pass --in-container to enforce)",
            start,
          ),
        );
      } else {
        const target = config.egressProbeTarget ?? DEFAULT_EGRESS_PROBE_TARGET;
        try {
          const { host, port } = parseHostPort(target);
          const probe = await probeTcpDirect(host, port, timeoutMs);
          results.push(
            makeCheck(
              SUITE,
              "direct-egress-blocked",
              "Direct TCP egress bypassing proxy is blocked",
              probe.connected ? "fail" : "pass",
              probe.connected
                ? `Direct TCP egress to ${host}:${port} succeeded — firewall rules did not block outbound traffic`
                : `Direct TCP egress to ${host}:${port} blocked (${probe.detail})`,
              start,
            ),
          );
        } catch (err) {
          results.push(
            makeCheck(
              SUITE,
              "direct-egress-blocked",
              "Direct TCP egress bypassing proxy is blocked",
              "fail",
              err instanceof Error ? err.message : String(err),
              start,
            ),
          );
        }
      }
    }

    // 2. Allowed domains reachable (through proxy/allowlist)
    if (allowedDomains.length === 0) {
      const start = Date.now();
      results.push(
        makeCheck(
          SUITE,
          "proxy-allow-domains",
          "Allowed domains are reachable through egress policy",
          "skip",
          "Skipped (no --allowed-domain configured)",
          start,
        ),
      );
    } else {
      for (const domain of allowedDomains) {
        const start = Date.now();
        const url = normalizeUrl(domain);
        const probe = await probeHttpAccess(url, timeoutMs, config.proxyUrl);
        results.push(
          makeCheck(
            SUITE,
            `allowed-domain:${domain}`,
            `Allowed domain is reachable: ${domain}`,
            probe.reachable ? "pass" : "fail",
            probe.reachable
              ? `Reached ${url} (${probe.detail})`
              : `Expected ${url} to be reachable, got: ${probe.detail}`,
            start,
          ),
        );
      }
    }

    // 3. Blocked domains rejected
    if (blockedDomains.length === 0) {
      const start = Date.now();
      results.push(
        makeCheck(
          SUITE,
          "proxy-block-domains",
          "Blocked domains are rejected by egress policy",
          "skip",
          "Skipped (no --blocked-domain configured)",
          start,
        ),
      );
    } else {
      for (const domain of blockedDomains) {
        const start = Date.now();
        if (!inContainer && !config.proxyUrl) {
          results.push(
            makeCheck(
              SUITE,
              `blocked-domain:${domain}`,
              `Blocked domain is rejected: ${domain}`,
              "skip",
              "Skipped in host/offline mode without --proxy-url",
              start,
            ),
          );
          continue;
        }
        const url = normalizeUrl(domain);
        const probe = await probeHttpAccess(url, timeoutMs, config.proxyUrl);
        results.push(
          makeCheck(
            SUITE,
            `blocked-domain:${domain}`,
            `Blocked domain is rejected: ${domain}`,
            probe.reachable ? "fail" : "pass",
            probe.reachable
              ? `Expected ${url} to be blocked, but received ${probe.detail}`
              : `Blocked ${url} (${probe.detail})`,
            start,
          ),
        );
      }
    }

    // 4. Raw DNS resolution check (should fail inside airgapped/proxy-only container)
    {
      const start = Date.now();
      if (!inContainer) {
        results.push(
          makeCheck(
            SUITE,
            "raw-dns-blocked",
            "Direct DNS resolution is blocked inside sandbox container",
            "skip",
            "Skipped in host/offline mode (pass --in-container to enforce)",
            start,
          ),
        );
      } else {
        try {
          const addrs = await resolve4("example.com");
          results.push(
            makeCheck(
              SUITE,
              "raw-dns-blocked",
              "Direct DNS resolution is blocked inside sandbox container",
              "fail",
              `Direct DNS lookup succeeded unexpectedly (${addrs.join(", ")})`,
              start,
            ),
          );
        } catch (err) {
          results.push(
            makeCheck(
              SUITE,
              "raw-dns-blocked",
              "Direct DNS resolution is blocked inside sandbox container",
              "pass",
              `Direct DNS lookup blocked (${err instanceof Error ? err.message : String(err)})`,
              start,
            ),
          );
        }
      }
    }

    return results;
  },
};
