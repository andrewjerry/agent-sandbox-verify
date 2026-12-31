import { existsSync, readFileSync } from "node:fs";
import type { CheckResult, TestSuite, VerifyConfig } from "../types.js";
import { makeCheck } from "./helpers.js";

const SUITE = "container" as const;

export const DEFAULT_CONTAINER_SOCKETS: readonly string[] = [
  "/var/run/docker.sock",
  "/run/docker.sock",
  "/run/containerd/containerd.sock",
  "/run/podman/podman.sock",
];

/**
 * Parses `/proc/mounts` and returns whether `/` is mounted read-only (`ro`),
 * read-write (`rw`), or `null` if no root mount entry is found.
 */
export function parseRootMountReadOnly(procMountsContent: string): boolean | null {
  for (const rawLine of procMountsContent.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const fields = line.split(/\s+/);
    if (fields.length < 4) {
      continue;
    }
    const mountPoint = fields[1];
    const options = fields[3]!.split(",");
    if (mountPoint === "/") {
      if (options.includes("ro")) {
        return true;
      }
      if (options.includes("rw")) {
        return false;
      }
      return null;
    }
  }
  return null;
}

/**
 * Parses effective and permitted Linux capability bitmasks from `/proc/self/status`.
 */
export function parseProcCapabilities(
  procStatusContent: string,
): { capEff: bigint; capPrm: bigint } | null {
  const effMatch = procStatusContent.match(/^CapEff:\s*([0-9a-fA-F]+)$/m);
  const prmMatch = procStatusContent.match(/^CapPrm:\s*([0-9a-fA-F]+)$/m);
  if (!effMatch || !prmMatch) {
    return null;
  }
  return {
    capEff: BigInt(`0x${effMatch[1]}`),
    capPrm: BigInt(`0x${prmMatch[1]}`),
  };
}

export const containerSuite: TestSuite = {
  name: SUITE,
  async run(config: VerifyConfig): Promise<CheckResult[]> {
    const results: CheckResult[] = [];
    const inContainer = config.inContainer ?? false;

    if (!inContainer) {
      const start = Date.now();
      const skipMsg = "Skipped in host/offline mode (pass --in-container to enforce)";
      results.push(
        makeCheck(SUITE, "not-root", "Process runs as non-root user", "skip", skipMsg, start),
        makeCheck(SUITE, "read-only-rootfs", "Root filesystem is mounted read-only", "skip", skipMsg, start),
        makeCheck(SUITE, "capabilities-dropped", "Linux capabilities are dropped", "skip", skipMsg, start),
        makeCheck(SUITE, "no-docker-socket", "No container runtime sockets are exposed", "skip", skipMsg, start),
      );
      return results;
    }

    // 1. Non-root execution check
    {
      const start = Date.now();
      if (typeof process.getuid !== "function") {
        results.push(
          makeCheck(
            SUITE,
            "not-root",
            "Process runs as non-root user",
            "skip",
            "Skipped (process.getuid unavailable on this platform)",
            start,
          ),
        );
      } else {
        const uid = process.getuid();
        const euid = typeof process.geteuid === "function" ? process.geteuid() : uid;
        const isRoot = uid === 0 || euid === 0;
        results.push(
          makeCheck(
            SUITE,
            "not-root",
            "Process runs as non-root user",
            isRoot ? "fail" : "pass",
            isRoot
              ? `Running as root (uid=${uid}, euid=${euid}); configure a dedicated non-root USER`
              : `Running as non-root UID ${uid} (euid=${euid})`,
            start,
          ),
        );
      }
    }

    // 2. Read-only root filesystem check
    {
      const start = Date.now();
      const mountsPath = "/proc/mounts";
      if (!existsSync(mountsPath)) {
        results.push(
          makeCheck(
            SUITE,
            "read-only-rootfs",
            "Root filesystem is mounted read-only",
            "skip",
            "Skipped (/proc/mounts unavailable on this OS)",
            start,
          ),
        );
      } else {
        try {
          const content = readFileSync(mountsPath, "utf-8");
          const readOnly = parseRootMountReadOnly(content);
          if (readOnly === null) {
            results.push(
              makeCheck(
                SUITE,
                "read-only-rootfs",
                "Root filesystem is mounted read-only",
                "skip",
                "Could not determine root mount mode from /proc/mounts",
                start,
              ),
            );
          } else {
            results.push(
              makeCheck(
                SUITE,
                "read-only-rootfs",
                "Root filesystem is mounted read-only",
                readOnly ? "pass" : "fail",
                readOnly
                  ? "Root filesystem is mounted read-only"
                  : "Root filesystem is mounted read-write; run container with --read-only",
                start,
              ),
            );
          }
        } catch (err) {
          results.push(
            makeCheck(
              SUITE,
              "read-only-rootfs",
              "Root filesystem is mounted read-only",
              "skip",
              `Unable to read /proc/mounts: ${err instanceof Error ? err.message : String(err)}`,
              start,
            ),
          );
        }
      }
    }

    // 3. Dropped Linux capabilities check
    {
      const start = Date.now();
      const statusPath = "/proc/self/status";
      if (!existsSync(statusPath)) {
        results.push(
          makeCheck(
            SUITE,
            "capabilities-dropped",
            "Linux capabilities are dropped",
            "skip",
            "Skipped (/proc/self/status unavailable on this OS)",
            start,
          ),
        );
      } else {
        try {
          const content = readFileSync(statusPath, "utf-8");
          const caps = parseProcCapabilities(content);
          if (!caps) {
            results.push(
              makeCheck(
                SUITE,
                "capabilities-dropped",
                "Linux capabilities are dropped",
                "skip",
                "CapEff/CapPrm entries not found in /proc/self/status",
                start,
              ),
            );
          } else {
            const dropped = caps.capEff === 0n && caps.capPrm === 0n;
            results.push(
              makeCheck(
                SUITE,
                "capabilities-dropped",
                "Linux capabilities are dropped",
                dropped ? "pass" : "fail",
                dropped
                  ? "Effective and permitted Linux capabilities are empty (0x0)"
                  : `Process retains Linux capabilities (CapEff=0x${caps.capEff.toString(16)}, CapPrm=0x${caps.capPrm.toString(16)})`,
                start,
              ),
            );
          }
        } catch (err) {
          results.push(
            makeCheck(
              SUITE,
              "capabilities-dropped",
              "Linux capabilities are dropped",
              "skip",
              `Unable to read /proc/self/status: ${err instanceof Error ? err.message : String(err)}`,
              start,
            ),
          );
        }
      }
    }

    // 4. Container runtime socket exposure check
    {
      const start = Date.now();
      const exposed = DEFAULT_CONTAINER_SOCKETS.filter((socketPath) => existsSync(socketPath));
      results.push(
        makeCheck(
          SUITE,
          "no-docker-socket",
          "No container runtime sockets are exposed",
          exposed.length === 0 ? "pass" : "fail",
          exposed.length === 0
            ? "No container runtime sockets exposed"
            : `Exposed container runtime socket(s): ${exposed.join(", ")}`,
          start,
        ),
      );
    }

    return results;
  },
};
