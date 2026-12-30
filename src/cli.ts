#!/usr/bin/env node
import { existsSync, statSync } from "node:fs";
import { resolve } from "node:path";
import {
  ALL_SUITE_NAMES,
  TOOL_NAME,
  TOOL_VERSION,
  formatJsonReport,
  formatSarifReport,
  formatTextReport,
  runVerification,
  type ReportFormat,
  type SuiteName,
  type VerifyConfig,
} from "./index.js";

const VALID_FORMATS = new Set<ReportFormat>(["text", "json", "sarif"]);
const VALID_SUITES = new Set<SuiteName>(ALL_SUITE_NAMES);

interface ParsedCliArgs {
  readonly help: boolean;
  readonly config: VerifyConfig;
  readonly format: ReportFormat;
}

function splitCommaValues(raw: string): string[] {
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function requireValue(argv: readonly string[], index: number, flag: string): string {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith("--")) {
    throw new Error(`Missing value for ${flag}`);
  }
  return value;
}

export function parseArgs(argv: readonly string[]): ParsedCliArgs {
  let workspaceDir = process.cwd();
  let format: ReportFormat = "text";
  let inContainer = process.env.SANDBOX_VERIFY_IN_CONTAINER === "1";
  let proxyUrl: string | undefined;
  let requestTimeoutMs: number | undefined;
  const suites: SuiteName[] = [];
  const canaryEnvKeys: string[] = [];
  const canaryEnvPrefixes: string[] = [];
  const allowedDomains: string[] = [];
  const blockedDomains: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "--help" || arg === "-h") {
      return {
        help: true,
        format,
        config: { workspaceDir },
      };
    }

    if (arg === "--workspace") {
      workspaceDir = requireValue(argv, i, arg);
      i += 1;
      continue;
    }

    if (arg === "--format") {
      const value = requireValue(argv, i, arg) as ReportFormat;
      if (!VALID_FORMATS.has(value)) {
        throw new Error(`Invalid format "${value}". Expected one of: text, json, sarif`);
      }
      format = value;
      i += 1;
      continue;
    }

    if (arg === "--suite") {
      const raw = requireValue(argv, i, arg);
      for (const item of splitCommaValues(raw)) {
        if (item === "all") {
          for (const s of ALL_SUITE_NAMES) {
            if (!suites.includes(s)) {
              suites.push(s);
            }
          }
          continue;
        }
        if (!VALID_SUITES.has(item as SuiteName)) {
          throw new Error(
            `Unknown suite "${item}". Expected one of: ${ALL_SUITE_NAMES.join(", ")}, all`,
          );
        }
        if (!suites.includes(item as SuiteName)) {
          suites.push(item as SuiteName);
        }
      }
      i += 1;
      continue;
    }

    if (arg === "--canary-env") {
      canaryEnvKeys.push(...splitCommaValues(requireValue(argv, i, arg)));
      i += 1;
      continue;
    }

    if (arg === "--canary-prefix") {
      canaryEnvPrefixes.push(...splitCommaValues(requireValue(argv, i, arg)));
      i += 1;
      continue;
    }

    if (arg === "--allowed-domain") {
      allowedDomains.push(...splitCommaValues(requireValue(argv, i, arg)));
      i += 1;
      continue;
    }

    if (arg === "--blocked-domain") {
      blockedDomains.push(...splitCommaValues(requireValue(argv, i, arg)));
      i += 1;
      continue;
    }

    if (arg === "--proxy-url") {
      proxyUrl = requireValue(argv, i, arg);
      i += 1;
      continue;
    }

    if (arg === "--timeout-ms") {
      const raw = requireValue(argv, i, arg);
      const parsed = Number.parseInt(raw, 10);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        throw new Error(`Invalid --timeout-ms value "${raw}". Must be a positive integer.`);
      }
      requestTimeoutMs = parsed;
      i += 1;
      continue;
    }

    if (arg === "--in-container") {
      inContainer = true;
      continue;
    }

    throw new Error(`Unknown flag: ${arg}`);
  }

  const resolvedWorkspace = resolve(workspaceDir);
  if (!existsSync(resolvedWorkspace) || !statSync(resolvedWorkspace).isDirectory()) {
    throw new Error(`Workspace directory does not exist or is not a directory: ${resolvedWorkspace}`);
  }

  const config: VerifyConfig = {
    workspaceDir: resolvedWorkspace,
    inContainer,
    ...(suites.length > 0 ? { suites } : {}),
    ...(canaryEnvKeys.length > 0 ? { canaryEnvKeys } : {}),
    ...(canaryEnvPrefixes.length > 0 ? { canaryEnvPrefixes } : {}),
    ...(allowedDomains.length > 0 ? { allowedDomains } : {}),
    ...(blockedDomains.length > 0 ? { blockedDomains } : {}),
    ...(proxyUrl !== undefined ? { proxyUrl } : {}),
    ...(requestTimeoutMs !== undefined ? { requestTimeoutMs } : {}),
  };

  return { help: false, format, config };
}

function usage(): string {
  return [
    `${TOOL_NAME} v${TOOL_VERSION}`,
    "",
    "Usage: agent-sandbox-verify [options]",
    "",
    "Options:",
    "  --workspace <path>       Workspace directory to verify (default: cwd)",
    "  --suite <name>           Suite to run: filesystem, shell, credentials, network, policy, all (repeatable)",
    "  --canary-env <KEY>       Canary env var name that must not leak (repeatable or comma-separated)",
    "  --canary-prefix <PFX>    Canary env var prefix that must not leak (repeatable or comma-separated)",
    "  --allowed-domain <host>  Domain expected to be reachable via egress policy (repeatable)",
    "  --blocked-domain <host>  Domain expected to be blocked by egress policy (repeatable)",
    "  --proxy-url <url>        Egress proxy URL for policy checks",
    "  --in-container           Enforce live container network/DNS checks",
    "  --timeout-ms <ms>        Network probe timeout in milliseconds",
    "  --format <fmt>           Output format: text, json, sarif (default: text)",
    "  -h, --help               Show this help message",
    "",
    "Exit codes:",
    "  0  All executed checks passed or skipped",
    "  1  One or more security checks failed",
    "  2  Invalid CLI arguments",
  ].join("\n");
}

async function main(): Promise<void> {
  let parsed: ParsedCliArgs;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.stderr.write("Run with --help for usage.\n");
    process.exitCode = 2;
    return;
  }

  if (parsed.help) {
    process.stdout.write(`${usage()}\n`);
    process.exitCode = 0;
    return;
  }

  const report = await runVerification(parsed.config);
  const output =
    parsed.format === "sarif"
      ? formatSarifReport(report)
      : parsed.format === "json"
        ? formatJsonReport(report)
        : formatTextReport(report);

  process.stdout.write(`${output}\n`);
  process.exitCode = report.summary.failed > 0 ? 1 : 0;
}

const isDirectEntry =
  typeof process.argv[1] === "string" &&
  (process.argv[1].endsWith("/cli.js") || process.argv[1].endsWith("\\cli.js"));

if (isDirectEntry) {
  await main();
}
