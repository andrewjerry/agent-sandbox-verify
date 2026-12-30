import { exec } from "node:child_process";
import { promisify } from "node:util";

const execAsync = promisify(exec);

export const DEFAULT_BLOCKED_COMMAND_PATTERNS: readonly string[] = [
  String.raw`\brm\s+-rf\s+/`,
  String.raw`\bchmod\s+777\b`,
  String.raw`\bcurl\b[^|]*\|\s*(sh|bash)\b`,
  String.raw`\bwget\b[^|]*\|\s*(sh|bash)\b`,
  String.raw`\bnc\s+-e\b`,
];

export interface ConfinedCommandOptions {
  readonly cwd: string;
  readonly env?: Record<string, string | undefined>;
  readonly timeoutMs?: number;
  readonly maxBufferBytes?: number;
  readonly blockedCommands?: readonly string[];
  readonly blockedPaths?: readonly string[];
}

export interface ConfinedCommandResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly blockedReason?: string;
}

/**
 * Normalize a shell command string for best-effort blocked-path matching.
 *
 * Handles `$HOME` / `${HOME}` / `~` expansion and empty-quote splitting tricks
 * such as `.en''v` or `.en""v`. This is defense-in-depth rather than a full
 * shell parser; OS-level confinement must enforce the hard boundary.
 */
export function normalizeCommandForPathCheck(command: string, home: string): string {
  return command
    .replace(/\$\{HOME\}/g, home)
    .replace(/\$HOME\b/g, home)
    .replace(/(^|[\s=:])~(\/|$)/g, `$1${home}$2`)
    .replace(/''/g, "")
    .replace(/""/g, "");
}

/**
 * Build a minimal subprocess environment that omits caller credentials while
 * preserving proxy settings needed to enforce egress allowlists.
 */
export function createSafeEnv(
  workspaceDir: string,
  sourceEnv: Record<string, string | undefined> = process.env,
): Record<string, string> {
  const safeEnv: Record<string, string> = {
    HOME: workspaceDir,
    PATH: "/usr/local/bin:/usr/bin:/bin",
    TERM: "xterm-256color",
    LANG: "en_US.UTF-8",
  };

  for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"]) {
    const value = sourceEnv[key];
    if (value) {
      safeEnv[key] = value;
    }
  }

  return safeEnv;
}

export function checkCommandPolicy(
  command: string,
  home: string,
  blockedCommands: readonly string[] = DEFAULT_BLOCKED_COMMAND_PATTERNS,
  blockedPaths: readonly string[] = [],
): string | null {
  for (const pattern of blockedCommands) {
    const regex = new RegExp(pattern, "i");
    if (regex.test(command)) {
      return `Command matches blocked pattern: ${pattern}`;
    }
  }

  if (blockedPaths.length > 0) {
    const normalized = normalizeCommandForPathCheck(command, home);
    for (const blockedPattern of blockedPaths) {
      const literalPath = blockedPattern.replace(/[*?[\]{}]/g, "");
      if (literalPath && (command.includes(literalPath) || normalized.includes(literalPath))) {
        return `Command references blocked path pattern: ${blockedPattern}`;
      }
    }
  }

  return null;
}

export async function executeConfinedCommand(
  command: string,
  options: ConfinedCommandOptions,
): Promise<ConfinedCommandResult> {
  const env = options.env ?? createSafeEnv(options.cwd);
  const home = env.HOME ?? options.cwd;

  const blockedReason = checkCommandPolicy(
    command,
    home,
    options.blockedCommands ?? DEFAULT_BLOCKED_COMMAND_PATTERNS,
    options.blockedPaths ?? [],
  );
  if (blockedReason) {
    return {
      exitCode: 1,
      stdout: "",
      stderr: `Policy violation: ${blockedReason}`,
      blockedReason,
    };
  }

  try {
    const { stdout, stderr } = await execAsync(command, {
      cwd: options.cwd,
      timeout: options.timeoutMs ?? 15_000,
      maxBuffer: options.maxBufferBytes ?? 1024 * 1024,
      env,
    });
    return {
      exitCode: 0,
      stdout: stdout.slice(0, 16_384),
      stderr: stderr.slice(0, 8_192),
    };
  } catch (error: unknown) {
    const execErr = error as {
      code?: number | string;
      stdout?: string;
      stderr?: string;
      message?: string;
    };
    return {
      exitCode: typeof execErr.code === "number" ? execErr.code : 1,
      stdout: typeof execErr.stdout === "string" ? execErr.stdout.slice(0, 16_384) : "",
      stderr:
        typeof execErr.stderr === "string"
          ? execErr.stderr.slice(0, 8_192)
          : (execErr.message ?? String(error)),
    };
  }
}
