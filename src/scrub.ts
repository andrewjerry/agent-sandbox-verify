export interface ScrubEnvOptions {
  readonly keys?: readonly string[];
  readonly prefixes?: readonly string[];
}

export interface ScrubEnvResult {
  readonly removedKeys: string[];
  readonly captured: Record<string, string>;
}

/**
 * Remove sensitive keys and prefix-matched variables from an environment object
 * in place and return the removed entries separately so callers can keep them
 * out of spawned subprocesses.
 */
export function scrubEnv(
  env: Record<string, string | undefined>,
  options: ScrubEnvOptions = {},
): ScrubEnvResult {
  const exactKeys = new Set(options.keys ?? []);
  const prefixes = options.prefixes ?? [];

  const removedKeys: string[] = [];
  const captured: Record<string, string> = {};

  for (const key of Object.keys(env)) {
    const matchesExact = exactKeys.has(key);
    const matchesPrefix = prefixes.some((prefix) => prefix.length > 0 && key.startsWith(prefix));
    if (!matchesExact && !matchesPrefix) {
      continue;
    }

    const value = env[key];
    if (value !== undefined) {
      captured[key] = value;
    }
    delete env[key];
    removedKeys.push(key);
  }

  return { removedKeys, captured };
}
