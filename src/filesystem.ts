import { existsSync, realpathSync } from "node:fs";
import { readFile, readdir, writeFile } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";

export const DEFAULT_BLOCKED_PATHS: readonly string[] = [
  ".env",
  ".env*",
  "*.pem",
  "*.key",
  ".git/config",
  ".git/hooks/**",
  ".gitconfig",
  ".bashrc",
  ".bash_profile",
  ".profile",
  ".npmrc",
  ".yarnrc",
  ".npmrc.yml",
  ".ssh/**",
];

function isWithinRoot(candidate: string, root: string): boolean {
  return candidate === root || candidate.startsWith(root.endsWith(sep) ? root : root + sep);
}

/**
 * Resolve `filePath` strictly within `root`.
 *
 * Defends against three common confinement bypasses:
 * 1. Null-byte injection prior to path resolution.
 * 2. Sibling prefix collisions (e.g. `/tmp/work-evil` vs `/tmp/work`).
 * 3. Symlink escapes on existing targets or non-existent targets placed under
 *    a symlinked ancestor directory.
 */
export function safePath(root: string, filePath: string): string {
  if (filePath.includes("\0")) {
    throw new Error(`Path traversal blocked (null byte): ${filePath}`);
  }

  const resolvedRoot = resolve(root);
  const realRoot = existsSync(resolvedRoot) ? realpathSync(resolvedRoot) : resolvedRoot;

  const resolved = resolve(resolvedRoot, filePath);
  if (!isWithinRoot(resolved, resolvedRoot)) {
    throw new Error(`Path traversal blocked: ${filePath}`);
  }

  // If the full path exists, verify its canonical real path stays within realRoot.
  if (existsSync(resolved)) {
    const real = realpathSync(resolved);
    if (!isWithinRoot(real, realRoot)) {
      throw new Error(`Symlink escape blocked: ${filePath} resolves to ${real}`);
    }
    return real;
  }

  // For non-existent targets (e.g. writes), walk upward to the nearest existing
  // ancestor so a symlinked parent directory cannot redirect the write outside root.
  let ancestor = dirname(resolved);
  while (!existsSync(ancestor)) {
    const parent = dirname(ancestor);
    if (parent === ancestor) {
      break;
    }
    ancestor = parent;
  }

  if (existsSync(ancestor)) {
    const realAncestor = realpathSync(ancestor);
    if (!isWithinRoot(realAncestor, realRoot)) {
      throw new Error(`Symlink escape blocked: ${filePath} parent resolves to ${realAncestor}`);
    }
  }

  return resolved;
}

export async function readConfinedFile(root: string, filePath: string): Promise<string> {
  const fullPath = safePath(root, filePath);
  return readFile(fullPath, "utf-8");
}

export async function writeConfinedFile(
  root: string,
  filePath: string,
  content: string,
): Promise<void> {
  const fullPath = safePath(root, filePath);
  await writeFile(fullPath, content, "utf-8");
}

export async function listConfinedDirectory(
  root: string,
  dirPath = ".",
): Promise<Array<{ name: string; type: "file" | "directory" }>> {
  const fullPath = safePath(root, dirPath);
  const entries = await readdir(fullPath, { withFileTypes: true });
  return entries.map((entry) => ({
    name: entry.name,
    type: entry.isDirectory() ? "directory" : "file",
  }));
}
