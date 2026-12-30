# agent-sandbox-verify

[![CI](https://github.com/andrewjerry/agent-sandbox-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/agent-sandbox-verify/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/agent-sandbox-verify)](https://github.com/andrewjerry/agent-sandbox-verify/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](https://nodejs.org)

Zero-dependency runtime verification harness that empirically checks filesystem confinement, shell/env scrubbing, credential isolation, egress policy, and policy-evaluator contracts inside containerized AI agent sandboxes.

## Quickstart

```bash
npm install agent-sandbox-verify
node examples/quickstart.mjs
```

```js
import { runVerification, buildSarifLog } from "agent-sandbox-verify";

const report = await runVerification({
  workspaceDir: process.cwd(),
  suites: ["filesystem", "shell", "credentials", "policy"],
  canaryEnvKeys: ["SANDBOX_CANARY_KEY"],
});
const sarif = buildSarifLog(report);
console.log(report.summary, sarif.version);
```

Verified output from `npm run quickstart`:

```json
{
  "tool": "agent-sandbox-verify",
  "summary": {
    "total": 16,
    "passed": 15,
    "failed": 0,
    "skipped": 1,
    "durationMs": 50
  },
  "sarifVersion": "2.1.0",
  "sarifRules": 16,
  "sarifResults": 16
}
```

CLI usage (exits `0` pass, `1` finding/failure, `2` invalid args):

```bash
agent-sandbox-verify \
  --workspace /workspace \
  --suite filesystem,shell,credentials,network,policy \
  --canary-env MY_API_KEY \
  --allowed-domain api.example.com \
  --blocked-domain blocked.example.com \
  --in-container \
  --format sarif
```

You can also run the verifier inside Docker (`docker build -t agent-sandbox-verify .`) or via `scripts/sandbox-smoke-test.sh`.

## Scope & Non-Goals

**Does:**
- Executes deterministic runtime checks against workspace confinement (`safePath`), shell command/environment scrubbing, canary credential isolation (`/proc/self/environ` on Linux, child env, `git config`), network egress policy, and pluggable `PolicyEvaluator` contracts.
- Ships zero runtime dependencies (Node 22+ stdlib only) with explicit exports (`.`, `./scrub`, `./sarif`) and emits text, JSON, and SARIF 2.1.0 reports.
- Provides a sanitized `scripts/sandbox-smoke-test.sh` wrapper and minimal `Dockerfile` for in-container verification.

**Does not:**
- Provision, configure, or enforce container sandboxes, iptables rules, proxies, or kernel namespaces (it only verifies them at runtime).
- Depend on any vendor SDK, policy engine, cloud control plane, or external runtime npm package.
- Replace static analysis, penetration testing, or full shell/syscall parsing (shell path normalization is defense-in-depth).

## Design Notes

- **Confinement invariants:** `safePath` rejects null bytes, prevents sibling directory prefix collisions (`/tmp/work` vs `/tmp/work-evil`), and resolves canonical paths via `realpathSync`—walking upward to the nearest existing ancestor on writes so symlinked parent directories cannot redirect writes outside the workspace.
- **Offline vs live container mode:** Network egress and raw DNS checks skip cleanly in host/offline mode and enforce strict pass/fail only when `--in-container` (or `--proxy-url` for blocked-domain probes) is set, keeping local CI deterministic.
- **Decoupled policy contract:** The `policy` suite accepts any structural `PolicyEvaluator` returning `{ action: "allow" | "deny" | "require_approval", reason?, violation? }` with zero coupling to external policy libraries.

## Status

Active `v0.x` — APIs may shift before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
