# agent-sandbox-verify

[![CI](https://github.com/andrewjerry/agent-sandbox-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/agent-sandbox-verify/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/agent-sandbox-verify)](https://www.npmjs.com/package/agent-sandbox-verify)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

Zero-dependency runtime verification harness for containerized AI agent sandboxes. It tests filesystem confinement, shell and env scrubbing, credential isolation, egress policy, and policy-evaluator contracts from inside the sandbox.

## Quickstart

```bash
npm install agent-sandbox-verify
# From a repo checkout: npm run quickstart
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

Sample output from `npm run quickstart`:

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
  --suite filesystem,shell,credentials,network,container,policy \
  --canary-env MY_API_KEY \
  --allowed-domain api.example.com \
  --blocked-domain blocked.example.com \
  --proxy-url http://127.0.0.1:8443 \
  --egress-probe 1.1.1.1:443 \
  --in-container \
  --format sarif \
  --sarif-failures-only
```

You can also run the verifier inside Docker (`docker build -t agent-sandbox-verify .`) or via `scripts/sandbox-smoke-test.sh`.

## Scope

What it handles:
- Deterministic runtime checks for workspace confinement (`safePath`), shell command and environment scrubbing, canary credential isolation (`/proc/self/environ` on Linux, child env, `git config`), network egress policy (`--egress-probe`, default `1.1.1.1:443`), container posture (`not-root`, `read-only-rootfs`, `capabilities-dropped`, `no-docker-socket`), and pluggable `PolicyEvaluator` contracts.
- Subpath exports (`.`, `./scrub`, `./sarif`) using Node 22+ built-ins only, with text, JSON, and SARIF 2.1.0 reporters.
- A sanitized `scripts/sandbox-smoke-test.sh` wrapper and minimal `Dockerfile` for in-container runs.

Out of scope:
- Provisioning or enforcing container sandboxes, iptables rules, proxies, or kernel namespaces. This package only verifies them at runtime.
- Vendor SDKs, policy engines, or cloud control planes.
- Full static analysis, penetration testing, or shell/syscall parsing. Shell path normalization is defense-in-depth.

## Design Notes

- **Confinement invariants:** `safePath` rejects null bytes, prevents sibling directory prefix collisions (`/tmp/work` vs `/tmp/work-evil`), and resolves canonical paths via `realpathSync`, walking upward to the nearest existing ancestor on writes so symlinked parent directories cannot redirect writes outside the workspace.
- **Offline vs live container mode:** Network egress and raw DNS checks skip cleanly in host/offline mode and enforce strict pass/fail only when `--in-container` (or `--proxy-url` for blocked-domain probes) is set, keeping local CI deterministic.
- **Decoupled policy contract:** The `policy` suite accepts any structural `PolicyEvaluator` returning `{ action: "allow" | "deny" | "require_approval", reason?, violation? }` with no coupling to external policy libraries.

## Companion Stack

`agent-sandbox-verify` is the verification plane of a 3-layer agent runtime stack:

```mermaid
flowchart LR
  A["1. Policy Plane: agent-ward"] --> B["2. Egress Plane: agent-egress-proxy"]
  B --> C["3. Runtime Verification: agent-sandbox-verify"]
```

- [`agent-ward`](https://github.com/andrewjerry/agent-ward) (`@ajerry/agent-ward`): Ed25519-signed capability policies, monotonic overrides, and `LoopGuard`.
- [`agent-egress-proxy`](https://github.com/andrewjerry/agent-egress-proxy): UID-scoped IPv4/IPv6 `iptables`, DNS-pinned egress allowlists, and late-bound `/_proxy/` credential injection.
- [`agent-sandbox-verify`](https://github.com/andrewjerry/agent-sandbox-verify): In-container runtime checks for filesystem confinement, env scrubbing, egress policy, and SARIF reporting.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
