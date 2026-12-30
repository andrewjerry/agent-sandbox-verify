# agent-sandbox-verify

Empirical runtime security verification harness for containerized AI agent sandboxes.

**Target format:** TypeScript / Docker security verification CLI

## Planned Capabilities

- Deterministic test suites verifying container isolation invariants at runtime
- Checks for `/proc/self/environ` scrubbing, git config token leaks, and raw socket egress
- Symlink escape (`realpath`) and shell quote-splitting / path-expansion bypass tests
- Configurable canary secrets, workspace paths, and JSON/SARIF CI output

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
