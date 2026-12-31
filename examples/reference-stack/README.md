# AI Agent Security Trio Reference Stack

Offline 3-container Docker Compose proof wiring `@ajerry/agent-ward`, `agent-egress-proxy`, and `agent-sandbox-verify` together:

- `upstream-stub`: local Node HTTP server on port `8080` returning `200 OK` on `/health`.
- `egress-proxy`: `agent-egress-proxy@0.1.1` running as UID `10001` with `allowPrivateNetworks: true` strictly for the offline Docker bridge stub, allowing `upstream-stub` and blocking `blocked.example.test`.
- `agent`: `agent-sandbox-verify` sharing the proxy's network namespace as UID `10002`, with UID-scoped IPv4/IPv6 `iptables`/`ip6tables` blocking direct egress and DNS, running a signed `@ajerry/agent-ward@0.1.0` policy through `runVerification`.

## Run

```bash
docker compose -f examples/reference-stack/docker-compose.yml up --build --abort-on-container-exit --exit-code-from agent
```

## Tear Down

```bash
docker compose -f examples/reference-stack/docker-compose.yml down -v
```

## Run From This Directory

```bash
cd examples/reference-stack && docker compose up --build --abort-on-container-exit --exit-code-from agent && docker compose down -v
```
