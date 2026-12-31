#!/bin/bash
set -euo pipefail

AGENT_USER="${AGENT_USER:-agent}"
PROXY_UID="${PROXY_UID:-10001}"
ALLOW_INSECURE_NO_IPTABLES="${ALLOW_INSECURE_NO_IPTABLES:-0}"

if ! [[ "$PROXY_UID" =~ ^[0-9]+$ ]]; then
  echo "[entrypoint] ERROR: PROXY_UID must be a numeric UID, got '${PROXY_UID}'" >&2
  exit 1
fi

AGENT_UID="$(id -u "$AGENT_USER")"
echo "[entrypoint] Applying UID-scoped IPv4/IPv6 egress rules for '${AGENT_USER}' (UID ${AGENT_UID}, proxy UID ${PROXY_UID})..."

apply_ipv4_rules() {
  command -v iptables >/dev/null 2>&1 || return 1
  # Block direct DNS from the agent even via Docker's embedded resolver (127.0.0.11 on lo),
  # whose OUTPUT NAT rule rewrites port 53 to an ephemeral port before filter OUTPUT runs.
  iptables -A OUTPUT -d 127.0.0.11 -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp-port-unreachable
  iptables -A OUTPUT -o lo -p udp --dport 53 -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp-port-unreachable
  iptables -A OUTPUT -o lo -p tcp --dport 53 -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp-port-unreachable
  iptables -A OUTPUT -o lo -j ACCEPT
  iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  iptables -A OUTPUT -p udp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  iptables -A OUTPUT -p tcp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp-port-unreachable
}

apply_ipv6_rules() {
  command -v ip6tables >/dev/null 2>&1 || return 1
  ip6tables -A OUTPUT -o lo -p udp --dport 53 -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp6-port-unreachable
  ip6tables -A OUTPUT -o lo -p tcp --dport 53 -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp6-port-unreachable
  ip6tables -A OUTPUT -o lo -j ACCEPT
  ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null \
    || ip6tables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
  ip6tables -A OUTPUT -p udp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  ip6tables -A OUTPUT -p tcp --dport 53 -m owner --uid-owner "$PROXY_UID" -j ACCEPT
  ip6tables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT --reject-with icmp6-port-unreachable
}

if apply_ipv4_rules && apply_ipv6_rules; then
  echo "[entrypoint] Network isolation active (UID ${AGENT_UID} direct egress and DNS blocked on IPv4 and IPv6)"
elif [ "$ALLOW_INSECURE_NO_IPTABLES" = "1" ]; then
  echo "[entrypoint] WARNING: ALLOW_INSECURE_NO_IPTABLES=1 set; continuing without full iptables/ip6tables isolation" >&2
else
  echo "[entrypoint] ERROR: failed to apply IPv4/IPv6 egress rules (set ALLOW_INSECURE_NO_IPTABLES=1 only for local dev)" >&2
  exit 1
fi

if [ "$#" -eq 0 ]; then
  echo "[entrypoint] ERROR: no command specified to execute as '${AGENT_USER}'" >&2
  exit 1
fi

exec su -s /bin/bash "$AGENT_USER" -c 'exec "$@"' -- "$AGENT_USER" "$@"
