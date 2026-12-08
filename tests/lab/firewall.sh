#!/bin/sh
# Drops everything that arrives from the Internet interface for a container on this host, except
# from the addresses in ALLOW_FROM (empty by default: nobody). The lab publishes no ports, so this is
# a second barrier: a port published by mistake would still be unreachable.
#
# Docker publishes container ports through the FORWARD chain, which the INPUT chain (and tools such
# as ufw) never sees. Docker reserves the DOCKER-USER chain for rules like these: it is evaluated
# before Docker's own rules and Docker never rewrites it. Only that chain is touched: the host's own
# services (SSH) and every other rule stay exactly as they are.
#
#   firewall.sh apply    install or refresh the rules (idempotent)
#   firewall.sh check    exit 0 only if the rules are in place
#   firewall.sh remove   take them out again (do this only after `lab.sh down all`)
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
[ -f "$DIR/lab.env" ] || { echo "missing $DIR/lab.env (copy lab.env.example)" >&2; exit 2; }
. "$DIR/lab.env"
CHAIN=WATCHTOWER-LAB
case "${1:-}" in
  apply)
    iptables -N DOCKER-USER 2>/dev/null || true
    iptables -N "$CHAIN" 2>/dev/null || true
    iptables -F "$CHAIN"
    # replies to connections the containers opened themselves (image pulls happen on the host, but
    # a container may still need DNS or an update)
    iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for src in $(echo "${ALLOW_FROM:-}" | tr ',' ' '); do
      iptables -A "$CHAIN" -i "$LAB_IFACE" -s "$src" -j RETURN
    done
    iptables -A "$CHAIN" -i "$LAB_IFACE" -j DROP
    iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null || iptables -I DOCKER-USER 1 -j "$CHAIN"
    echo "lab firewall applied: from $LAB_IFACE, containers are reachable only from: ${ALLOW_FROM:-nobody}" ;;
  check)
    iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null && iptables -C "$CHAIN" -i "$LAB_IFACE" -j DROP 2>/dev/null ;;
  remove)
    iptables -D DOCKER-USER -j "$CHAIN" 2>/dev/null || true
    iptables -F "$CHAIN" 2>/dev/null || true
    iptables -X "$CHAIN" 2>/dev/null || true
    echo "lab firewall removed" ;;
  *) echo "usage: firewall.sh apply|check|remove" >&2; exit 2 ;;
esac
