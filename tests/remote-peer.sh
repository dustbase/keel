#!/usr/bin/env bash
# shellcheck disable=SC2317,SC2329
set -Eeuo pipefail
cd "$(dirname "$0")/.."
source lib/common.sh
source lib/session.sh
source lib/security.sh
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
KEEL_STATE="$scratch"
KEEL_LOCAL_IP=192.0.2.1 KEEL_TS=no KEEL_TS_MODE=openssh
keel_addresses() {
  echo '[{"ifname":"eth0","addr_info":[{"local":"192.0.2.1"},{"local":"192.0.2.5"}]},{"ifname":"docker0","addr_info":[{"local":"172.17.0.1"}]},{"ifname":"tailscale0","addr_info":[{"local":"100.64.0.1"}]}]'
}
dev=eth0
keel_route() { printf '[{"dev":"%s"}]\n' "$dev"; }
keel_tailscale_status_json() { echo '{"BackendState":"Running","Peer":{"peer":{"TailscaleIPs":["100.64.0.2"]}}}'; }
keel_load_config() { :; }
keel_session_evidence() { KEEL_CONNECTION_START=42; }
keel_is_tailscale_ip() { return 0; }
reject() {
  local op
  for op in keel_verify keel_confirm; do
    if ( "$op" ) >"$scratch/error" 2>&1; then exit 1; fi
    grep -q 'distinct remote peer' "$scratch/error"
  done
}
for KEEL_REMOTE_IP in 127.0.0.1 127.9.0.3 ::1 ::ffff:127.0.0.1 192.0.2.1 192.0.2.5 172.17.0.1 100.64.0.1; do reject; done
KEEL_REMOTE_IP=192.0.2.2
keel_verify_identity
( keel_route() { echo '[{"type":"local","dev":"eth0"}]'; }; reject )
( keel_addresses() { return 1; }; reject )
( keel_route() { return 1; }; reject )
KEEL_LOCAL_IP=100.64.0.1 KEEL_TS=yes
reject
dev=tailscale0
reject
KEEL_REMOTE_IP=100.64.0.1
reject
KEEL_REMOTE_IP=100.64.0.2
keel_verify_identity
echo 'PASS: distinct remote login, local route and tailnet peer checks'
