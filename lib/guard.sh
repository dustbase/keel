#!/usr/bin/env bash
# Optional host-port guard. No Docker bridge, WAN or container addresses in policy.
KEEL_GUARD_FILE=/etc/keel/docker-guard.nft
KEEL_GUARD_HOOK=/etc/systemd/system/docker.service.d/90-keel-guard.conf
keel_nft() { keel_bounded 10s /usr/sbin/nft "$@"; }

keel_docker_filter_rules() {
  keel_bounded 10s "/usr/sbin/$1" -t filter
}
keel_guard_interface() {
  keel_bounded 5s ip -j address show dev tailscale0 |
    jq -e --arg ip "$KEEL_LOCAL_IP" 'any(.[].addr_info[]; .local == $ip)' >/dev/null
}
keel_guard_ports() {
  case "$1" in
    web) echo '80/tcp 443/tcp 443/udp' ;;
    dashboard) echo '3000/tcp' ;;
    both) echo '80/tcp 443/tcp 443/udp 3000/tcp' ;;
    *) return 1 ;;
  esac
}
keel_guard_render() {
  local ports rule
  local -a entries
  ports="$(keel_guard_ports "$1")" || return 1
  [[ "$2" =~ ^[0-9]+-[0-9]+-[0-9]+$ ]] || return 1
  read -ra entries <<< "$ports"
  # Exclusive first install. Subsequent Docker starts atomically replace
  # just this table, including when the kernel starts with an empty ruleset.
  case "${3:-startup}" in
    startup) printf '%s\n' 'add table inet keel_docker' 'delete table inet keel_docker' || return 1 ;;
    # nft 1.0.9 silently ignores the contents of a create-table block.
    # Reserve the name exclusively, then populate it in the same batch.
    install) printf '%s\n' 'create table inet keel_docker' || return 1 ;;
    live) ;;
    *) return 1 ;;
  esac
  printf '%s\n' "table inet keel_docker {" " chain ingress_${2//-/_} {" \
    '  type filter hook prerouting priority -150; policy accept;' \
    '  iifname "lo" return' '  iifname "tailscale0" return' '  ct direction reply return' || return 1
  for rule in "${entries[@]}"; do
    printf '  %s dport %s fib daddr type local counter drop\n' "${rule#*/}" "${rule%/*}" || return 1
  done
  printf ' }\n}\n'
}
keel_guard_hook() {
  printf '[Service]\nExecStartPre=/usr/sbin/nft -f %s\n' "$KEEL_GUARD_FILE"
}
keel_guard_tables() { keel_nft list tables; }
keel_guard_live() { keel_nft -s -y list table inet keel_docker; }
keel_guard_absent() {
  local tables file
  for file in "$KEEL_GUARD_FILE" "$KEEL_GUARD_HOOK" "$KEEL_STATE/docker-guard"; do
    [[ ! -e "$file" && ! -L "$file" ]] || return 1
  done
  tables="$(keel_guard_tables)" || return 1
  [[ "$tables" != *'table inet keel_docker'* ]]
}
keel_guard_preflight() {
  local dir="${KEEL_GUARD_HOOK%/*}" policy="$1" ports rules binary
  ports="$(keel_guard_ports "$policy")" || return 1
  [[ "$KEEL_TS" == yes && ( "$KEEL_PROFILE" == private || "$KEEL_PROFILE" == tunnel ) &&
     " $ports " != *" $KEEL_LOCAL_PORT/tcp "* ]] || return 1
  keel_guard_absent && keel_trusted_path "${dir%/*}" && keel_trusted_path /usr/sbin/nft || return 1
  if [[ -e "$dir" || -L "$dir" ]]; then keel_trusted_path "$dir" || return 1; fi
  keel_systemctl is-active --quiet docker.service || return 1
  keel_guard_interface || return 1
  keel_docker_query info --format '{{.ServerVersion}}' | grep -Eq '^[0-9]+[.][0-9]+' || return 1
  for binary in iptables-save ip6tables-save; do
    rules="$(keel_docker_filter_rules "$binary")" || return 1
    if keel_broad_docker_drop <<< "$rules"; then return 1; fi
  done
  # Existing custom rules need operator review. Never migrate them in place.
  rules="$(keel_nft -s list ruleset 2>/dev/null)" || return 1
  [[ -n "$rules" ]] || return 1
  if grep -Eq 'fib daddr type local .*drop|DOKPLOY-TAILSCALE-WEB|ct original proto-dst .*drop' <<< "$rules"; then
    return 1
  fi
  keel_guard_render "$policy" 1-1-1 install | keel_nft -c -f - || return 1
  keel_guard_render "$policy" 1-1-1 | keel_nft -c -f -
}
keel_guard_live_matches() {
  local policy="$1" id="$2" live="$3" expected actual
  # Compare every expression, including order, priority and port set.
  expected="$(keel_guard_render "$policy" "$id" live | tr -d '[:space:]')" || return 1
  actual="$(tr -d '[:space:]' <<< "$live")" || return 1
  [[ -n "$expected" && "$actual" == "$expected" ]]
}
keel_guard_table_safe() {
  local tables live
  tables="$(keel_guard_tables)" || return 1
  if grep -Fxq 'table inet keel_docker' <<< "$tables"; then
    live="$(keel_guard_live)" || return 1
    keel_guard_live_matches "$1" "$KEEL_TX_ID" "$live" || return 1
    if [[ "$2" == delete ]]; then keel_nft delete table inet keel_docker || return 1; fi
  fi
}
keel_guard_fingerprint() {
  local policy="$1" id="$2" live hooks rendered
  rendered="$(keel_guard_render "$policy" "$id")" || return 1
  keel_trusted_path "$KEEL_GUARD_FILE" && keel_trusted_path "$KEEL_GUARD_HOOK" || return 1
  cmp -s "$KEEL_GUARD_FILE" <(printf '%s\n' "$rendered") &&
    cmp -s "$KEEL_GUARD_HOOK" <(keel_guard_hook) || return 1
  hooks="$(keel_systemctl show docker.service -p ExecStartPre --value)" || return 1
  [[ "$hooks" == *"argv[]=/usr/sbin/nft -f $KEEL_GUARD_FILE ; ignore_errors=no"* ]] || return 1
  live="$(keel_guard_live)" || return 1
  keel_guard_live_matches "$policy" "$id" "$live" || return 1
  printf '%s\n' "$live" | sha256sum | cut -d' ' -f1
}
keel_guard_check() {
  local policy id hash extra actual
  keel_trusted_path "$KEEL_STATE/docker-guard" || return 1
  read -r policy id hash extra < "$KEEL_STATE/docker-guard" || return 1
  [[ -z "$extra" && "$hash" =~ ^[0-9a-f]{64}$ ]] || return 1
  if (( $# )); then [[ "$policy" == "$1" && "$id" == "$2" ]] || return 1; fi
  actual="$(keel_guard_fingerprint "$policy" "$id")" || return 1
  [[ "$actual" == "$hash" ]]
}
keel_guard_apply() {
  local policy rendered digest
  policy="$(cat "$KEEL_TX/guard-policy")" || return 1
  rendered="$(keel_guard_render "$policy" "$KEEL_TX_ID")" || return 1
  keel_guard_absent || return 1
  local batch
  batch="$(keel_guard_render "$policy" "$KEEL_TX_ID" install)" || return 1
  keel_nft -f - <<< "$batch" || return 1
  keel_atomic_write "$KEEL_GUARD_FILE" "$rendered" || return 1
  if [[ ! -d "${KEEL_GUARD_HOOK%/*}" ]]; then
    mkdir -m 755 "${KEEL_GUARD_HOOK%/*}" || return 1
  fi
  keel_trusted_path "${KEEL_GUARD_HOOK%/*}" || return 1
  keel_atomic_write "$KEEL_GUARD_HOOK" "$(keel_guard_hook)" || return 1
  keel_systemctl daemon-reload || return 1
  keel_nft -c -f "$KEEL_GUARD_FILE" || return 1
  digest="$(keel_guard_fingerprint "$policy" "$KEEL_TX_ID")" || return 1
  keel_atomic_write "$KEEL_STATE/docker-guard" "$policy $KEEL_TX_ID $digest" &&
    keel_guard_check "$policy" "$KEEL_TX_ID"
}
# Guard transactions start from verified absence. Never restore a global
# ruleset or restart Docker, SSH or UFW during rollback.
keel_guard_restore() {
  local policy rendered hook_dir="${KEEL_GUARD_HOOK%/*}"
  policy="$(cat "$KEEL_TX/guard-policy")" || return 1
  rendered="$(keel_guard_render "$policy" "$KEEL_TX_ID")" || return 1
  # Preserve persistence on preexisting drift. Check again before deletion.
  keel_guard_table_safe "$policy" inspect || return 1
  if [[ -e "$KEEL_GUARD_HOOK" || -L "$KEEL_GUARD_HOOK" ]]; then
    keel_trusted_path "$KEEL_GUARD_HOOK" && cmp -s "$KEEL_GUARD_HOOK" <(keel_guard_hook) || return 1
    rm -f "$KEEL_GUARD_HOOK" || return 1
  fi
  keel_systemctl daemon-reload || return 1
  if [[ -e "$KEEL_GUARD_FILE" || -L "$KEEL_GUARD_FILE" ]]; then
    keel_trusted_path "$KEEL_GUARD_FILE" && cmp -s "$KEEL_GUARD_FILE" <(printf '%s\n' "$rendered") || return 1
    rm -f "$KEEL_GUARD_FILE" || return 1
  fi
  keel_guard_table_safe "$policy" delete || return 1
  if [[ -e "$KEEL_STATE/docker-guard" || -L "$KEEL_STATE/docker-guard" ]]; then
    keel_trusted_path "$KEEL_STATE/docker-guard" || return 1
    [[ "$(cat "$KEEL_STATE/docker-guard")" == "$policy $KEEL_TX_ID "* ]] || return 1
    rm -f "$KEEL_STATE/docker-guard" || return 1
  fi
  sync -f "${hook_dir%/*}" && sync -f "$KEEL_STATE" && keel_guard_absent
}

# Conservative heuristic, not a simulation of jumps, earlier returns or NAT.
keel_broad_docker_drop() {
  awk '/^-A / && /--ctorigdstport / && / -j (DROP|REJECT)( |$)/ &&
       (!/--ctstate DNAT( |$)/ || /! --ctstate DNAT/) && !/--ctstatus DNAT( |$)/ {found=1}
       END {exit !found}'
}
