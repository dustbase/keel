#!/usr/bin/env bash
# shellcheck disable=SC2317,SC2329
set -Eeuo pipefail
cd "$(dirname "$0")/.."
source lib/common.sh
source lib/transaction.sh
source lib/security.sh
source lib/guard.sh
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
KEEL_HOME="$PWD"
KEEL_STATE="$scratch/state"
KEEL_BACKUP="$scratch/backups"
KEEL_GUARD_FILE="$scratch/guard.nft"
KEEL_GUARD_HOOK="$scratch/docker.service.d/guard.conf"
mkdir "$KEEL_STATE"
KEEL_TS=yes KEEL_PROFILE=private KEEL_LOCAL_PORT=22
reject() { if ( "$@" ); then echo "Unexpected success: $*" >&2; exit 1; fi; }
keel_trusted_path() { [[ "$1" == /usr/sbin/nft || ( "$1" == "$scratch"* && -e "$1" && ! -L "$1" ) ]]; }
keel_docker_query() { echo '28.0.0'; }
keel_guard_interface() { [[ ! -e "$scratch/wrong-interface" ]]; }
keel_docker_filter_rules() { cat "$scratch/filter"; }
touch "$scratch/filter"
keel_config_digest() { echo intent; }
keel_boot_id() { echo boot; }
keel_ticks() { echo 100; }
keel_security_digest() { echo firewall; }
keel_record_boundary() { echo boundary; }
keel_reconnect_help() { :; }
keel_systemctl() {
  case "$1" in
    is-active|stop) return 0 ;;
    daemon-reload) [[ ! -f "$scratch/fail-reload" ]] ;;
    show) echo "argv[]=/usr/sbin/nft -f $KEEL_GUARD_FILE ; ignore_errors=no" ;;
    *) return 1 ;;
  esac
}
keel_nft() {
  case "$*" in
    'list tables') if [[ -f "$scratch/live" ]]; then echo 'table inet keel_docker'; fi ;;
    '-s list ruleset') echo 'table ip filter {}' ;;
    "-c -f $KEEL_GUARD_FILE") [[ -s "$KEEL_GUARD_FILE" ]] ;;
    '-c -f -') cat >/dev/null ;;
    '-f -')
      [[ "$(cat "$KEEL_TX/phase")" == applying && -f "$scratch/armed" ]] || return 1
      cat > "$scratch/batch"
      [[ "$(head -1 "$scratch/batch")" == 'create table inet keel_docker' ]] || return 1
      [[ "$(sed -n '2p' "$scratch/batch")" == 'table inet keel_docker {' ]] || return 1
      tail -n +2 "$scratch/batch" > "$scratch/live"
      if [[ -f "$scratch/interrupt" ]]; then kill -TERM "$BASHPID"; fi ;;
    '-s -y list table inet keel_docker') cat "$scratch/live" ;;
    'delete table inet keel_docker') [[ ! -e "$scratch/fail-delete" ]] && rm "$scratch/live" ;;
    *) return 1 ;;
  esac
}
keel_schedule_rollback() { touch "$scratch/armed" && keel_transaction_phase armed; }
keel_guard_preflight both
touch "$scratch/wrong-interface"
reject keel_guard_preflight both
rm "$scratch/wrong-interface"
echo '-A CUSTOM --ctorigdstport 443 -j DROP' > "$scratch/filter"
reject keel_guard_preflight dashboard
: > "$scratch/filter"
KEEL_TS=no reject keel_guard_preflight dashboard
KEEL_PROFILE=web reject keel_guard_preflight web
KEEL_LOCAL_PORT=443 reject keel_guard_preflight both
reject keel_guard_render 'web;exit' 1-2-3
reject keel_guard_render dashboard '1-2-3;exit'
rules="$(keel_guard_render both 1-2-3)"
[[ "$rules" == *'iifname "tailscale0" return'*'ct direction reply return'* ]]
[[ "$(grep -c 'fib daddr type local counter drop' <<< "$rules")" == 4 ]]
if grep -Eq 'eno1|docker0|ctorigdstport|flush ruleset' <<< "$rules"; then exit 1; fi
printf 'intent\n' > "$KEEL_STATE/secured"
( keel_run_security_transaction docker-guard both )
keel_transaction_load
[[ "$KEEL_TX_PHASE" == awaiting_confirmation ]]
keel_guard_check both "$KEEL_TX_ID"
reject keel_guard_check dashboard "$KEEL_TX_ID"
reject keel_guard_preflight dashboard
sed -i '/udp dport/d' "$scratch/live"
reject keel_guard_check
reject keel_rollback ""
[[ -f "$scratch/live" && -f "$KEEL_STATE/pending" ]]
tail -n +2 "$scratch/batch" > "$scratch/live"
echo 'chain foreign {}' >> "$scratch/live"
reject keel_rollback ""
grep -q foreign "$scratch/live"
[[ -f "$KEEL_GUARD_HOOK" && -f "$KEEL_GUARD_FILE" && -f "$KEEL_STATE/pending" ]]
tail -n +2 "$scratch/batch" > "$scratch/live"
touch "$scratch/fail-delete"
reject keel_rollback ""
[[ "$(cat "$KEEL_TX/phase")" == recovery_failed && -f "$KEEL_STATE/pending" ]]
rm "$scratch/fail-delete"
keel_rollback ""
[[ ! -e "$scratch/live" && -f "$KEEL_STATE/secured" && ! -e "$KEEL_STATE/pending" ]]
touch "$scratch/fail-reload"
reject keel_run_security_transaction docker-guard web
[[ -f "$KEEL_STATE/pending" ]]
rm "$scratch/fail-reload"
keel_rollback ""
touch "$scratch/interrupt"
reject keel_run_security_transaction docker-guard dashboard
[[ ! -e "$KEEL_STATE/pending" ]]
keel_guard_absent
echo 'PASS: private Docker guard gates, scoped ingress, drift, recovery and interruption'
rm "$scratch/interrupt"
keel_verify_identity() { :; }
keel_after_boundary() { [[ -e "$scratch/fresh" ]]; }
keel_ssh_check() { :; }
( keel_run_security_transaction docker-guard web )
keel_transaction_load
reject keel_confirm
touch "$scratch/fresh"
mv "$KEEL_GUARD_HOOK" "$scratch/saved"
reject keel_confirm
mv "$scratch/saved" "$KEEL_GUARD_HOOK"
keel_confirm
[[ "$(cat "$KEEL_TX/phase")" == committed && ! -e "$KEEL_STATE/pending" ]]
keel_rollback "$KEEL_TX_ID"
keel_guard_check web "$KEEL_TX_ID"
echo 'PASS: fresh confirmation and stale timer after Docker guard commit'
