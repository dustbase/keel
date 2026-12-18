#!/usr/bin/env bash
# All callers hold the same flock, including timer and boot recovery.
keel_transaction_load() {
  local id
  [[ -f "$KEEL_STATE/pending" ]] || return 1
  read -r id < "$KEEL_STATE/pending" || return 1
  [[ "$id" =~ ^[0-9]+-[0-9]+-[0-9]+$ ]] || keel_die 'Invalid transaction ID.'
  KEEL_TX_ID="$id"
  KEEL_TX="$KEEL_BACKUP/$id"
  keel_trusted_path "$KEEL_TX" || keel_die 'Untrusted recovery directory.'
  local version
  version="$(cat "$KEEL_TX/version")"
  case "$version" in
    1|4) ;;
    2|5) [[ -f "$KEEL_TX/operation" && "$(cat "$KEEL_TX/operation")" == configure ]] ||
         keel_die 'Incomplete configuration recovery metadata; backups retained.' ;;
    3) [[ "$(cat "$KEEL_TX/operation")" == docker-guard ]] || keel_die 'Invalid guard operation.'
       keel_guard_ports "$(cat "$KEEL_TX/guard-policy")" >/dev/null ||
         keel_die 'Incomplete Docker guard recovery metadata; backups retained.' ;;
    *) keel_die 'Unsupported transaction format.' ;;
  esac
  KEEL_TX_VERSION="$version"
  KEEL_TX_PHASE="$(cat "$KEEL_TX/phase")"
}
keel_transaction_phase() { keel_atomic_write "$KEEL_TX/phase" "$1"; }
keel_install_recovery() {
  local service=/etc/systemd/system/keel-recovery.service
  [[ ! -L "$service" ]] || return 1
  local unit
  unit="$(cat <<'UNIT'
[Unit]
Description=Recover an unfinished Keel security transaction
After=network.target ssh.service ufw.service tailscaled.service docker.service
[Service]
Type=oneshot
ExecStart=/opt/keel/bin/keel __recover-boot
Restart=on-failure
RestartSec=15s
[Install]
WantedBy=multi-user.target
UNIT
)" || return 1
  keel_atomic_write "$service" "$unit" || return 1
  chmod 644 "$service" && keel_systemctl daemon-reload && keel_systemctl enable keel-recovery.service
}
keel_backup_security() {
  local operation="${1:-secure}"
  [[ "$operation" == secure || "$operation" == configure || "$operation" == docker-guard ]] || return 1
  KEEL_TX_ID="$(date +%s)-$$-$RANDOM"
  KEEL_TX="$KEEL_BACKUP/$KEEL_TX_ID"
  install -d -m 700 "$KEEL_TX" || return 1
  local version=4
  [[ "$operation" != configure ]] || version=5
  if [[ "$operation" == docker-guard ]]; then
    version=3
    keel_guard_absent || return 1
    keel_guard_ports "${2:-}" >/dev/null || return 1
    keel_atomic_write "$KEEL_TX/guard-policy" "$2" || return 1
    keel_atomic_write "$KEEL_TX/operation" docker-guard || return 1
  fi
  keel_atomic_write "$KEEL_TX/version" "$version" || return 1
  keel_transaction_phase backing_up || return 1
  if [[ "$operation" == configure ]]; then
    keel_trusted_path "$KEEL_CONFIG" || return 1
    cp -p "$KEEL_CONFIG" "$KEEL_TX/config-before" || return 1
    if [[ -e "$KEEL_STATE/prepared" ]]; then
      keel_trusted_path "$KEEL_STATE/prepared" || return 1
      cp -p "$KEEL_STATE/prepared" "$KEEL_TX/prepared-before" || return 1
      keel_atomic_write "$KEEL_TX/prepared-presence" present || return 1
    else
      keel_atomic_write "$KEEL_TX/prepared-presence" absent || return 1
    fi
    keel_atomic_write "$KEEL_TX/operation" configure || return 1
  fi
  if [[ "$operation" != docker-guard ]]; then
    keel_snapshot_ssh_ufw || return 1
    keel_restore_preflight || return 1
  fi
  install -d -m 700 "$KEEL_TX/runtime/bin" "$KEEL_TX/runtime/lib" || return 1
  install -m 700 "$KEEL_HOME/bin/keel" "$KEEL_TX/runtime/bin/keel" || return 1
  install -m 600 "$KEEL_HOME/lib/"*.sh "$KEEL_TX/runtime/lib/" || return 1
  keel_atomic_write "$KEEL_TX/management-port" "$KEEL_LOCAL_PORT" || return 1
  keel_atomic_write "$KEEL_TX/intent" "$(keel_config_digest)" || return 1
  keel_atomic_write "$KEEL_TX/boot" "$(keel_boot_id)" || return 1
  keel_atomic_write "$KEEL_TX/deadline" "$(( $(keel_ticks) + 300 * $(getconf CLK_TCK) ))" || return 1
  keel_transaction_phase backed_up || return 1
  sync -f "$KEEL_TX" || return 1
  keel_atomic_write "$KEEL_STATE/pending" "$KEEL_TX_ID"
}
keel_snapshot_ssh_ufw() {
  if [[ -e "$KEEL_SSH_DROPIN" ]]; then
    cp -p "$KEEL_SSH_DROPIN" "$KEEL_TX/ssh-dropin" || return 1
    keel_atomic_write "$KEEL_TX/ssh-presence" present || return 1
  else
    keel_atomic_write "$KEEL_TX/ssh-presence" absent || return 1
  fi
  cp -a /etc/ufw "$KEEL_TX/ufw" || return 1
  cp -p /etc/default/ufw "$KEEL_TX/ufw-default" || return 1
  local firewall_status
  firewall_status="$(keel_ufw status)" || return 1
  case "${firewall_status%%$'\n'*}" in
    'Status: active') keel_atomic_write "$KEEL_TX/ufw-status" active ;;
    'Status: inactive') keel_atomic_write "$KEEL_TX/ufw-status" inactive ;;
    *) return 1 ;;
  esac
}
keel_timer_unit() { printf 'keel-rollback-%s' "$KEEL_TX_ID"; }
keel_systemd_run() { keel_bounded 15s systemd-run "$@"; }
keel_schedule_rollback() {
  local unit deadline hz now due
  unit="$(keel_timer_unit)"
  # OnActiveSec can restart its countdown on daemon-reload (systemd 255).
  # Anchor to the same boot-relative deadline as confirmation.
  deadline="$(cat "$KEEL_TX/deadline")" || return 1
  hz="$(getconf CLK_TCK)" || return 1
  now="$(keel_ticks)" || return 1
  [[ "$deadline" =~ ^[0-9]+$ && "$hz" =~ ^[1-9][0-9]*$ && "$now" =~ ^[0-9]+$ ]] || return 1
  (( deadline > now && deadline <= now + 300 * hz )) || return 1
  due=$((deadline * 1000 / hz))
  keel_systemctl is-enabled --quiet keel-recovery.service || return 1
  keel_systemd_run --quiet --unit="$unit" --on-boot="${due}ms" --timer-property=AccuracySec=1s \
    --property=Restart=on-failure --property=RestartSec=15s \
    "$KEEL_TX/runtime/bin/keel" __rollback "$KEEL_TX_ID" || return 1
  keel_systemctl is-active --quiet "$unit.timer" || return 1
  keel_transaction_phase armed
}
keel_cancel_timer() {
  # A running service waits for our lock and rechecks the terminal phase.
  keel_systemctl stop "$(keel_timer_unit).timer" 2>/dev/null || true
}
keel_abort_unarmed() {
  keel_transaction_phase aborted || return 1
  rm -f "$KEEL_STATE/pending"
  keel_cancel_timer
}
# Never take down a working firewall to discover that its backup is missing.
keel_restore_preflight() {
  local file
  [[ -d "$KEEL_TX/ufw" ]] && keel_trusted_path "$KEEL_TX/ufw" || return 1
  local -a files=(ufw-default ufw/user.rules ufw/user6.rules)
  local version
  version="$(cat "$KEEL_TX/version")" || return 1
  # Formats 1/2 used presence-only markers. New snapshots require both
  # decisions even for an absent drop-in and an inactive firewall.
  case "$version" in
    1|2)
      KEEL_RESTORE_SSH=absent KEEL_RESTORE_UFW=inactive
      if [[ -f "$KEEL_TX/had-ssh" ]]; then KEEL_RESTORE_SSH=present; fi
      if [[ -f "$KEEL_TX/ufw-was-active" ]]; then KEEL_RESTORE_UFW=active; fi ;;
    4|5)
      for file in ssh-presence ufw-status; do
        [[ -f "$KEEL_TX/$file" ]] && keel_trusted_path "$KEEL_TX/$file" || return 1
      done
      KEEL_RESTORE_SSH="$(cat "$KEEL_TX/ssh-presence")" || return 1
      KEEL_RESTORE_UFW="$(cat "$KEEL_TX/ufw-status")" || return 1
      [[ "$KEEL_RESTORE_SSH" =~ ^(present|absent)$ &&
         "$KEEL_RESTORE_UFW" =~ ^(active|inactive)$ ]] || return 1 ;;
    *) return 1 ;;
  esac
  if [[ "$KEEL_RESTORE_SSH" == present ]]; then
    files+=(ssh-dropin)
  elif [[ -e "$KEEL_TX/ssh-dropin" || -L "$KEEL_TX/ssh-dropin" ]]; then
    return 1
  fi
  case "$version" in
    1|4) ;;
    2|5)
      files+=(config-before)
      case "$(cat "$KEEL_TX/prepared-presence")" in
        present) files+=(prepared-before) ;;
        absent) ;;
        *) return 1 ;;
      esac ;;
    *) return 1 ;;
  esac
  for file in "${files[@]}"; do
    [[ -f "$KEEL_TX/$file" ]] && keel_trusted_path "$KEEL_TX/$file" || return 1
  done
}
# Ubuntu can leave ssh.service idle after boot with only ssh.socket active.
# sshd -t still needs the privilege-separation directory normally made by PID 1.
keel_recovery_runtime_dir() {
  local dir="$1"
  if [[ ! -e "$dir" && ! -L "$dir" ]]; then
    keel_trusted_path "${dir%/*}" || return 1
    keel_systemctl is-active --quiet ssh.socket || return 1
    [[ "$(keel_systemctl show ssh.service -p RuntimeDirectory --value)" == sshd &&
       "$(keel_systemctl show ssh.service -p RuntimeDirectoryMode --value)" == 0755 ]] || return 1
    mkdir -m 755 -- "$dir" || return 1
  fi
  [[ -d "$dir" ]] && keel_trusted_path "$dir"
}
keel_restore_security() {
  local failed=0
  keel_restore_preflight || return 1
  # Restore before clearing evidence; any failure leaves an explicit recovery state.
  if [[ "$KEEL_RESTORE_SSH" == present ]]; then
    cp -p "$KEEL_TX/ssh-dropin" "$KEEL_SSH_DROPIN" || failed=1
  else
    rm -f "$KEEL_SSH_DROPIN" || failed=1
  fi
  if keel_recovery_runtime_dir /run/sshd && keel_sshd -t; then
    if keel_systemctl is-active --quiet ssh.service; then
      keel_systemctl reload ssh.service || failed=1
    else
      keel_systemctl start ssh.service || failed=1
    fi
  else failed=1; fi
  keel_ufw --force disable || failed=1
  # UFW may have created files since backup; replace, don't overlay the snapshot.
  rm -rf /etc/ufw || failed=1
  cp -a "$KEEL_TX/ufw" /etc/ufw || failed=1
  cp -p "$KEEL_TX/ufw-default" /etc/default/ufw || failed=1
  if [[ "$KEEL_RESTORE_UFW" == active ]]; then
    keel_ufw --force enable || failed=1
    keel_ufw status | grep -q '^Status: active' || failed=1
  else
    keel_ufw status | grep -q '^Status: inactive' || failed=1
  fi
  keel_restore_intent || failed=1
  (( failed == 0 ))
}
keel_restore_intent() {
  # Older security-only transactions have no operation marker or intent backup.
  if [[ ! -f "$KEEL_TX/operation" ]]; then
    [[ "$(cat "$KEEL_TX/version")" == [14] ]] || return 1
    return 0
  fi
  [[ "$(cat "$KEEL_TX/operation")" == configure ]] || return 1
  keel_restore_intent_file "$KEEL_TX/config-before" "$KEEL_CONFIG" || return 1
  case "$(cat "$KEEL_TX/prepared-presence")" in
    present) keel_restore_intent_file "$KEEL_TX/prepared-before" "$KEEL_STATE/prepared" || return 1 ;;
    absent) rm -f "$KEEL_STATE/prepared" && sync -f "$KEEL_STATE" || return 1 ;;
    *) return 1 ;;
  esac
}
keel_restore_intent_file() {
  local source="$1" destination="$2" tmp
  keel_trusted_path "$source" || return 1
  tmp="$(mktemp "${destination}.XXXXXX")" || return 1
  if ! chmod 600 "$tmp" || ! cp -- "$source" "$tmp" || ! sync -f "$tmp" ||
     ! mv -fT -- "$tmp" "$destination" || ! sync -f "$(dirname "$destination")"; then
    rm -f "$tmp"
    return 1
  fi
}
keel_finish_commit() {
  local name value
  if [[ "$KEEL_TX_VERSION" != 3 ]]; then
    for name in secured managed-rules managed-firewall; do
      value="$(cat "$KEEL_TX/confirmed-$name")" || return 1
      [[ -n "$value" ]] && keel_atomic_write "$KEEL_STATE/$name" "$value" || return 1
    done
  fi
  rm -f "$KEEL_STATE/pending" || return 1
  keel_cancel_timer
}
keel_rollback() {
  local expected="${1:-}"
  if [[ ! -f "$KEEL_STATE/pending" ]]; then
    [[ ! -f "$KEEL_STATE/pending-rollback" ]] || {
      keel_warn 'Legacy recovery requires the original installed runtime; see docs/recovery.md.'
      return 1
    }
    return 0
  fi
  keel_transaction_load || return 1
  [[ -z "$expected" || "$expected" == "$KEEL_TX_ID" ]] || return 0
  case "$KEEL_TX_PHASE" in
    committed) keel_finish_commit; return ;;
    rolled_back|aborted) rm -f "$KEEL_STATE/pending"; return ;;
    backed_up|armed) keel_abort_unarmed; return ;;
    applying|awaiting_confirmation|rolling_back|recovery_failed) ;;
    *) keel_warn 'Unknown recovery phase; retaining state.'; return 1 ;;
  esac
  keel_transaction_phase rolling_back || return 1
  local restore=keel_restore_security
  if [[ "$KEEL_TX_VERSION" == 3 ]]; then restore=keel_guard_restore; fi
  if ! "$restore"; then
    keel_transaction_phase recovery_failed
    keel_warn 'Recovery failed. Pending state and backups retained; use rescue console and retry sudo keel rollback.'
    return 1
  fi
  keel_transaction_phase rolled_back || return 1
  if [[ "$KEEL_TX_VERSION" == 3 ]]; then
    rm -f "$KEEL_STATE/pending" "$KEEL_STATE/verified" || return 1
    keel_cancel_timer
    keel_warn 'Docker guard rolled back. Existing SSH and UFW policy retained.'
    return 0
  fi
  rm -f "$KEEL_STATE/pending" "$KEEL_STATE/verified" "$KEEL_STATE/secured"
  keel_cancel_timer
  keel_warn 'Previous SSH/UFW configuration restored. Verify access before retrying.'
}
keel_transaction_exit() {
  local rc="$1" phase
  trap - EXIT HUP INT TERM
  if [[ -n "${KEEL_TX:-}" && -f "$KEEL_STATE/pending" ]]; then
    phase="$(cat "$KEEL_TX/phase")"
    if [[ "$phase" == applying ]]; then keel_rollback "" || true; fi
  fi
  exit "$rc"
}
keel_security_digest() {
  # Fingerprints must not depend on the SSH client's forwarded locale or TTY.
  local -x LC_ALL=C COLUMNS=80 TERM=dumb
  local file digest
  # A downstream hash can succeed on partial input. Publish nothing unless
  # every file read and the UFW query succeeded.
  digest="$(
    set -o pipefail
    {
      for file in "$KEEL_SSH_DROPIN" /etc/default/ufw /etc/ufw/*; do
        [[ ! -f "$file" ]] || sha256sum "$file" || return 1
      done
      # Preserve the existing hash input, including trailing blank lines.
      keel_ufw status verbose | awk 'NR == 1 { active = ($0 == "Status: active") }
        { print } END { if (!active) exit 1 }' || return 1
    } | sha256sum | cut -d' ' -f1
  )" || return 1
  [[ "$digest" =~ ^[a-f0-9]{64}$ ]] || return 1
  printf '%s\n' "$digest"
}
keel_status() {
  if keel_transaction_load; then
    keel_ui_status WARN 'A security transaction is pending; recovery remains required until confirmed.'
    keel_ui_field Transaction "$KEEL_TX_ID"
    keel_ui_field Phase "$KEEL_TX_PHASE"
    keel_ui_field Backup "$KEEL_TX"
    if ! keel_systemctl list-timers --no-pager "$(keel_timer_unit).timer" | keel_ui_details; then
      keel_ui_status UNKNOWN 'Cannot query the recovery timer. Keep rescue-console access.'
    fi
    keel_ui_next 'sudo keel rollback  (restore the pending transaction; keep rescue-console access)'
  elif [[ -f "$KEEL_STATE/pending-rollback" ]]; then
    keel_ui_status WARN 'Legacy rollback pending; use the original runtime and docs/recovery.md.'
  elif [[ -f "$KEEL_STATE/secured" ]]; then keel_ui_status INFO 'Last transaction confirmed; run sudo keel doctor for current checks.'
  else keel_ui_status INFO 'No pending security transaction.'; fi
}
