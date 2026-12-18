#!/usr/bin/env bash
keel_valid_key() {
  local entry="$1" tmp result
  [[ "$entry" != *$'\n'* && "$entry" != *$'\r'* && "$entry" != *'PRIVATE KEY'* ]] || return 1
  [[ "$entry" =~ (^|[[:space:]])(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh.com|sk-ecdsa-sha2-nistp256@openssh.com)(-cert-v01@openssh.com)?[[:space:]]+[A-Za-z0-9+/]+=*([[:space:]]|$) ]] || return 1
  tmp="$(mktemp)" || return 1
  printf '%s\n' "$entry" > "$tmp"
  result=0
  ssh-keygen -lf "$tmp" >/dev/null 2>&1 || result=1
  rm -f "$tmp"
  return "$result"
}
keel_has_keys() {
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    if keel_valid_key "$line"; then return 0; fi
  done < "$1"
  return 1
}
keel_append_key() {
  local dest="$1" entry="$2" last
  keel_valid_key "$entry" || return 1
  grep -Fqx -- "$entry" "$dest" && return 0
  if [[ -s "$dest" ]]; then
    last="$(tail -c 1 "$dest" | od -An -tu1 | tr -d ' ')"
    [[ "$last" == 10 ]] || printf '\n' >> "$dest"
  fi
  printf '%s\n' "$entry" >> "$dest"
}
keel_account_keys() {
  local user="$1" path="$2" action="$3"
  # Keep checks and reads under the owner UID. Bound a race with a FIFO.
  # shellcheck disable=SC2016
  runuser -u "$user" -- timeout --kill-after=2s 5s sh -c '
    set -eu
    dir=${1%/*}
    # A failed lookup under a non-searchable directory is not proof of absence.
    test -x "${dir%/*}"
    test ! -L "$dir"
    if test -e "$dir"; then
      test -d "$dir"
      test -x "$dir"
    fi
    test ! -L "$1"
    if test ! -e "$1"; then test "$2" = copy; exit; fi
    test -f "$1"
    case "$2" in
      display) exec ssh-keygen -lf "$1" ;;
      copy) exec cat "$1" ;;
      *) exit 1 ;;
    esac
  ' sh "$path" "$action"
}
keel_key_display() {
  if ! ssh-keygen -lf "$1" 2>/dev/null; then echo '(no usable public keys)'; fi
}
keel_add_key() {
  local entry
  while true; do
    echo 'Paste ONE public key (empty line finishes; never paste a private key):'
    IFS= read -r entry || break
    [[ -n "$entry" ]] || break
    if keel_append_key "$1" "$entry"; then echo 'Public key merged.'
    else keel_warn 'Invalid public key; try again.'; fi
  done
}
keel_keys_setup() (
  local original="$1" admin="$2" original_home admin_home stage='' source_keys='' line original_digest
  # Scope cleanup to this helper, including early failures and cancelled input.
  # A subshell preserves the caller's EXIT/recovery trap.
  trap 'rm -f -- "$stage" "$source_keys"' EXIT
  original_home="$(getent passwd "$original" | cut -d: -f6)"
  admin_home="$(getent passwd "$admin" | cut -d: -f6)"
  [[ -d "$original_home" && -d "$admin_home" ]] || keel_die 'User home missing.'
  stage="$(mktemp)" || keel_die 'Cannot create key staging file.'
  source_keys="$(mktemp)" || keel_die 'Cannot create original-key staging file.'
  chmod 600 "$stage" "$source_keys" || keel_die 'Cannot protect key staging files.'
  # Read/write user-controlled paths with that user's privileges, never root.
  keel_account_keys "$admin" "$admin_home/.ssh/authorized_keys" copy > "$stage" || keel_die 'Cannot read destination keys.'
  original_digest="$(sha256sum < "$stage")" || keel_die 'Cannot fingerprint destination keys.'
  keel_account_keys "$original" "$original_home/.ssh/authorized_keys" copy > "$source_keys" || keel_die 'Cannot read original keys.'
  echo "Original account keys ($original):"; keel_key_display "$source_keys"
  echo "Destination account keys ($admin):"; keel_key_display "$stage"
  echo 'Original valid entries will be copied verbatim, including key restrictions.'
  echo 'These identities will receive access to the destination administrator, which has sudo.'
  while IFS= read -r line || [[ -n "$line" ]]; do
    if keel_valid_key "$line"; then keel_append_key "$stage" "$line"; fi
  done < "$source_keys"
  if ! keel_has_keys "$stage"; then
    echo 'No usable public keys. Paste a key, or generate one on YOUR computer:'
    echo '  ssh-keygen -t ed25519 -C "my-computer"'
    echo '  macOS/Linux: cat ~/.ssh/id_ed25519.pub'
    # shellcheck disable=SC2016
    echo '  Windows PowerShell: Get-Content "$env:USERPROFILE\.ssh\id_ed25519.pub"'
    keel_add_key "$stage"
  elif keel_yes 'Add another public key?'; then keel_add_key "$stage"; fi
  keel_has_keys "$stage" || keel_die 'No usable public keys; preparation incomplete.'
  # shellcheck disable=SC2016 # Script runs in the unprivileged child shell.
  runuser -u "$admin" -- timeout --kill-after=2s 10s sh -c '
    set -eu
    home=$1
    test ! -L "$home/.ssh"
    mkdir -p "$home/.ssh"
    test -x "$home/.ssh"
    umask 077
    key_tmp=$(mktemp "$home/.ssh/.keel.XXXXXX")
    trap '\''rm -f "$key_tmp"'\'' EXIT
    cat > "$key_tmp"
    # Recheck the destination after interactive input. A concurrent edit
    # must not be silently replaced with a merge based on an older copy.
    dest=$home/.ssh/authorized_keys
    test ! -L "$dest"
    if test -e "$dest"; then
      test -f "$dest"
      current=$(sha256sum < "$dest")
    else
      current=$(sha256sum < /dev/null)
    fi
    test "$current" = "$2"
    chmod 700 "$home/.ssh"
    mv -fT "$key_tmp" "$dest"
  ' sh "$admin_home" "$original_digest" < "$stage" || keel_die 'Cannot install administrator keys.'
  echo "Authorized fingerprints for $admin:"; keel_key_display "$stage"
)
