#!/usr/bin/env bash
# shellcheck disable=SC2317,SC2329
set -Eeuo pipefail
cd "$(dirname "$0")/.."
# Exercise real directory permissions without creating accounts.
if (( EUID == 0 )); then
  exec setpriv --reuid=65534 --regid=65534 --clear-groups bash tests/key-preservation.sh
fi
source lib/common.sh
source lib/keys.sh
scratch="$(mktemp -d)"
trap 'chmod -R u+rwx "$scratch"; rm -rf "$scratch"' EXIT
getent() { echo "$2:x:1000:1000::$scratch/$2:/bin/bash"; }
runuser() { shift 3; command "$@"; }
keel_yes() { return 1; }
for account in original admin; do
  mkdir -p "$scratch/$account/.ssh"
  ssh-keygen -q -t ed25519 -N '' -f "$scratch/$account-id"
  cp "$scratch/$account-id.pub" "$scratch/$account/.ssh/authorized_keys"
done
dest="$scratch/admin/.ssh/authorized_keys"
for dir in "$scratch/admin/.ssh" "$scratch/original/.ssh"; do
  chmod 000 "$dir"
  if ( keel_keys_setup original admin ) </dev/null; then exit 1; fi
  [[ "$(stat -c %a "$dir")" == 0 ]]
  chmod 700 "$dir"
  cmp "$scratch/admin-id.pub" "$dest"
done
# An edit during the interactive prompt must survive an interrupted merge.
(
  keel_yes() { echo '# concurrent change' >> "$dest"; return 1; }
  if ( keel_keys_setup original admin ) </dev/null; then exit 1; fi
)
grep -qx '# concurrent change' "$dest"
keel_keys_setup original admin </dev/null
keel_keys_setup original admin </dev/null
{ cat "$scratch/admin-id.pub"; echo '# concurrent change'; cat "$scratch/original-id.pub"; } > "$scratch/expected"
cmp "$scratch/expected" "$dest"
cmp "$scratch/original-id.pub" "$scratch/original/.ssh/authorized_keys"
echo 'PASS: inaccessible key directories, interrupted merge and repeat preservation'
