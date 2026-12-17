# Guided configuration fixture validation — 2026-11-19

The configure implementation was tested inside the authorized UTM Ubuntu Server
VM (Ubuntu 26.10 ARM64).
The VM was started for testing; its installed Keel runtime, guest policy and
snapshots were not changed. No real VPS was accessed.

Both required commands passed on the final implementation:

```bash
shellcheck -x install.sh bin/keel lib/*.sh tests/*.sh
bash tests/run.sh
```

Nine new isolated fixture cases cover input cancellation/no-op/validation;
authentication, verification and baseline refusal; configuration rollback;
fresh-only confirmation; incomplete version-2 recovery metadata; tailnet
management-port collisions; failed config/preparation/completion-evidence writes;
TERM and SIGKILL; and private → web → custom → private transitions for all three
SSH modes. Transition tests run the resource coordinator with recorded UFW
commands and verify replacement-before-deletion and preserved management access.
Recovery tests check byte-exact intent restoration, preparation presence/absence,
failed restoration retention and retry, and legacy transaction compatibility.

Authentication, firewall/service operations, and timer scheduling in these cases
are mocks. SIGKILL recovery invokes the common recovery function independently;
it does not validate a live systemd timer or reboot. These results do not prove
external IPv4/IPv6 reachability, live UFW transitions, or supported-release
acceptance. The Ubuntu 24.04/26.04 matrix, including real configure/confirm,
timer expiry and pending-transaction reboot, remains outstanding.
