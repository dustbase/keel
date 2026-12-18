# Disposable-VM release acceptance

The [Docker and Tailscale matrix](MATRIX-2026-12-18.md) records the runtime
pin, independent review, recovery corrections and retests.

The [firewall and key regression report](FIREWALL-KEYS-2026-12-18.md) covers
the preceding runtime pin and the two earlier review findings.

The [independent audit follow-up](AUDIT-FOLLOWUP-2026-12-17.md) covers
remote-peer checks, lock isolation and recovery faults.

See the [final pin regression and security findings](PINNED-2026-12-17.md)
for the corrected runtime and remaining limitations.

The [ARM64 candidate review](RC-2026-12-17.md) covers installer, accounts,
interrupted preparation, timing and recovery on both LTS releases.

Status: **Ubuntu 24.04/26.04 release acceptance remains pending**. Exploratory
checks ran in an explicitly authorized UTM Ubuntu 26.10 VM; see the
[2026-11-16 results and limits](UTM-2026-11-16.md) and the subsequent
[live failure tests and key-staging fix](UTM-failures-2026-11-16.md). No real VPS
was accessed. The [installer preview checks](INSTALLER-2026-11-17.md) record
real public download/install/repeat behavior and their OS/transport limitations.
Subsequent records cover [Tailscale setup](TAILSCALE-SETUP-2026-11-19.md),
[automatic updates](AUTO-UPDATE-2026-11-19.md),
[Docker diagnostic fixtures](DOCKER-DOCTOR-2026-11-19.md), and
[CLI presentation and installed-copy checks](CLI-OUTPUT-2026-11-19.md).
The [access-guidance checks](ACCESS-GUIDANCE-2026-11-19.md) cover explicit SSH mode
labels and reconnect instructions without weakening freshness gates.
The [guided configuration fixtures](CONFIGURE-2026-11-19.md) cover profile changes,
transactional intent restoration, interruption and all-mode rule transitions.
Unit/fixture tests and 26.10 results do not satisfy the LTS acceptance matrix.

Use disposable Ubuntu 24.04 and 26.04 images with independent serial/console
recovery. Record image/package versions, Keel revision, commands, exit codes,
external probes, systemd/journal evidence and recovery results. Take snapshots
between cases. Keep at least two client terminals and disable SSH multiplexing
unless testing its rejection. Never use an existing VPS or shared CI host.

| Area | Required positive and negative cases |
| --- | --- |
| Installation | checkout -> installed symlink; help and every documented subcommand; repeat install; refuse pending upgrade |
| Accounts | root and sudo initial login; reuse admin; create admin; sudo password; no existing keys; preserve existing destination keys; no trailing newline; restricted keys; malformed/private keys |
| OpenSSH | public keys; password rejected by verify; Tailscale transport; IPv4/IPv6; nondefault listener; ssh.socket activation; missing journal evidence; package split-process variants |
| SSH layout | ordinary early include; overriding earlier drop-in; Match User/Address/Group; custom/nested include; alternate -f/-o options; preflight refuses unsupported contexts |
| Freshness | pre-prepare login; two pre-hardening sessions; new multiplexed channel; post-apply new login; stale intent; verification expiry; reboot identity |
| Tailscale SSH | enable before verify; direct and monitor process versions; journal format; denied network/SSH policy; disabled SSH; identity expiry; tailnet root access documented separately |
| Firewall | all four profiles; TCP/UDP custom bounds; default-policy backup; originally enabled/disabled; original custom rules refused; IPv6 off refused; competing manager refused; web-to-private closes old ports; new management rule precedes old-rule deletion |
| Guided changes | verify/configure/confirm in all three SSH modes; private/web/custom/tunnel transitions; exact additions/removals; unchanged/cancelled input; refuse drift/unconfirmed baseline and public tailnet-management collisions; restore previous config/preparation bytes on timeout/failure/TERM/SIGKILL/reboot; missing version-2 intent metadata and restoration retry |
| Boundaries | probe public and tailnet service access; Docker published-port bypass warning; provider firewall untouched; cloudflared not installed |
| Recovery | systemd-run failure; timer inactive; partial SSH write/reload/UFW failure; shell exit; TERM/HUP; SIGKILL; reboot in armed/applying/awaiting state; restoration failure/retry |
| Races | confirm vs timer/rollback; old timer vs new transaction; two secure/init processes; crash immediately after committed decision |
| Repeatability | second secure is no-op only after real checks; changed intent/config invalidates old proof; rerun additive prepare after each interrupted step |
| Updates | effective unattended policy on both releases; conflicting automatic-reboot setting rejected; no reboot triggered |

Do not mark the PR ready, release, or describe all modes as validated until actual
results are recorded. If a package layout cannot provide trusted evidence, retain
its fail-closed behavior and document the unsupported version.

### Docker guard acceptance (partial)

[Ubuntu ARM64 guest results and fixes](DOCKER-GUARD-2026-12-17.md) cover
targeted Docker guard checks. The [second ARM64 pass](SSH-QUIC-2026-12-17.md) covers real HTTP/3,
all three SSH modes, policy denial, expiry and injected rollback failures.
See the limits in each report for cases still pending.

On disposable Ubuntu 24.04 and 26.04 VMs with independent console recovery,
exercise both Tailscale SSH modes and reject public OpenSSH for guard install.
Test all three presets against dual-stack host listeners and published ports.
Check the outside client's IPv4 and IPv6 routes before and during exit-node
selection. Use a separate namespace or pin both direct destinations to the
outside interface. Discard any outside measurements routed through tailscale0.
From a tailnet peer and a separate outside client verify TCP and UDP access,
including QUIC, before/during/after confirmation. Check loopback proxying,
bridge and custom-network HTTPS, a fresh build, exit-node forwarding and
unrelated public ports. Confirm SSH still works on a new connection.

Exercise Docker restart, separate stop/start, network recreation, UFW reload,
Tailscale restart and reboot. Check for any exposure window. Inject failed
nft validation, failed Docker pre-start, killed apply, modified live rules,
missing hook, expired timer, reboot while pending and failed recovery.
Verify the prior SSH/UFW baseline and unrelated tables survive. Repeat with
a foreign guard and ensure refusal leaves it intact. Record actual versions,
evidence and results before claiming support.
