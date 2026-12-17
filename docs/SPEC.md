# Keel v0.1 behavioral specification

Status: experimental, pending disposable-VM acceptance testing.

## Product and platform

Keel is a provider-agnostic, interactive Bash CLI for Ubuntu 24.04/26.04 LTS
with systemd, standard OpenSSH, and UFW. It prepares accounts, keys, hostname,
optional Tailscale, unattended security updates, and private application-port
profiles. Unsupported configurations must produce actionable errors before
restrictive changes. Go, other distributions, drift remediation, provider APIs,
Docker/Dokploy/Wazuh installation, and cloudflared installation are out of scope.

## Preparation

- Detect the invoking login, hostname, OS and both accounts' authorized keys.
- Prompt for administrator, hostname, optional Tailscale/tag, SSH authentication
  mode, and private/web/tunnel/custom firewall profile. Keep an existing admin
  when selected. Validate all stored intent before use.
- Display fingerprints/comments. Preserve original keys and merge every valid
  original authorized-key entry by default, including restrictions/options.
  Explain that these identities receive access to the sudo-capable destination.
  Never merge same-key entries by dropping or weakening their options.
- Permit additional public keys; reject private keys and malformed entries. With
  no usable keys, offer pasted keys and local ed25519 generation instructions for
  macOS/Linux/Windows. Do not report key readiness from file size alone.
- Enable unattended security updates without automatic reboot. Do not delete
  the original account, reboot, or change provider firewalls.
- Preparation is additive and repeatable, not a globally reversible transaction.
  Refuse preparation and installation while a security transaction is pending.
- For Tailscale modes, preparation prints an advisory policy template; the
  read-only `tailscale-policy` command can regenerate it. Use explicit identity
  and destination-tag placeholders, network grants for the supplied OpenSSH port
  (an unresolved placeholder if unknown), or TCP 22 plus a check-mode SSH rule
  restricted to the prepared administrator for Tailscale SSH. Public OpenSSH
  emits no tailnet rules. Never upload or apply templates, infer authentication,
  or claim they restrict existing broad rules. Explain replacement of placeholders,
  merging into existing sections, tag ownership/device identity, editor validation
  and fresh-connection testing before access changes.

## Access and hardening

Workflow: Prepare -> Verify -> Secure -> Confirm -> Doctor.

- Public OpenSSH and OpenSSH over Tailscale require proven public-key login.
  Tailscale SSH requires its own enabled server and a proven authorized connection
  to that server; tailnet SSH policy remains operator-managed.
- Enable Tailscale SSH before verifying that mode, with an interruption warning.
  Preserve public recovery access until secure is applied.
- Tailscale SSH preparation must identify remaining setup steps rather than
  present a public-IP login as verification-ready. Preserve the selected tag as
  trusted advisory data for templates. Before enabling, display the template and
  require acknowledgment of network/SSH policy and independent recovery access;
  do not claim the external policy has been verified. Refuse unknown daemon state,
  make an already-enabled request a no-op, and durably invalidate old verification
  before a server switch can disconnect the process. Diagnose a disabled server
  and a proven OpenSSH login in the wrong mode separately from missing trusted
  session evidence; all remain blocked.
- Require actual administrator sudo execution. Correlate trusted server-side
  evidence with the invoking process ancestry; caller-provided SSH metadata is
  only a hint, never evidence. Unsupported evidence formats fail closed.
- Verification must follow preparation. Confirmation must follow completed
  restrictive changes on a fresh authenticated connection, not an old session,
  new multiplexed channel, or unrelated session. Bind evidence to boot, intent,
  connection, and change boundary.
- Validate SSH syntax, global and connection-specific effective settings.
  Reject unsupported conditional/include layouts rather than claim universal
  hardening. Preserve the actual verified OpenSSH listener port.
- Disable root/password/keyboard-interactive OpenSSH login, retain key login.
  Do not claim these settings control the separate Tailscale SSH server.
- Default-deny public inbound application traffic. Public web opens TCP 80/443;
  tunnel/private open no public service ports; custom supports validated TCP/UDP
  rules. SSH management is handled independently. Manage IPv4/IPv6 together.
- Detect unsupported existing firewall policy before changing it. Tailscale
  network/SSH grants and Docker-published ports are separate trust boundaries;
  UFW alone must never be described as proving their isolation. Track owned rules
  so web-to-private and management-path changes remove obsolete grants only
  after replacement access rules have been added.

## Guided application-profile changes

- `configure` changes only the application profile and custom application ports.
  Run it without sudo from the same administrator SSH connection as a successful
  `verify`. Retain the existing administrator, keys, hostname, Tailscale selection,
  SSH authentication mode, management scope and verified port.
- Require the existing verification ticket to match the old intent, boot,
  connection and port and remain within its validity window. Require a matching
  confirmed SSH/UFW baseline; refuse pending recovery, unconfirmed intent and
  local policy drift rather than adopting them.
- Show current settings, collect private/web/tunnel/custom intent, and preview
  rule additions/removals before the apply prompt. Cancellation and identical
  settings must not change files, verification evidence or recovery timers.
- In Tailscale modes, reject a candidate public TCP application rule matching the
  verified management port, including a web profile with management on 80/443.
  Such a rule would change management exposure outside this command's scope.
- Before pending publication, snapshot the previous configuration and preparation
  evidence alongside SSH/UFW state. Arm and inspect rollback before persisting
  new intent or changing policy. Apply replacement rules before removing obsolete
  owned rules; record the new intent and completed-change boundary for fresh
  confirmation. Do not rerun additive preparation.
- Confirmation requires a newly authenticated post-change connection and the
  unchanged candidate intent. Rollback restores the prior intent and preparation
  evidence as well as SSH/UFW state. Failed restoration retains pending state and
  backups. Older security transactions remain recoverable with their recorded
  format; missing required new-format snapshots fail closed.

## Transactions and recovery

- One mutator/recovery/confirmation at a time. Use root-private, validated state,
  atomic writes, a configuration digest, and a unique transaction ID.
- Snapshot all changed SSH/UFW configuration, including `/etc/default/ufw`, file
  absence and original UFW status. Pin a recovery runtime for the transaction.
- Publish pending state only after backup completion. Arm and inspect the timer
  before any restrictive write. Scheduling failure leaves no stuck pending state.
- Apply under a short bounded deadline. On failure or signal attempt immediate
  rollback; an independent systemd timer remains available. Installed boot
  recovery handles unfinished transactions after reboot.
- Serialize confirmation against rollback; persist the terminal decision before
  cleanup. Expired changes cannot be confirmed. Recovery is repeatable and retains
  pending evidence on failure. Never report failed restoration as complete.
- Expose read-only status and explicit rollback. Rescue-console access remains
  necessary: host failure and external network policy are outside this guarantee.

## Diagnostics and acceptance

Human CLI output uses shared sections, aligned fields and explicit PASS/WARN/
UNKNOWN/INFO/ERROR/NEXT labels. Color is automatic only on a capable terminal;
NO_COLOR (including an empty value), TERM=dumb and redirected output disable it.
Narrow-terminal prose wraps without cursor controls, spinners or cleared screens.
Machine-readable evidence, policy JSON, state and security fingerprints must not
pass through presentation helpers. Human warnings/errors remain on stderr.
Doctor summarizes checks and shows compact Tailscale state/health warnings rather
than dumping the tailnet peer list. Unknown checks never count as passes.
Preparation, doctor and the pre-apply security plan explicitly distinguish public
OpenSSH, OpenSSH over Tailscale and Tailscale SSH, including the authentication
method. SSH access mode is separate from the application-port profile.

For Tailscale modes, preparation and doctor report the advertised MagicDNS
setting and node names when available, without claiming client DNS resolution.
Reconnect guidance prefers the short MagicDNS name only when enabled tailnet
metadata binds it to the proven destination IP, and retains an explicit IP
fallback. Missing, disabled, malformed or mismatched metadata preserves the
original address. Names are advisory and never authentication evidence.

Doctor reports observed facts, intended state and unknown checks separately. It
must not claim global security or external reachability from local checks. Reuse
the hardening checks so diagnostics do not disagree with workflow gates.

Docker diagnostics are read-only and query only the fixed local rootful Docker
socket, ignoring remote-context environment overrides. Report observed running
container bindings, host/shared namespaces, effective firewall backend when the
daemon supplies it, Swarm state and published service ports on managers. Compare
non-loopback publications with the prepared application profile as potential
conflicts, never proof of external exposure or isolation. Missing/malformed data,
workers without service inventory and unreported backend fields remain unknown.
Do not expose container environment/secrets or modify engine/firewall state.
IPv6 proxying, network drivers/direct routing, external policy and other engines
remain explicitly unverified. Docker inspection also works without Keel config.

Automated regressions cover installed entrypoint resolution, strict config/key
parsing, newline merging, authentication evidence and freshness, Match behavior,
nondefault ports, complete firewall restoration, failed scheduling, stale intent,
concurrent operations, interrupted application and failed recovery.

Release acceptance additionally requires disposable Ubuntu 24.04 and 26.04 VMs
with console access: all three SSH modes, sudo, IPv4/IPv6, existing keys/no keys,
custom listener ports, socket activation, old/multiplexed connections, Tailscale
policy denial/expiry, UFW interactions, Docker warnings, timer/partial failure,
reboot while pending, confirm/rollback races, and repeat execution. Record actual
results and remaining gaps. Lint and mocked tests do not satisfy VM acceptance.

## Installer preview (v0.2 distribution work)

A public Bash bootstrap may install a reviewed, pinned full runtime archive after
checking an embedded SHA-256. Reject unsupported releases, malformed archives,
untrusted targets, unrelated command collisions, unsupported installed layouts,
and pending/legacy recovery before replacing runtime files. Recheck pending state
under the common mutation lock. Matching trusted installs are idempotent.

The same command updates a different trusted runtime automatically. Stage the full
verified payload, retain a private recovery directory and atomically exchange
runtime directories on the same filesystem, so interruption never removes the
installed runtime. Retain the previous runtime after success and recovery data on
failure. Refuse unsupported atomic exchange rather than fall back to sequential
replacement. Invalidate old verification and advance the preparation boundary
before publication, preserving configuration, accounts, keys and firewall policy.
Updates require Python 3 for the Linux atomic-exchange syscall; installation and
runtime behavior otherwise remain Bash. Only explicit --init reruns preparation.

Installation does not apply SSH/firewall/account policy. An explicit --init option
may start additive preparation on a real terminal after installation and lock
release. Verify, secure, and confirm remain explicit fresh-login operations. The
installer is experimental until supported-release acceptance passes.

## Experimental private Docker host ports

Doctor reads local iptables and nftables evidence, flags potentially overbroad
original-port drops, and distinguishes an observed separate filter from a
verified match to Keel's recorded rule set and Docker startup hook. Missing
information cannot establish isolation or prove a broken outbound path.

The explicit docker-guard command accepts web (TCP 80/443 and UDP 443),
dashboard (TCP 3000), or both. Require a verified Tailscale administrator
session, a confirmed private/tunnel baseline and no SSH port overlap. Refuse
existing Keel state or recognized custom guards. Never automatically convert
existing policy or infer permission to close a port from a publication.

Use a single inet prerouting batch before DNAT. Exempt loopback, Tailscale
and reply direction. Only drop selected traffic whose destination resolves
locally. Keep forwarded exit traffic and Docker egress outside that match.
Persist through a required Docker pre-start command. Use the existing lock,
pinned recovery, deadline, boot recovery and fresh confirmation procedure.
Rollback affects only guard resources and preserves confirmed SSH/UFW state.
