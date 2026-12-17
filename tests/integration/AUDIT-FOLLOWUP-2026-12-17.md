# Independent audit follow-up, 17 December 2026

The independent assessment covered PR head 0470d56. It found two merge
blockers. The author retested the fixes on two fresh local QEMU overlays
using the [verified ARM64 images](DOCKER-GUARD-2026-12-17.md) for Ubuntu
24.04.5 and 26.04.1. This record does not imply reviewer approval of the fixes.

The bootstrap installed `b38f17bb5ced73d230f98d399eba58a629a603db`
from GitHub codeload on both guests. Archive SHA-256 was
`290d3a0d127623cf870057a5bc08048d297d08a1c5b4804b03f74c39a5c4ee17`.
Extracted bin and lib matched the checkout. The peer was in a separate
network namespace with a veth, separate tailscaled and isolated Headscale.
Console provisioning provided the recovery channel, test accounts and
network fixtures. Tests used installed sudo entry points in real SSH logins.

## Merge blockers

- **KEEL-01 / AT-1.** Both verify and confirm refused server-originated
  public and Tailscale OpenSSH logins to loopback (IPv4, IPv6 and mapped
  IPv4), the VM NIC, both veth addresses, docker0 and both Tailscale IPs.
  Each rejection was checked for the distinct-peer diagnostic. The peer
  verified and applied over IPv4 and confirmed over IPv6 in both modes.
  Separate fixtures reject unavailable address or route data and unknown
  tailnet peers. An external NAT or proxy can still disguise the origin.
- **KEEL-02 / AT-2.** Initial testing exposed an inherited lock in a waiting
  pipeline shell even after the external probe closed its descriptor.
  The final implementation drops both copies. During real OpenSSH confirm
  over Tailscale we stopped the server daemon with SIGSTOP and observed
  the stuck status probe. The coordinator held the lock until SIGKILL.
  A two-second flock then succeeded while the daemon was still stopped.
  With a shortened 15-second deadline, the independent worker restored
  config, preparation evidence and SSH drop-in hashes within 1.93 seconds
  (24.04) and 1.99 seconds (26.04) after expiry. These are observed bounds
  from polling. No kernel-stall or suspension guarantee is implied.
- **AT-3.** A fresh connection refused an expired deadline. Withholding the
  config snapshot produced recovery_failed and retained pending. Restoring
  the snapshot let systemd restart the failed worker and finish within
  18 seconds of the shortened deadline. After SIGKILL of real secure in
  applying, starting the pinned worker early restored the same hashes.
  Concurrent Docker restart and v3 rollback removed the guard, left Docker
  active and preserved the baseline. Reboot in awaiting_confirmation and
  killing QEMU during a simulated partially written configure transaction
  both recovered automatically. Both images passed qemu-img check. Boot
  journals, rolled_back phase, absent pending, checksums, active SSH and
  dual-stack UFW rules restricted to tailscale0 were checked.

## Additional review findings

- KEEL-03 now rejects duplicate connection fields and requires a session event
  tied to the daemon connection ID. Fixtures include a denied-only record.
  Interactive Tailscale SSH worked on both versions. Hosted permissive
  acceptEnv and check-mode policy remain untested.
- KEEL-04 and KEEL-05 are documented in [recovery](../../docs/recovery.md).
  Simulated drift in before.rules yielded UNKNOWN and blocked secure.
  Restoring the original file returned PASS. Automatic adoption remains
  unsupported. No actual unattended package replacement was induced.
- KEEL-06 through KEEL-10 address socket-activation guidance, bounded
  account-owner key reads, explicit sudo disclosure, replacement allow
  rules before default deny and recovery ordering after Docker.
- Listener checks now compare the local endpoint, the SSH drop-in is
  synced, unit publication is atomic and Docker queries unset DOCKER_CONFIG.
  All six guard policy/batch pairs passed unshare -n nft -c in each VM.
  Fixtures exercise real flock contention and untrusted temporary paths.
- The installer pipeline at PR commit 3a59c16 ran with --init in a terminal
  for all three modes on both guests. Existing account keys were preserved.
  Verify, secure and fresh confirm passed. This is partial AT-4 evidence.
  Accounts, dependencies and the isolated network were already provisioned.
  The lab needed direct-path retries. Hosted relay fallback was unavailable.

## Docker smoke test and limits

Both guests confirmed the combined guard over native Tailscale SSH. After
Docker restart and UFW reload, published TCP 80, 443 and 3000 timed out
on the outside veth and returned HTTP 200 over both tailnet families.
Unprotected 8081 worked on all four paths. An IPv6 INPUT exception for
the outside fixture ports isolated the guard test. HTTPS returned 200
from both default and custom Docker bridges. Doctor recognized the guard.

Bash fixtures and ShellCheck passed. Keep the PR in draft pending review.
External internet ingress, hosted Tailscale, clean-machine AT-4, IPv6 exit
forwarding and a complete rerun of earlier QUIC and upgrade tests on this
pin remain outside this pass. The older bootstrap cannot be made to respect
new guard state retroactively. Avoid downgrades. Preserve the pinned commit
or repin and retest before merging with rewritten history.
