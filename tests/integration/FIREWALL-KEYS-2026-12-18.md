# Firewall evidence and key preservation, 18 December 2026

Both disposable local QEMU guests (ARM64 Ubuntu 24.04.5 and 26.04.1)
used the [previously verified image checksums](DOCKER-GUARD-2026-12-17.md).
The installer fetched runtime `484190cd7ceaf5ed38ffa5e1979a3adb7fd3cb94`
with archive SHA-256
`076e135097fd4b14fe38df8b91b2ca7f2d0ce617773ee35b97882c50297ed3b8`.
Extracted bin and lib matched the checkout. Each guest passed fresh and
repeat installation. A serial console provided independent access.

## Account tests

The source and destination accounts had different Ed25519 keys. With either
account's .ssh directory at mode 000, interactive init refused the read,
left preparation incomplete, retained mode 000 and preserved both key files
byte for byte. After the console restored access, two runs merged the two
keys exactly once. Each key authenticated a new administrator connection
from a separate client namespace and passed verification.

A second test appended a comment to the destination at the extra-key
prompt. The stale merge failed, the comment and both keys survived, and no
staging file remained. Both keys still authenticated. Retrying preparation
preserved the edited file and verification passed. The final content check
detects changes during preparation. It cannot serialize independent writers
between the last check and rename.

## Firewall tests

SSH sessions ran the installed sudo entry points. A private mount namespace
substituted a UFW wrapper that ran the real command and returned 42 after
printing the full successful output of status verbose. This tests whether
the exit status is checked even when the checksum would match.

- During secure, the failed inspection triggered immediate rollback.
  The guest returned to inactive UFW with the prior defaults and both
  rule-file checksums, no SSH drop-in and no pending marker.
- After a successful apply, the same fault on fresh confirmation left the
  transaction awaiting confirmation with its timer active. No confirmed
  baseline was published. A new connection without the fault committed.
- Doctor reported unknown on failure and a matching baseline on success.
  Secure, configure and docker-guard refused the failed inspection before
  a new transaction. Configuration and management evidence were unchanged.
  A healthy private-to-tunnel change and fresh confirmation succeeded.

Local Bash fixtures and ShellCheck passed. Negative fixtures also cover
partial output, inactive UFW, empty output and failed reads. These are
targeted public OpenSSH tests. The Docker guard check exercised its refusal
gate only. Earlier Docker, Tailscale and reboot results use earlier pins.
