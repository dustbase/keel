# Recovery and interrupted execution

Keep the original sessions open and maintain provider console/rescue access.

```bash
sudo keel status
sudo keel rollback
```

`status` reports the active ID, phase, backup path and timer. `rollback` restores
only a pending transaction. It is safe to retry after a failed restoration, once
the underlying storage/service problem is resolved. A successfully committed
transaction cannot be reverted by its old timer; this command is not a general
uninstall or historical configuration rollback.

Each transaction has a versioned, root-private directory under `/var/backups/keel`.
It contains SSH drop-in content/presence, UFW directory and default-policy snapshot,
original UFW activation state, configuration digest, deadline, phase, and a pinned
copy of the runtime. `/var/lib/keel/pending` identifies the active transaction.
Do not delete this file to bypass recovery or verification.

An application-profile change started with `keel configure` also snapshots the
previous configuration and preparation evidence before publishing pending state.
Its new intent is persisted only after recovery is armed and the transaction has
entered applying. Recovery restores those snapshots with the previous SSH/UFW
policy, keeping the saved profile consistent with the restored rules. Missing or
failed intent restoration is a recovery failure; pending state and backups remain
available for rescue-console repair and another rollback attempt. Secure uses
format 4 and configure uses format 5. Both require explicit `ssh-presence`
and `ufw-status` records, including when the drop-in was absent or UFW was
inactive. Restore missing evidence from a trusted backup before retrying.
Never guess these values. Legacy formats 1 and 2 remain readable but cannot
distinguish a lost positive UFW marker from an originally inactive firewall.
Configure requires its operation marker and restores intent snapshots byte
for byte, preserving their recorded preparation digest.

## After a runtime update, rollback or UFW package change

Runtime upgrades and SSH/UFW rollback invalidate confirmation. Reconnect from
a separate client, run `keel verify` and `keel secure` in that same connection,
then `keel confirm` in a fresh connection if changes were applied. Do this
before configuring services or adding a Docker guard. A guard-only rollback
retains the previous SSH/UFW confirmation.

A package update may change the SSH/UFW fingerprint, including rule files
under `/etc/ufw` and verbose UFW status. Keel refuses to adopt the difference
automatically. From independent recovery access, review `sudo keel doctor`,
`sudo ufw show added`, package logs and the affected files against trusted
backups. Restore only independently verified unintended changes. Never
overwrite the saved digest to silence a mismatch. If the new policy is
intentional and the mismatch persists, manage it manually pending a reviewed
migration. There is no automatic re-baseline command.

## Transaction lifecycle

```
backing_up -> backed_up -> armed -> applying -> awaiting_confirmation -> committed
                                     |                  |
                                     +-> rolling_back <-+
                                              |
                                   rolled_back / recovery_failed
```

The pending pointer is published after backups complete. Scheduling failure marks
an unmodified transaction aborted and clears its pointer. Before the first
restrictive write, the phase is persisted as applying. Errors and catchable signals
attempt immediate recovery. SIGKILL/connection loss cannot always run a shell trap;
the independent five-minute timer remains armed. The boot-enabled
`keel-recovery.service` handles unfinished transactions on the next boot, including
when the transient timer no longer exists. Recovery is ordered after Docker
when both are scheduled. A hung evidence probe is time-limited and drops its
copy of the mutation lock. These controls cannot bound kernel I/O stalls,
VM suspension or services that never finish starting.

Recovery validates/restores SSH, restores the entire UFW directory and
`/etc/default/ufw`, and restores UFW's original enabled/disabled status. If SSH is
not running after reboot, recovery attempts to start it. Failure retains pending
state and backups and returns a failure status; the systemd service can retry.
Use the rescue console if connectivity does not return. Never treat a service
exit or timer existence alone as proof that restoration succeeded.

Confirmation and recovery acquire the same lock. Confirmation checks that its
connection follows completed changes, intent is unchanged and the deadline has
not passed. It persists committed before removing pending state or stopping the
timer. An already-started recovery worker must recheck that decision after locking.
For SSH and UFW changes, confirmation stages the baseline in the backup before
committing. If publication stops halfway, the timer, boot recovery or
`sudo keel rollback` finishes publishing that committed baseline. It never
undoes a committed change. Missing staged data leaves recovery pending.
An interrupted preparation blocks verification and hardening until you rerun
`sudo keel init` and reconnect.

For a configured, confirmed host, run `keel verify` and then `keel configure`
without sudo from the same administrator SSH connection. Review the profile/port
diff before accepting. After changes complete, keep that session open and use a
new authenticated connection to run `keel confirm`, just as for initial hardening.
Declining or choosing the same settings starts no transaction. This workflow does
not rerun additive preparation or change accounts, keys, hostname or SSH mode.

Preparation is a separate additive workflow, not fully rolled back. Its status is
recorded before mutations. Rerun init to complete interrupted package/account/key/
hostname/Tailscale preparation after resolving failures. No original account/key
is removed and automatic reboot is disabled. Do not run another configuration
manager or manually edit SSH/UFW while a transaction is pending.

## Earlier experimental builds

A legacy `/var/lib/keel/pending-rollback` blocks new preparation/installation.
Resolve it with the original installed build before upgrading. The old snapshot
omits UFW default-policy configuration, so the new runtime cannot safely invent
that missing original policy. With console access, inspect the old snapshot and
restore/verify SSH, `/etc/ufw`, `/etc/default/ufw`, and original activation state.
Only after recovery is actually verified should the legacy marker be archived.
The new runtime reports this condition explicitly rather than silently clearing it.

### Docker guard recovery

Version 3 records the selected policy and verified absence of guard resources
before publication. The timer and boot recovery use the same rollback path.
Rollback compares the full live table with the expected policy and
transaction chain before removing persistence and again before deletion.
Coordinate other firewall writers throughout recovery. An unrelated writer
can still change the table between the last check and deletion. Rollback
removes the startup hook, reloads systemd, removes the generated file and
deletes the owned table. It leaves Docker running and preserves SSH/UFW.
If ownership cannot be determined or cleanup fails, retain pending evidence,
inspect the transaction backup and retry from a rescue console. Do not flush
the host ruleset. After confirmation, rollback is no longer available.
Changing or retiring a confirmed guard requires a separate reviewed migration.
