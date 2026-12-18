# Docker guard VM checks, 17 December 2026

Experimental working tree based on db73981. These are targeted checks, not
release acceptance. No production host or existing UTM guest participated.

## Lab

Two local QEMU 11.1.4 HVF guests used ARM64 Ubuntu cloud images, disposable
qcow2 overlays, private Unix serial consoles and user-mode NAT. SHA-256 sums
matched the published current image lists at download time.

| Image | SHA-256 | Guest kernel | nftables |
| --- | --- | --- | --- |
| Ubuntu 24.04.5 | `988fa609ca9078ab9374d7574adb0c86ff108340a1afd24e1131018dcf9fb6c5` | 6.8.0-155-generic | 1.0.9 |
| Ubuntu 26.04.1 | `7fd0f52ad740e2ab1b174b3019eded655ed9334a5815098eb0e8c0056b9ee950` | 7.0.0-48-generic | 1.1.6 |

Both ran Ubuntu Docker 29.1.3, Tailscale 1.106.6 and an isolated Headscale
0.29.8 control plane per guest. A separate network namespace used its own
tailscaled and both a direct veth route and a tailnet route. The direct
client is outside the Tailscale path, not an internet vantage point. The
local relay had a TLS mismatch, so checks used direct peer connectivity.
After reboot the lab client required reconnection. A live VM snapshot crashed
QEMU on 26.04. The offline image passed qemu-img check before reuse.

Cloud-init provisioned a sudo user and test tools. The console staged the
checkout runtime, test keys, configuration, preparation boundary and recovery
service. Preparation evidence was refreshed on a new boot. This bypasses
interactive init, not SSH verification. From the peer, real connections ran
`keel verify`, `keel secure`, a fresh `keel confirm`, then `keel verify`
and `keel docker-guard both`. Tests used OpenSSH public keys over Tailscale.
The fixture used a Python HTTP and UDP echo container with TCP ports 80, 443,
3000 and 8081 and UDP 443. TCP 443 carried plain HTTP for reachability.
IPv6 was already blocked by UFW on the direct path. For isolation checks,
temporary IPv6 INPUT allows limited to the test veth and fixture ports made
the outside IPv6 probes meaningful.

## Findings

- On 24.04, nft accepted a create-table block but created an empty table.
  Effective-state verification failed and rollback retained pending evidence
  because the ownership chain was missing. After checking the table was empty,
  the console removed only that table and retried rollback. The corrected
  batch reserves the name and populates the table in separate statements.
- On systemd 255, daemon-reload moved an OnActiveSec rollback later.
  Keel now uses OnBootSec calculated from the transaction deadline.
- With the combined policy, outside IPv4 TCP 80, 443, 3000 and UDP 443
  stopped responding. TCP 8081, loopback and both tailnet families worked.
  The dashboard preset left web traffic alone and the web preset left port
  3000 alone. Check both families against a reachable baseline.
- Both guests retained four drop rules after Docker restart, Docker socket
  and service stop/start, UFW reload, bridge removal/recreation and tailscaled
  restart. Sampled direct TCP 443 connections did not succeed during the
  sequence. Sampling cannot exclude every transient exposure. Fresh SSH
  succeeded after peer reconnection. HTTPS to PyPI returned 200 from the
  default bridge, a custom bridge and the exit-node client. A no-cache Docker
  build fetched the same package index. Doctor recognized the installed guard.
- On 26.04, malformed startup rules caused Docker restart to return 1.
  Four live drops remained. Restoring the file allowed Docker to start.
  A confirmed guard survived reboot. Reboot with a pending web guard
  ran keel-recovery.service successfully, removed the table and cleared
  pending state while preserving the confirmed SSH/UFW baseline.
- On 24.04, the corrected dashboard rollback deadline stayed at 16:13:58
  UTC across daemon reloads. The timer service completed at 16:13:59 UTC
  with phase rolled_back. Outside IPv4 and IPv6 port 3000 became reachable
  again. Reboot during a pending web guard also restored prior access.
- Both guests switched to Tailscale SSH using a lab policy and interactive
  logins. Fresh SSH verification, secure, confirmation and the combined
  guard transaction succeeded. On 24.04 after reboot, ssh.socket was active
  but ssh.service was idle. Keel refused the guard until the console started
  OpenSSH. Doctor now explains this without relaxing the gate. The confirmed
  guard survived another reboot with all four drops, including direct IPv6.
  After the client reconnected, both tailnet families and SSH worked.
- On 26.04, editing the startup hook during a pending dashboard transaction
  blocked confirmation. Rollback returned 1 and preserved recovery_failed.
  Restoring the hook and retrying rollback succeeded. A second install over a
  confirmed guard was refused. A console fault fixture invoked the transaction
  helpers and sent SIGKILL after apply, before awaiting_confirmation. Exit 137
  left phase applying and four drops. Reboot recovered the transaction and
  removed the hook, file and live table. This exercised interruption recovery
  separately from normal CLI authorization.
- On 26.04 an injected DOCKER-USER original-port 443 drop on docker0 caused
  a real HTTPS timeout and two counted drops. Doctor warned about the rule.
  Removing only the injected rule restored bridge HTTPS and the build.

## Reproduction and limits

Use only disposable guests with console recovery. Record both paths before
changing rules. Repeat the probes from a separate namespace or machine after
each change. Example guest checks follow.

```bash
sudo nft -s -y list table inet keel_docker
sudo systemctl show docker.service -p ExecStartPre
sudo systemctl list-timers 'keel*'
sudo journalctl -b -u keel-recovery.service
sudo docker run --rm --network bridge python:3.12-alpine python -c \
  'import urllib.request; print(urllib.request.urlopen("https://pypi.org/simple/setuptools/",timeout=8).status)'
sudo systemctl restart docker
sudo systemctl stop docker.socket docker
sudo systemctl start docker
sudo ufw reload
sudo systemctl restart tailscaled
```

Reboots and restarts were performed in these VMs only. The test client had no
working relay fallback. Immediate SSH requests sometimes timed out while a
direct path formed. No claims about seamless reconnection, real-world public
ingress, QUIC negotiation, external tailnet policy, x86 hosts or the complete
release matrix follow from these checks. The full Bash fixture suite and
ShellCheck passed separately in an isolated Ubuntu 24.04 container.
