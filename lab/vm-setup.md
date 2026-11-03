# Lab VM setup (Stage 4)

A disposable Ubuntu Server 24.04 VM on KVM/libvirt that acts as the **attack target**.
It runs SSH + UFW, forwards its logs to the host SIEM, and lives on libvirt's private
`192.168.122.0/24` network (not reachable from your Wi-Fi).

```
host (pop-os, 192.168.122.1)                     lab-vm (192.168.122.15)
  nmap / hydra  ───────────── attack ──────────▶  sshd:22, UFW (logs blocks)
  Fluent Bit  ◀────────────── logs (fwd 24224) ──  Fluent Bit (native)
```

## 1. Install the tooling (one time, needs sudo)

```bash
sudo apt update
sudo apt install -y libvirt-daemon-system libvirt-clients virtinst virt-manager genisoimage nmap hydra
sudo usermod -aG libvirt,kvm $USER
```

Then **log out and back in** (group membership only applies to new sessions).
Verify: `virsh -c qemu:///system list --all` runs without a permission error.

## 2. Create the VM

```bash
./lab/create-vm.sh
```

What it does (safe to re-run; it skips steps already done):

- downloads the Ubuntu 24.04 cloud image to `lab/.cache/` (gitignored) and checksums it;
- reserves the fixed IP `192.168.122.15` for the VM's MAC on the `default` network;
- creates a 12 GB copy-on-write overlay disk on top of the shared base image
  (the file only grows as used — a few GB in practice);
- boots the VM and applies `vm/user-data.yaml` via cloud-init;
- waits for SSH, then waits for cloud-init to finish installing packages (~2–5 min).

**Why Ubuntu 24.04, not 26.04:** 24.04 ships OpenSSH 9.6. OpenSSH 9.8+ throttles
repeated failed logins (per-source penalties), which would stall the Hydra brute-force
demo.

## 3. What cloud-init configures (`vm/user-data.yaml`)

- **Users**
  - `labadmin` — you; SSH-key login only, passwordless sudo.
  - `alice` — the victim; weak password `sunshine` (lab only), no sudo.
  - `root` — SSH-key login allowed, for the "root login via SSH" demo (R006).
- **UFW** — default deny inbound, allow 22/tcp, and a custom LOG rule that writes
  `[UFW BLOCK] ...` for dropped packets at up to 50/s (burst 200). UFW's *built-in*
  logging is rate-limited to ~3 lines/min, far too few for the port-scan rule (R003,
  ≥20 ports/min), so it is turned off and replaced by this rule.
- **Fluent Bit** — installed from the official apt repo; runs with `vm/fluent-bit.conf`,
  which tails `/var/log/auth.log` and `/var/log/ufw.log` and **forwards raw lines** to
  the host at `192.168.122.1:24224`. All parsing happens on the host, so host and VM
  logs go through the same `normalize.lua`. Lines are buffered on disk if the host SIEM
  is down.

## 4. Use it

```bash
./lab/ssh.sh                 # ssh in as labadmin
./lab/ssh.sh root            # ssh in as root (key)
./lab/ssh.sh labadmin 'sudo tail -f /var/log/ufw.log'   # run a command
```

## 5. Run the demo attacks (host → VM only)

```bash
# Port scan  -> UFW blocks -> firewall_block events  (R003)
nmap -Pn -T4 192.168.122.15

# SSH brute force on alice (last word in the list is correct) (R001, R002)
hydra -l alice -P lab/attacks/wordlist.txt -t 4 -I ssh://192.168.122.15
```

> Attack tools point **only** at this lab VM. Never scan or brute-force machines you
> don't own.

## 6. Verify events arrived (parsed, tagged `host.name: lab-vm`)

```bash
curl -s 'http://localhost:9200/logs-*/_search' -H 'Content-Type: application/json' -d '
{"size":0,"query":{"term":{"host.name":"lab-vm"}},
 "aggs":{"a":{"terms":{"field":"event.action","size":20}}}}' | python3 -m json.tool
```

In Dashboards (Discover, range **Today**): `host.name: lab-vm`,
`event.action: firewall_block`, `user.name: alice and event.outcome: failure`.

## 7. Manage / tear down

```bash
virsh -c qemu:///system list --all      # see state
virsh -c qemu:///system shutdown lab-vm # graceful stop
virsh -c qemu:///system start lab-vm    # start again
./lab/destroy-vm.sh                      # delete VM + its disk (keeps base image)
```

`destroy-vm.sh` then `create-vm.sh` gives a fresh VM in a few minutes — handy after a
demo has littered it with new users and failed logins.

## Notes / gotchas

- **Docker vs libvirt firewall:** Docker's iptables rules can block traffic between the
  VM and host bridge. On this host, forwarding worked out of the box (verified: the VM's
  buffered chunks flushed to `192.168.122.1:24224`). If VM logs ever stop arriving after
  a Docker restart, check `sudo iptables -L FORWARD` and that the `default` libvirt
  network is active.
- The port `24224` is published **only** on `192.168.122.1` (see `docker-compose.yml`),
  not `0.0.0.0`, so only the VM network can reach it.
- Timezone: the VM logs in UTC, the host in IST. OpenSearch stores UTC and Dashboards
  renders in your browser's zone, so timelines align.
