# Mini SIEM

A small, self-contained SIEM for learning: it collects Linux logs, stores and searches
them in OpenSearch, runs custom detection rules in Python, raises alerts, and shows
everything on a FastAPI + Chart.js dashboard.

Everything is free and open source, runs locally under Docker Compose, and binds to
localhost only. See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design and the
stage plan.

> **Not production software**, but built like it should be: TLS everywhere, a
> least-privilege account per service, analyst sign-in, and nothing bound to a
> public interface. See [Security hardening](#security-hardening).

> ⚠️ **For education and authorized testing only.** This repo includes attack
> automation (Hydra brute force, Nmap scans, ClickFix-style commands) in
> [`lab/attacks/`](lab/attacks/). Run it **only against the lab VM you create here**,
> or systems you own or have written permission to test. Attacking anything else is
> illegal. The lab VM uses deliberately weak passwords: never expose it to a real
> network.

## Quick start

```bash
./scripts/setup-security.sh        # once: private CA + TLS certs, passwords into .env
docker compose up -d --build       # OpenSearch, Fluent Bit, detector, SOC console
virsh -c qemu:///system start lab-vm
./lab/attacks/demo.sh              # run a multi-stage attack; every rule fires
```

Open <http://localhost:8080> and sign in as `analyst` (password: `ANALYST_PASSWORD`
in `.env`). Query OpenSearch directly with `./scripts/oscurl '/alerts/_search?pretty'`.

## Progress

| # | Stage | Status |
|---|---|---|
| 0 | Setup: Docker + Compose, Git repo, `vm.max_map_count` | ✅ done |
| 1 | Storage: OpenSearch + Dashboards in Compose | ✅ done |
| 2 | Ingestion: Fluent Bit shipping host logs | ✅ done |
| 3 | Parsing: parsers + index template | ✅ done |
| 4 | Lab: KVM Ubuntu Server VM, UFW logging, forwarding | ✅ done |
| 5 | Detection: Python detector, rules R001–R010 mapped to MITRE ATT&CK | ✅ done |
| 6 | Enrichment: GeoIP (DB-IP Lite) + threat intel (FireHOL), rule R010 | ✅ done |
| 7 | Dashboard: SOC console with incidents, ATT&CK coverage, SOC metrics | ✅ done |
| 8 | Triage: assignment, notes, history (✅); notifications (⬜ next) | 🟡 partly |
| 9 | Demo + docs: one-command attack demo | ✅ done |
| + | Correlation: alerts grouped into multi-stage incidents | ✅ done |
| + | Security hardening: TLS, per-service accounts, analyst login, audit log | ✅ done |

---

## Stage 0 — Setup

### What this stage establishes

The host prerequisites that every later stage depends on: a working Docker Engine with
the Compose v2 plugin, a Git repo, and a kernel `vm.max_map_count` high enough for
OpenSearch to start.

### Why `vm.max_map_count` matters

OpenSearch uses memory-mapped files heavily for its Lucene indices. The Linux default
of 65530 maps per process is too low and OpenSearch refuses to boot, so it requires at
least `262144`. On this machine Pop!\_OS already ships a much higher value, so there is
nothing to change.

### Verified on this machine (Pop!\_OS 24.04 LTS)

| Check | Result |
|---|---|
| Docker Engine | `29.5.2`, installed from Docker's official apt repo (`docker-ce`) |
| Docker Compose | v2 plugin present, invoked as `docker compose` |
| Docker daemon | native `dockerd` on the host, `systemctl is-enabled docker` → enabled |
| Docker context | `default` → `unix:///var/run/docker.sock` |
| User in `docker` group | yes (no `sudo` needed for `docker`) |
| `docker run hello-world` | works |
| `vm.max_map_count` | `2147483642` — far above the required `262144` |
| persisted | yes, by `/etc/sysctl.d/10-pop-default-settings.conf` (a Pop!\_OS default) |
| Git | `2.43.0`, repo initialized on branch `main` |
| RAM | 15 GiB total — a 1 GiB OpenSearch heap is comfortable |
| `/var/log/auth.log` | **exists** — so Stage 2 can tail files, no need for the `systemd` input |

### ⚠️ Docker Desktop is installed — leave it closed

This machine has both the native Docker Engine and Docker Desktop (`docker-desktop`
4.74.0) installed. They are different daemons:

- **native engine** (context `default`) — containers share the host kernel, so a
  read-only bind mount of `/var/log` really is *the host's* `/var/log`.
- **Docker Desktop** (context `desktop-linux`) — runs its own Linux VM. A bind mount of
  `/var/log` would give you the **VM's** logs, which are empty of anything interesting.

Starting Docker Desktop switches your active context and would silently break log
collection from Stage 2 onward. Keep Docker Desktop closed. If log ingestion ever goes
mysteriously quiet, check this first:

```bash
docker context ls          # the '*' must be on 'default'
docker context use default # switch back if it is not
```

### Verify Stage 0 yourself

```bash
# 1. Docker Engine + Compose v2 are present
docker --version
docker compose version

# 2. The daemon responds and it is the native one on the host
docker context ls          # '*' should be on 'default'
docker info --format 'daemon={{.Name}} root={{.DockerRootDir}}'
                           # expect: daemon=pop-os root=/var/lib/docker

# 3. Containers actually run, without sudo
docker run --rm hello-world

# 4. The kernel setting OpenSearch needs (must be >= 262144)
sysctl vm.max_map_count

# 5. The repo exists
cd ~/Documents/mini-siem && git log --oneline && git status --short
```

All five should succeed with no `sudo` and no errors.

### Repo layout

The directory skeleton from the spec is in place; folders are filled in stage by stage.
Empty ones hold a `.gitkeep` placeholder because Git does not track empty directories.

```
mini-siem/
├── .env.example            # template for .env (gitignored); grows each stage
├── .gitignore
├── README.md               # this file — how to run and verify each stage
├── PROJECT_SPEC.md         # the full design and stage plan
├── fluent-bit/             # stage 2–3: log collection and parsing config
├── opensearch/
│   └── index-templates/    # stage 3: field mappings for logs-* and alerts
├── detector/
│   ├── rules/              # stage 5: one YAML file per detection rule
│   └── notifiers/          # stage 8: Telegram / SMTP senders
├── dashboard/
│   ├── app/                # stage 7: FastAPI backend
│   └── static/             # stage 7: HTML, CSS, JS, Chart.js
├── lab/
│   └── attacks/            # stage 4+: demo traffic scripts — own lab VM only
└── docs/                   # stage 9: write-up notes
```

### Secrets

Real values (Telegram bot token, SMTP password) live in `.env`, which is gitignored.
`.env.example` is the committed template. To start:

```bash
cp .env.example .env
```

### Heads-up for Stage 4

The root filesystem is at 84% used with ~29 GB free. An Ubuntu Server KVM guest wants
roughly 15–20 GB once installed and updated, so free up some space before Stage 4 or
give the VM a small disk.

---

## Stage 1 — Storage

### What this stage adds

| File | What it does |
|---|---|
| `docker-compose.yml` | Defines the stack. For now: `opensearch` (stores and searches events) and `opensearch-dashboards` (a web UI for poking at the data while developing). |
| `.env` | Your local copy of `.env.example`. Compose reads it automatically; `OPENSEARCH_JAVA_OPTS` sets the heap. |

Key choices in the compose file:

- **Pinned images**: `opensearchproject/opensearch:3.8.0` and `opensearch-dashboards:3.8.0`. The two versions must match.
- **`discovery.type=single-node`**: one node, so it does not go looking for a cluster.
- **Heap capped at 1 GiB** through `OPENSEARCH_JAVA_OPTS` in `.env`. The container uses about 1.7 GiB in total, because the JVM needs memory beyond the heap.
- **`bootstrap.memory_lock` + `memlock` ulimit**: keeps the heap out of swap, which would make it very slow.
- **Ports bound to `127.0.0.1` only**: other machines on your network cannot reach 9200 or 5601.
- **Security plugin**: disabled in the early stages to keep things simple; it is now **on** (TLS + logins). See [Security hardening](#security-hardening). Use `./scripts/oscurl` instead of plain `curl` for the commands in this README.
- **Named volume `opensearch-data`**: indices survive `docker compose down`. Only `docker compose down -v` deletes them.
- **Healthcheck**: Dashboards waits until OpenSearch reports at least `yellow` health before it starts.

### Run it

```bash
cd ~/Documents/mini-siem
cp -n .env.example .env     # first time only
docker compose up -d
docker compose ps           # opensearch should show "healthy"
```

Dashboards takes about 30–60 s after OpenSearch is healthy before it loads.

### Verify Stage 1 yourself

```bash
# 1. OpenSearch answers with cluster info (look for "number" : "3.8.0")
./scripts/oscurl /

# 2. Cluster health is green (or yellow), with one node
./scripts/oscurl '/_cat/health?v'

# 3. The heap cap took effect: expect 1073741824 (1 GiB)
./scripts/oscurl '/_nodes/jvm?filter_path=**.heap_max_in_bytes'

# 4. Both ports listen on 127.0.0.1 only, not 0.0.0.0
ss -ltn | grep -E ':(9200|5601)\b'
```

5. Open <http://localhost:5601> in a browser. The OpenSearch Dashboards home page should load with no login prompt.

### Stop / reset

```bash
docker compose stop         # pause; data kept
docker compose down         # remove containers; data kept in the volume
docker compose down -v      # remove containers AND all stored data
```

---

## Stage 2 — Ingestion

### What this stage adds

| File | What it does |
|---|---|
| `fluent-bit/fluent-bit.conf` | Fluent Bit's config: tail `/var/log/auth.log`, add `host.name`, send each line to OpenSearch. |
| `docker-compose.yml` | New `fluent-bit` service (`fluent/fluent-bit:5.1.3`). |
| `.env.example` / `.env` | New `LOG_HOST_NAME` (default `pop-os`), the value written into `host.name`. |

How it works:

- **Input `tail`** follows `/var/log/auth.log`, where SSH, sudo and `useradd`/`usermod`/`passwd` all log on Pop!\_OS. The host's `/var/log` is mounted **read-only** at `/host/var/log`; the container cannot change your logs.
- **Read positions** are saved in `tail.db` on the `fluent-bit-state` volume. A restart picks up where it left off instead of re-sending the whole file. On the very first run, `Read_from_Head On` sends the lines already in the file.
- **Filter `modify`** adds `host.name` to every record, so events from the lab VM (Stage 4) can be told apart.
- **Output `opensearch`** writes to one index per day, `logs-YYYY.MM.DD`, over plain HTTP. No credentials are needed while the security plugin is off.
- **No ports published.** Fluent Bit only talks out to OpenSearch on the internal Compose network. Its metrics endpoint (2020) stays inside Docker.

Each event is still a **raw line** at this stage:

```json
{
  "@timestamp": "2026-11-03T06:22:45.954Z",
  "host.name": "pop-os",
  "log.file.path": "/host/var/log/auth.log",
  "message": "2026-11-03T11:52:45.954528+05:30 pop-os pavanteja: mini-siem stage2 live test"
}
```

Two known gaps, both fixed in Stage 3:

- `@timestamp` is the time Fluent Bit **read** the line, not the time in the log line. The first run's backlog therefore all shares one timestamp.
- The daily index has health **yellow**. OpenSearch wants a replica copy, and there is no second node to hold one. The Stage 3 index template sets replicas to 0, which turns it green.

A note on classic `.conf` syntax: a `#` comment must sit on its own line. Text after a value on the same line becomes part of the value.

### Run it

```bash
docker compose up -d
docker compose ps            # fluent-bit should be "running"
docker logs fluent-bit       # look for: inotify_fs_add(): ... name=/host/var/log/auth.log
```

### Verify Stage 2 yourself

```bash
# 1. A daily logs index exists and has documents
./scripts/oscurl '/_cat/indices/logs-*?v'

# 2. Write a test line to the auth log (no sudo needed)...
logger -p auth.info "mini-siem test $(date +%s)"

# 3. ...and a few seconds later find it in OpenSearch
sleep 5
./scripts/oscurl '/logs-*/_search?q=message:mini-siem&size=1&pretty'
```

4. In Dashboards, open <http://localhost:5601> → **Discover**. The `logs-*` index pattern
   was already created (time field `@timestamp`). Pick "Last 1 hour" to see the raw lines. If
   the pattern is ever missing, create it under **Dashboards Management → Index patterns**.

Real activity shows up too. For example, `sudo true` produces `sudo` and `pam_unix` lines within seconds.

If nothing arrives, first check that `docker context ls` shows `default` (see the Docker Desktop warning in Stage 0).

---

## Stage 3 — Parsing

### What this stage adds

| File | What it does |
|---|---|
| `fluent-bit/parsers.conf` | A regex parser that splits the syslog envelope (time, host, program, pid, message). The time **in the line** becomes the event's `@timestamp`. |
| `fluent-bit/normalize.lua` | A Lua filter that reads the message and adds the normalized fields (`event.action`, `event.outcome`, `user.name`, `source.ip`, …). Commented, one function per log source. |
| `fluent-bit/filters.conf` | The filter chain (parser → Lua → host.name fallback), shared by the live config and the test. |
| `fluent-bit/fluent-bit.conf` | Now loads the parsers, includes `filters.conf`, and also tails `/var/log/ufw.log` (absent on this host; used on the VM). |
| `fluent-bit/test/` | `sample-auth.log` (24 sample lines) + `test.conf` + `run.sh`: an offline check of the parsing, with no OpenSearch needed. |
| `opensearch/index-templates/logs.json` | Index template for `logs-*`: field types (`source.ip` is a real `ip` type, ports are `integer`, strings are `keyword`) and **0 replicas**, so the single node is green. |
| `opensearch/init.sh` + `opensearch-init` service | A one-shot container that loads every template on `docker compose up`, before Fluent Bit starts writing. |

### How a line becomes an event

```
2026-11-03T10:00:01.000001+05:30 lab-vm sshd[2001]: Failed password for root from 192.168.122.1 port 51234 ssh2
```
1. **Parser** (`parsers.conf`): time → `@timestamp` `2026-11-03T04:30:01Z` (UTC), `lab-vm`, `sshd`, `2001`, rest of the message.
2. **Lua** (`normalize.lua`): picks the `sshd` handler, matches `Failed … for … from … port …`.
3. Result, stored in OpenSearch (the raw line stays in `message`):

```json
{ "@timestamp": "2026-11-03T04:30:01.000Z", "host.name": "lab-vm",
  "event.source": "sshd", "event.category": "authentication",
  "event.action": "ssh_login", "event.outcome": "failure",
  "user.name": "root", "source.ip": "192.168.122.1", "source.port": 51234,
  "process.name": "sshd", "process.pid": 2001 }
```

### What gets recognised

| Source | Example message | `event.action` | `event.outcome` |
|---|---|---|---|
| sshd | `Failed password for root from IP port N ssh2` | `ssh_login` | failure |
| sshd | `Failed password for invalid user admin from …` | `ssh_login` (+ `event.reason: invalid_user`) | failure |
| sshd | `Invalid user admin from IP port N` | `ssh_invalid_user` (separate, so failures aren't double-counted) | failure |
| sshd | `Accepted password\|publickey for bob from …` | `ssh_login` (+ `event.reason`: method) | success |
| sudo | `bob : TTY=… ; USER=root ; COMMAND=…` | `sudo_command` (+ `user.effective.name`, `process.command_line`) | success |
| sudo | `bob : 3 incorrect password attempts ; … COMMAND=…` | `sudo_command` (+ `event.reason`) | failure |
| sudo | `pam_unix(sudo:auth): authentication failure; … user=bob` | `sudo_auth` | failure |
| useradd | `new user: name=eve, …` / `new group: name=eve, …` | `user_created` / `group_created` | success |
| usermod / gpasswd | `add 'eve' to group 'sudo'` / `user eve added by root to group sudo` | `user_group_added` (+ `group.name`) | success |
| userdel | `delete user 'eve'` | `user_deleted` | success |
| passwd | `password changed for eve` | `password_changed` | success |
| kernel (UFW) | `[UFW BLOCK] … SRC= DST= PROTO= SPT= DPT=` | `firewall_block` (+ dest IP/port, `network.transport`) | — |

Anything else (systemd-logind, polkitd, cron, …) is still stored with `@timestamp`, `host.name`,
`process.name` and `event.source`. It just has no `event.action`.

Details worth knowing:

- **`message repeated N times: [ … ]`**: rsyslog collapses identical lines (`$RepeatedMsgReduction on`). The Lua script unwraps it and stores `event.repeat_count: N`, so the detector in Stage 5 can count it as N failures.
- **Log injection**: in sshd lines the user name is attacker-controlled. A user called `x from 6.6.6.6 port 1` would fake a second "from … port". The patterns take the **last** `from IP port N`, which is the one sshd appends. The sample file includes this case.
- **OpenSSH 9.8+** logs as `sshd-session`, and that's normalised to `event.source: sshd` too. The lab VM in Stage 4 may run a newer OpenSSH than Ubuntu 24.04's.
- **Templates only apply to new indices.** After changing `logs.json`, today's index keeps its old mapping until tomorrow's index is created. In dev, the quick way is a reset (below).

### Run it

```bash
docker compose up -d
docker logs opensearch-init      # expect: PUT _index_template/logs ... {"acknowledged":true}
```

### Verify Stage 3 yourself

```bash
# 1. Offline: the parser handles every sample line (one JSON object per line)
./fluent-bit/test/run.sh

# 2. Index is green now (0 replicas) and the template is loaded
./scripts/oscurl '/_cat/indices/logs-*?v'
./scripts/oscurl '/_index_template/logs' | head -c 200; echo

# 3. Make a real failed sudo and a fake sshd failure (192.0.2.x is a reserved test range)
sudo -n true
logger -p auth.info -t sshd "Failed password for root from 192.0.2.10 port 4444 ssh2"
sleep 5

# 4. Filter by source.ip (an ip field, so CIDR ranges work too)
./scripts/oscurl '/logs-*/_search?pretty' -H 'Content-Type: application/json' \
  -d '{"query":{"term":{"source.ip":"192.0.2.0/24"}},"_source":{"excludes":["message"]}}'

# 5. Filter by user.name + event.outcome
./scripts/oscurl '/logs-*/_search?pretty' -H 'Content-Type: application/json' \
  -d '{"query":{"bool":{"filter":[{"term":{"user.name":"pavanteja"}},{"term":{"event.outcome":"failure"}}]}}}'
```

6. In Dashboards → **Discover** (pattern `logs-*`, "Today"), type these in the search bar:
   - `source.ip: 192.0.2.10`
   - `user.name: pavanteja and event.outcome: failure`
   - `event.source: sudo`

   Click a field name in the left sidebar to see its top values.

### Reset after changing the template or parser (dev only)

This deletes the stored events and re-reads the log files from the beginning:

```bash
docker compose stop fluent-bit && docker compose rm -f fluent-bit
./scripts/oscurl -X DELETE '/logs-*'
docker volume rm mini-siem_fluent-bit-state     # forget read positions
docker compose up -d
```

### Heads-up: the clock was 5h30m fast at boot

The first few lines of today's `auth.log` are stamped `16:06 IST`, even though the machine booted at
about `10:36 IST`. The journal agrees: this boot "started" at 16:05. NTP fixed the clock a moment later.
An offset of exactly +5:30 is the classic sign of **dual-booting with Windows**, which keeps the
hardware clock in local time while Linux expects UTC. The SIEM faithfully stores what the log says, so
those events appear in the future. If it keeps happening, the usual fix is on the Windows side
(registry `RealTimeIsUniversal=1`). The alternative is `timedatectl set-local-rtc 1` on Linux, which
systemd discourages. Neither is applied here.

---

## Stage 4 — Lab

A disposable **Ubuntu Server 24.04 VM on KVM/libvirt** as the attack target. Full
steps, troubleshooting and teardown: [lab/vm-setup.md](lab/vm-setup.md).

### What this stage adds

| File | What it does |
|---|---|
| `lab/create-vm.sh` | Builds and boots the VM (fixed IP `192.168.122.15`), applies cloud-init, waits for it to finish. Re-runnable. |
| `lab/destroy-vm.sh` / `lab/ssh.sh` | Tear down / log in. |
| `lab/vm/user-data.yaml` | cloud-init: users (`labadmin`, `alice`, root), UFW with high-rate block logging, Fluent Bit forwarding. |
| `lab/vm/fluent-bit.conf` | VM-side Fluent Bit: tails `auth.log` + `ufw.log`, **forwards** raw lines to the host on `24224`. |
| `lab/attacks/wordlist.txt` | 30 common passwords for the Hydra demo (last one is alice's). |
| `docker-compose.yml` / `fluent-bit/fluent-bit.conf` | Host Fluent Bit gains a `forward` **input**; port `24224` is published **only** on `192.168.122.1`. |

### Quick start

```bash
# one time: install KVM/libvirt + attack tools, then log out/in — see vm-setup.md step 1
./lab/create-vm.sh                 # ~2–5 min on first boot
./lab/ssh.sh 'hostname'            # -> lab-vm
```

### Verify Stage 4 yourself

```bash
# Both hosts now report into OpenSearch
./scripts/oscurl '/logs-*/_search' -H 'Content-Type: application/json' \
  -d '{"size":0,"aggs":{"h":{"terms":{"field":"host.name"}}}}' | python3 -m json.tool

# Run the attacks (host -> VM only)
nmap -Pn -T4 192.168.122.15
hydra -l alice -P lab/attacks/wordlist.txt -t 4 -I ssh://192.168.122.15

# Confirm parsed attack events (firewall_block across many ports; ssh_login failures)
./scripts/oscurl '/logs-*/_search' -H 'Content-Type: application/json' \
  -d '{"size":0,"query":{"term":{"host.name":"lab-vm"}},
       "aggs":{"a":{"terms":{"field":"event.action","size":20}}}}' | python3 -m json.tool
```

In Dashboards (Discover, **Today**): `host.name: lab-vm`, `event.action: firewall_block`,
`user.name: alice and event.outcome: failure`.

> **Attack tools point only at the lab VM.** Never scan or brute-force machines you don't own.

---

## Stage 5 — Detection

A Python service that polls OpenSearch every 30s, evaluates the rules in
`detector/rules/*.yml`, and writes deduplicated alerts to the `alerts` index.

### What this stage adds

| File | What it does |
|---|---|
| `detector/main.py` | Loads + validates rules, runs the poll loop, logs each alert. |
| `detector/engine.py` | The three rule engines and the alert upsert (dedup logic). |
| `detector/osclient.py` | Minimal OpenSearch client over `requests` (no credentials; dev stack). |
| `detector/rules/R001–R007.yml` | One file per rule — edit and `docker compose restart detector`. |
| `detector/Dockerfile` + `requirements.txt` | Build the service (`requests`, `PyYAML`). |
| `opensearch/index-templates/alerts.json` | Mapping for the `alerts` index (loaded by `opensearch-init`). |
| `docker-compose.yml` | New `detector` service. |

### Rule engines

| Engine | Logic | Rules |
|---|---|---|
| `threshold` | Count (or distinct-value **cardinality**) per group over a time window, alert at ≥ N | R001, R003 |
| `sequence` | A first pattern reaching a threshold, then a second pattern from the same group within the window | R002 |
| `match` | Any event matching a filter, one alert per entity; optional **off-hours** restriction | R004, R005, R006, R007 |

Each rule is plain YAML, for example R001:

```yaml
id: R001
name: SSH brute force
severity: high
type: threshold
window: 2m            # look back 2 minutes
threshold: 10         # alert at 10+
dedup: 10m            # one alert per source IP per 10 minutes
filter:
  event.action: ssh_login
  event.outcome: failure
group_by: source.ip
```

### Deduplication, status, and counts

Alerts are **upserted** with a deterministic id = `rule + group + time-bucket`,
where the bucket is `dedup` long. Within a dedup window, repeated detections
**refresh** the same alert (its `event_count` and `last_seen` grow); a new window
starts a fresh alert. The upsert is scripted so it **preserves** `first_seen` and
`status` — so acknowledging or closing an alert in the UI (Stage 8) survives the
next detector cycle.

Alert fields: `@timestamp`, `rule.id`, `rule.name`, `severity`, `status`
(`new`/`acknowledged`/`closed`), `description`, `event_count`, `first_seen`,
`last_seen`, and whichever of `source.ip`, `user.name`, `group.name`, `host.name`
apply.

### Run it

```bash
docker compose up -d --build detector
docker logs -f detector          # watch rules load and alerts fire
```

### Verify Stage 5 yourself

```bash
# 1. Generate attacks (same as Stage 4) against the lab VM
nmap -Pn -T4 192.168.122.15
hydra -l alice -P lab/attacks/wordlist.txt -t 4 -I ssh://192.168.122.15
./lab/ssh.sh root 'true'                                    # R006
./lab/ssh.sh labadmin 'sudo useradd -m carol; sudo usermod -aG sudo carol'   # R004 + R005

# 2. Within ~30s, alerts appear. List them:
./scripts/oscurl '/alerts/_search?pretty' -H 'Content-Type: application/json' \
  -d '{"size":20,"_source":["rule.id","rule.name","severity","status","event_count","description"]}'
```

Expected: R001 (brute force), R002 (brute force → success, critical), R003 (port
scan), R004 (new user `carol`), R005 (`carol` → sudo), R006 (root login). **R007**
(off-hours) only fires for logins outside `09:00–18:00 Asia/Kolkata` — change the
hours in `detector/rules/R007-off-hours-login.yml` to test it now.

In Dashboards, create an index pattern `alerts` (no time field needed, or use
`@timestamp`) under **Dashboards Management → Index patterns** to browse alerts in
Discover. The full alert UI is Stage 7.

### Tuning

`DETECTOR_POLL_INTERVAL` and `DETECTOR_LOG_LEVEL` in `.env`. Per-rule `window`,
`threshold` and `dedup` live in each YAML file; set `enabled: false` to turn one off.

---

## Stage 7 — Dashboard

A custom web dashboard at **<http://localhost:8080>**: a FastAPI backend that
queries OpenSearch, serving a static Chart.js frontend (no build step).

### What this stage adds

| File | What it does |
|---|---|
| `dashboard/app/main.py` | FastAPI app: the `/api/*` endpoints + serves the frontend. |
| `dashboard/app/queries.py` | All OpenSearch query builders (overview, events, alerts, detail). |
| `dashboard/app/osclient.py` | Minimal OpenSearch client (search / get / update). |
| `dashboard/static/` | `index.html`, `styles.css`, `app.js`, and a vendored `chart.umd.min.js` (works offline). |
| `dashboard/Dockerfile` + `requirements.txt` | FastAPI + uvicorn + requests. |
| `docker-compose.yml` | New `dashboard` service on `127.0.0.1:8080`. |

### Panels (all "must have" items from the spec)

- Stat cards: total events, failed vs successful logins, open alerts.
- **Event volume over time** (stacked bars, failure/success/other), range **15m / 1h / 24h / 7d**.
- **Open alerts by severity** (doughnut).
- **Top source IPs** and **top users**.
- **Recent alerts** list (filter by status/severity), click → **detail drawer** with the alert's
  related raw events and **Acknowledge / Close / Reopen** buttons.
- **Searchable events table** (host, source IP, user, action, outcome, message text; paged).
- **Auto-refresh** every 15s (toggle + countdown), manual refresh, and a **dark/light** toggle.

### API

| Endpoint | Purpose |
|---|---|
| `GET /api/overview?range=` | cards, volume series, severity counts, top IPs/users |
| `GET /api/events?range=&host=&source_ip=&user=&action=&outcome=&q=&from=&size=` | events table |
| `GET /api/alerts?status=&severity=&size=` | alerts list (`status=open` = new+acknowledged) |
| `GET /api/alerts/{id}` | one alert + related events |
| `POST /api/alerts/{id}/status?status=` | set `new`/`acknowledged`/`closed` |
| `GET /api/filters` | distinct hosts/actions for the table dropdowns |

### Run it

```bash
docker compose up -d --build dashboard
```
Open <http://localhost:8080>. (Bound to localhost only.)

### Verify Stage 7 yourself

```bash
# the API needs a signed-in session (cookie), like the browser
pw=$(grep ^ANALYST_PASSWORD= .env | cut -d= -f2-)
curl -s -c /tmp/siem.jar -H 'Content-Type: application/json' \
     -d "{\"username\":\"analyst\",\"password\":\"$pw\"}" localhost:8080/api/login
curl -s -b /tmp/siem.jar 'http://localhost:8080/api/overview?range=24h' | python3 -m json.tool | head -20
```
Then in the browser: generate an attack (`hydra ... ssh://192.168.122.15`), watch the
volume chart spike and a new alert appear within ~15s, click it, and **Acknowledge** it —
the status sticks even after the next detector cycle.

---

## Stage 6 — Enrichment

The detector enriches every alert's `source.ip` before writing it:

| Data | Source | Refresh | Alert fields |
|---|---|---|---|
| Country | DB-IP "IP to Country Lite" (free, CC BY 4.0) | monthly | `source.geo.country_name`, `country_iso_code` |
| Threat intel | FireHOL level1 + `detector/intel/local-blocklist.txt` | daily | `threat.intel.matched`, `threat.intel.source` |

Both are downloaded on first start into the `intel-data` volume ([detector/intel.py](detector/intel.py))
and the detector keeps working offline with the cached copies. FireHOL also lists
private/bogon ranges; those are ignored so lab traffic is not flagged by accident.
Private addresses show as "Private network".

Rule **R010** (`{intel: blocklist}` filter) alerts on any event from a listed IP. For the
demo, the local list flags the lab attacker `192.168.122.1`; remove that line outside the lab.

## Correlation — incidents

After each cycle [detector/correlate.py](detector/correlate.py) groups alerts from the last
24 h into **incidents**:

- Two alerts are linked when they share a **source IP** or **user** (or the same **host**
  when one has no IP, e.g. a newly created account), and happened within **1 hour** of each other.
- Linked alerts chain together (union-find); a group spanning **2+ rules** becomes an incident
  in the `incidents` index, with the ATT&CK **kill chain** in the order it happened.
- Severity is the highest alert severity, raised to **critical** at 3+ tactics.
- New alerts join the existing incident; a **closed** incident that gains alerts is reopened.
  Two incidents that turn out to be one attack are merged.

## MITRE ATT&CK

Every rule declares its techniques (`mitre:` in the YAML). Alerts carry
`threat.technique.id/name` and `threat.tactic.name`; the console's **ATT&CK** view shows
coverage across all 14 tactics with alert counts per technique.

## Analyst workflow + SOC metrics

In the console, alerts and incidents both support **Acknowledge / Close / Reopen**,
**Assign to me**, and **notes**; every action is recorded in a **history** with who did
it and when. The Overview shows:

| Metric | Meaning |
|---|---|
| MTTD | mean time from the first malicious event to the alert |
| MTTA | mean time from alert to acknowledged |
| MTTR | mean time from alert to closed |
| Untouched > 1h | `new` alerts nobody has looked at for over an hour |

A closed alert whose attacker comes back raises a **new** alert instead of being silently
folded into the closed one.

## Security hardening

| Control | How |
|---|---|
| Encryption in transit | OpenSearch REST and transport over TLS with a private CA ([scripts/setup-security.sh](scripts/setup-security.sh)); every client verifies the certificate |
| Authentication | OpenSearch security plugin on; no anonymous access; demo certs/users disabled |
| Least privilege | One account per service ([opensearch/security/roles.yml](opensearch/security/roles.yml)): `fluentbit` can only write `logs-*`, `detector` reads logs and writes alerts/incidents, `dashboard` reads logs and updates triage fields, `monitor` only checks health |
| Analyst sign-in | SOC console requires login (OpenSearch account with the `soc_analyst` role); signed HttpOnly SameSite=Strict session cookie, 8 h lifetime |
| Brute-force protection | 5 failed console logins per user or IP → 5-minute lockout |
| Browser hardening | Content-Security-Policy (no inline scripts), `X-Frame-Options: DENY`, `nosniff`, no referrer |
| Audit log | Failed logins, privilege denials and security changes go to `security-auditlog-*` |
| Secrets | Random per-account passwords in `.env` (mode 600, gitignored); keys in `opensearch/certs/` (gitignored) |
| Network | All ports bound to `127.0.0.1`; Fluent Bit's forward port only on the libvirt bridge |

Change a password or role: edit `.env` / `opensearch/security/*.yml`, then
`./scripts/setup-security.sh && ./scripts/setup-security.sh --apply`.

Known gap: the lab VM → host Fluent Bit `forward` link is not encrypted (it stays on the
private libvirt bridge).

## Stage 9 — One-command demo

```bash
./lab/attacks/demo.sh            # ~2 minutes
```

[lab/attacks/demo.sh](lab/attacks/demo.sh) runs a full kill chain against the lab VM:
web path scanning (R008, R010) → port scan (R003) → SSH brute force (R001) that succeeds
(R002) → root login (R006) → ClickFix `curl | bash` (R009) → backdoor account (R004)
added to sudo (R005), plus R007 outside business hours. It then prints the alerts and
the correlated incident. The demo user is removed afterwards (`--no-cleanup` keeps it).

## License

[MIT](LICENSE). Provided as-is, for learning; see the safety note at the top.
