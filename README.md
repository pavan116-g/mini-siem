# Mini SIEM

A small, self-contained SIEM for learning: it collects Linux logs, stores and searches
them in OpenSearch, runs custom detection rules in Python, raises alerts, and shows
everything on a FastAPI + Chart.js dashboard.

Everything is free and open source, runs locally under Docker Compose, and binds to
localhost only. See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the full design and the
stage plan.

> **Not production software.** The local-dev setup deliberately turns off the
> OpenSearch security plugin (see Stage 1 when it lands). That is safe only because
> nothing binds to a public interface.

## Progress

| # | Stage | Status |
|---|---|---|
| 0 | Setup: Docker + Compose, Git repo, `vm.max_map_count` | ✅ done |
| 1 | Storage: OpenSearch + Dashboards in Compose | ⬜ next |
| 2 | Ingestion: Fluent Bit shipping host logs | ⬜ |
| 3 | Parsing: parsers + index template | ⬜ |
| 4 | Lab: KVM Ubuntu Server VM, UFW logging, forwarding | ⬜ |
| 5 | Detection: Python detector, rules R001–R007 | ⬜ |
| 6 | Enrichment (optional): GeoIP + IP blocklist, R008 | ⬜ |
| 7 | Dashboard: FastAPI API + static frontend | ⬜ |
| 8 | Notifications + triage | ⬜ |
| 9 | Demo + docs | ⬜ |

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
