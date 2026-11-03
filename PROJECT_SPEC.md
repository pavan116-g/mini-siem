# Mini SIEM: project spec

## Goal

Build a small, working Security Information and Event Management (SIEM) system for a college/personal project. It collects Linux logs, stores and searches them, runs my own detection rules, raises alerts, and shows everything on a custom web dashboard. It must be demoable live: run an attack against a lab VM, watch the alert appear.

This is a learning project, not production. Prefer clarity and simplicity over scale.

## Hard constraints

- Everything free and open source. No paid tiers, no trial licenses, no cloud services.
- Developed and run on **Pop!_OS (Ubuntu-based)**.
- All services run with **Docker Compose** (Compose v2, `docker compose`).
- **Linux only for now.** Windows log sources are out of scope (may come later).
- Backend language: **Python 3**.
- Everything binds to **localhost / the local VM network only**. Nothing exposed to the internet.
- Laptop resources are limited: cap OpenSearch heap via `OPENSEARCH_JAVA_OPTS` (start with `-Xms1g -Xmx1g`, configurable in `.env`).

## Architecture

```
Log sources (Pop!_OS host + Ubuntu Server VM)
      │
      ▼
Fluent Bit  ──►  OpenSearch  ◄──  Detection engine (Python)
(collect +       (store +          reads events, writes alerts
 parse)           search)
                    ▲
                    │
             Dashboard API (FastAPI)  ──►  Browser dashboard
```

| Component | Tool | Runs as |
|---|---|---|
| Log shipping and parsing | Fluent Bit | Docker container on host; native install on VM |
| Storage and search | OpenSearch (single node) | Docker container |
| Debug UI | OpenSearch Dashboards | Docker container (dev use only) |
| Detection | Custom Python service | Docker container |
| Dashboard backend | FastAPI | Docker container |
| Dashboard frontend | Static HTML/CSS/JS + Chart.js, served by FastAPI | (same container) |
| Notifications | Telegram bot or email (SMTP) | From detection service |
| Lab target | Ubuntu Server VM on KVM (virt-manager) | VM |

Local-dev notes:
- OpenSearch security plugin may be disabled for local dev (`DISABLE_SECURITY_PLUGIN=true`) since ports bind to `127.0.0.1` only. Document this clearly as a dev-only choice.
- Fluent Bit on the host reads host logs via read-only mounts (`/var/log` and/or the systemd journal). Check whether `/var/log/auth.log` exists on this Pop!_OS install; if not, use the `systemd` input.
- Fluent Bit on the VM forwards to the host's Fluent Bit using the `forward` protocol.
- Pin specific image versions in `docker-compose.yml` (no `latest`).

## Repo layout (target)

```
mini-siem/
├── docker-compose.yml
├── .env.example
├── README.md
├── PROJECT_SPEC.md
├── fluent-bit/
│   ├── fluent-bit.conf
│   └── parsers.conf
├── opensearch/
│   └── index-templates/        # mappings for logs-* and alerts
├── detector/
│   ├── Dockerfile
│   ├── main.py
│   ├── rules/                  # one YAML file per rule (Sigma-style)
│   └── notifiers/
├── dashboard/
│   ├── Dockerfile
│   ├── app/                    # FastAPI
│   └── static/                 # HTML, CSS, JS
├── lab/
│   ├── vm-setup.md
│   └── attacks/                # scripts to generate demo traffic (own lab only)
└── docs/
    └── report-notes.md
```

## Data model

### Indices
- `logs-YYYY.MM.DD`: normalized events (daily index)
- `alerts`: alerts written by the detector

### Normalized event fields (loosely ECS-style)

| Field | Example |
|---|---|
| `@timestamp` | `2026-11-03T10:15:02Z` |
| `host.name` | `pop-os`, `lab-vm` |
| `event.source` | `sshd`, `sudo`, `ufw`, `nginx` |
| `event.category` | `authentication`, `network`, `process`, `web` |
| `event.action` | `ssh_login`, `sudo_command`, `firewall_block`, `user_created` |
| `event.outcome` | `success`, `failure` |
| `user.name` | `root` |
| `source.ip` | `192.168.122.15` |
| `source.port` | `51234` |
| `destination.port` | `22` |
| `source.geo.country` | (stage 6, optional) |
| `threat.matched` | `true/false` (stage 6, optional) |
| `message` | original raw log line |

### Alert fields
`@timestamp`, `rule.id`, `rule.name`, `severity` (low/medium/high/critical), `host.name`, `source.ip`, `user.name`, `description`, `event_count`, `first_seen`, `last_seen`, `status` (new/acknowledged/closed).

## Log sources (Linux)

- SSH auth events (success/failure, invalid user)
- sudo usage
- User/group changes (`useradd`, `usermod`, `passwd`)
- UFW firewall logs (for port scan detection)
- Optional: nginx access log on the VM (web attack demo)

## Detection rules (minimum set)

Each rule lives in `detector/rules/*.yml` with: id, name, description, severity, query/condition, time window, threshold, and dedup period.

| ID | Rule | Logic (rough) | Severity |
|---|---|---|---|
| R001 | SSH brute force | ≥10 failed SSH logins from one IP in 2 min | high |
| R002 | Brute force then success | R001 condition followed by a success from the same IP within 10 min | critical |
| R003 | Port scan | ≥20 distinct destination ports blocked from one IP in 1 min (UFW) | medium |
| R004 | New user created | any `user_created` event | medium |
| R005 | User added to sudo group | sudo/admin group change | high |
| R006 | Root login via SSH | successful SSH login as `root` | high |
| R007 | Off-hours login | successful login outside configurable hours | low |
| R008 | Known-bad IP (stage 6) | `source.ip` in threat-intel blocklist | high |

The detector runs every 30s (configurable), avoids duplicate alerts for the same rule + source within the dedup period, and logs what it did.

## Dashboard (must have)

- Event volume over time (line chart, selectable range: 15m / 1h / 24h / 7d)
- Failed vs successful logins
- Top source IPs
- Top targeted users
- Alerts by severity (counts) and recent alerts list
- Searchable, filterable event table (by host, source IP, user, action, outcome, time range)
- Alert detail view with related events and a button to acknowledge/close
- Auto-refresh every 10–30s

Nice to have: world map of source countries, dark mode.

## Stages

Work **one stage at a time**. Each stage ends with a short verification step I can run myself.

| # | Stage | Done when |
|---|---|---|
| 0 | Setup: Docker + Compose from Docker's official repo, Git repo, `vm.max_map_count=262144` persisted | `docker run hello-world` works; repo initialized |
| 1 | Storage: OpenSearch + OpenSearch Dashboards in Compose, memory capped, localhost-only | `curl localhost:9200` returns cluster info; Dashboards opens at `localhost:5601` |
| 2 | Ingestion: Fluent Bit container shipping host logs | Raw host log lines visible in OpenSearch |
| 3 | Parsing: parsers + index template mapping the fields above | Can filter events by `source.ip`, `user.name`, `event.outcome` in Dashboards |
| 4 | Lab: KVM Ubuntu Server VM with SSH, UFW logging, Fluent Bit forwarding to host | Nmap/Hydra from host against the VM creates parsed events |
| 5 | Detection: Python detector with rules R001–R007 writing to `alerts` | Brute-force and port-scan attempts create alerts automatically |
| 6 | Enrichment (optional): GeoIP (DB-IP Lite) + free IP blocklist, rule R008 | Events show country; blocklisted IPs flagged |
| 7 | Dashboard: FastAPI API + static frontend | All "must have" panels work against live data |
| 8 | Notifications + triage: Telegram/email for high+ alerts, acknowledge/close in UI | A brute-force attempt sends a notification; alert status changes persist |
| 9 | Demo + docs: one-command attack demo script, README, architecture notes | Fresh clone + `docker compose up` + demo script shows the full flow |

## Working rules for the assistant

- Explain what each new file/config does in a sentence or two; I'm learning.
- Before running anything with `sudo` or changing system settings, tell me what it does.
- Keep secrets (Telegram token, SMTP password) in `.env`, never committed; provide `.env.example`.
- Attack tools (Nmap, Hydra) are only ever pointed at my own lab VM.
- Keep it simple: no Kubernetes, no message queues, no extra databases unless a stage clearly needs it.
- After each stage, update `README.md` with how to run and verify it.
