<div align="center">

<img src="frontend/public/logo.svg" alt="LanLens Logo" width="80" height="80" />

# LanLens

> **LanLens — more than just a port scanner.**

### Self-hosted network inventory & documentation — from discovery to deep insight

[![Version](https://img.shields.io/badge/version-1.8.1-6366f1)](https://github.com/AlexRosbach/LanLens)
[![License: MIT](https://img.shields.io/badge/license-MIT-22c55e)](LICENSE)
[![Docker Hub](https://img.shields.io/docker/pulls/alexrosbach/lanlens?color=0ea5e9)](https://hub.docker.com/r/alexrosbach/lanlens)
[![Follow on X](https://img.shields.io/badge/X-@itneedtoknow-000000)](https://x.com/itneedtoknow)

LanLens turns a Docker host into a local network scanner that discovers MAC/IP devices, builds a device inventory, and gives operators in home lab, small IT, and enterprise environments a clean web UI for documentation, security awareness, deep inventory, and CMDB/i-doit export workflows.

[Wiki](https://github.com/AlexRosbach/LanLens/wiki) · [Changelog](CHANGELOG.md) · [Docker Hub](https://hub.docker.com/r/alexrosbach/lanlens) · [Website](https://lanlens.org/) · [Legal Notice](https://lanlens.org/privacy.html)

</div>

---

## LanLens at a Glance

### Know what is on your network

- Discover devices with MAC/IP identity, vendor hints, online state and detected services.
- Turn discoveries into a maintained inventory with owners, locations, documentation, history and manual connection links.
- Run focused or network-wide port scans with live progress and automatic Connect links.

### Get the context that matters

- Deep Scan reveals hardware, operating system, running services and installed software with versions.
- See the patch history of Linux (apt/rpm) and Windows (Windows Update) devices, including the last patch, failed updates and pending reboots, browse patches across all devices, and transfer it to the i-doit logbook or to custom category fields.
- Use the Applications inventory to filter software across devices and drill into versioned installations. Show whether applications exist in the i-doit catalog, separately from successful device synchronization, and use that catalog status in filters and Custom Dashboards.
- Optional Windows and Linux Agents report inventory over outbound HTTPS, including systems outside the LAN — no inbound WinRM or SSH required. Use a single-use token per endpoint or a reusable token for fleet rollout. **Device → Data sources → Disable agent** revokes one registration while preserving inventory and the rest of the fleet. Revoking a reusable token only blocks new enrollments; a revoked device needs a new installation token to re-enroll. Install only from a trusted LanLens server, since the installer runs with administrator/root privileges.
- Manage an installed agent from its Windows tray or Linux CLI: change the target server, choose local or central scheduling, synchronize immediately and inspect logs. Request verified agent updates directly from the device's Deep Scan panel in LanLens.
- Optionally reconcile vCenter or standalone ESXi inventory with existing devices, inspect guest hardware, and map custom attributes and vCenter tag categories without guest credentials.
- Keep an eye on certificates of servers and TLS ports, and export a cryptographic inventory as CycloneDX CBOM: [certificates guide](docs/certificates.md).
- Optionally estimate the [type of unknown devices](docs/device-type-estimate.md), analyze [NetFlow, IPFIX and sFlow](docs/traffic-analysis.md), or let a [language model](docs/ai-analysis.md) look at changes.
- Visualize topology, scan changes and relevant network-security signals when expert modules are enabled.
- Build opt-in custom dashboards from saved, reusable device filters for focused operational views.
- Generate named, revocable API tokens in Settings for inventory queries and n8n. Enable external access under Features and grant scan-start permission separately; see the [REST API guide](docs/rest-api.md) and [importable n8n examples](docs/n8n-examples.md).

### Integrate without exposing inventory

- The included MCP companion gives Claude Desktop, Claude Code, Codex, ChatGPT and compatible clients safe, read-only access to LanLens inventory.
- Choose local stdio or authenticated Streamable HTTP; write access is disabled by default and limited to explicit metadata updates.

### Keep inventory useful beyond LanLens

- Export and synchronize reviewed device, OS, drive and software data with CMDB/i-doit over HTTPS. Certificate verification is on by default; an explicit i-doit-only exception exists for isolated installations with self-signed certificates.
- Use local-first self-hosting with no cloud account and no product telemetry pipeline.

<p align="center"><strong>From the first discovery to a useful, connected inventory.</strong></p>

> [!IMPORTANT]
> Use LanLens only in networks you own or where you have explicit permission to scan and monitor devices. Network discovery and port scanning can be misused against third-party systems.

The optional OS-family estimate is heuristic metadata, not authoritative fingerprinting. It does not use credentials and never overwrites manually documented or Deep-Scan-derived OS information.

---

## Support

LanLens is free and open source. If it helps you or saves you time, you can support ongoing development voluntarily. Support does not buy support priority, features, or access.

<a href="https://www.buymeacoffee.com/alexrosbaci" target="_blank"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-blue.png" alt="Buy Me a Coffee" height="42"></a>

Legal notice and project contact information are maintained on [lanlens.org/privacy.html](https://lanlens.org/privacy.html).

---

## Star History

<a href="https://www.star-history.com/?repos=AlexRosbach%2FLanLens&type=date&legend=top-left">
 <picture>
 <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=AlexRosbach/LanLens&type=date&theme=dark&legend=top-left" />
 <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=AlexRosbach/LanLens&type=date&legend=top-left" />
 <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=AlexRosbach/LanLens&type=date&legend=top-left" />
 </picture>
</a>

---

## Product Screenshots

The screenshots below use sanitized demo data with documentation IP ranges and example names.

| Dashboard | Device detail |
|---|---|
| ![LanLens dashboard](docs/screenshots/lanlens-dashboard.png) | ![LanLens device detail](docs/screenshots/lanlens-device-detail.png) |

| Segments | DHCP security awareness |
|---|---|
| ![LanLens segments](docs/screenshots/lanlens-segments.png) | ![LanLens DHCP security awareness monitor](docs/screenshots/lanlens-v1.5.6-dhcp-security.png) |

| LLDP/CDP class hints | SNMP targets |
|---|---|
| ![LanLens passive LLDP device class hint](docs/screenshots/lanlens-passive-lldp-classification.png) | ![LanLens SNMP target settings and learned network device inventory](docs/screenshots/lanlens-snmp-targets-settings.png) |

| SNMP poll diagnostics | Device linked to SNMP identity |
|---|---|
| ![LanLens SNMP poll diagnostics without exposing credentials](docs/screenshots/lanlens-snmp-poll-diagnostics.png) | ![LanLens device detail linked to SNMP target identity](docs/screenshots/lanlens-device-snmp-target-link.png) |

| Network topology | Network changes |
|---|---|
| ![LanLens network topology map](docs/screenshots/lanlens-network-topology.png) | ![LanLens network changes](docs/screenshots/lanlens-network-changes.png) |

| CMDB / i-doit settings | Reviewed i-doit CSV export |
|---|---|
| ![LanLens CMDB and i-doit settings](docs/screenshots/lanlens-idoit-settings.png) | ![LanLens editable i-doit CSV export](docs/screenshots/lanlens-idoit-export.png) |

| Services directory | Notification rules |
|---|---|
| ![LanLens services directory](docs/screenshots/lanlens-services.png) | ![LanLens notification rules](docs/screenshots/lanlens-notification-rules.png) |

| SNMP counter trends | Feature controls |
|---|---|
| ![LanLens SNMP counter trends](docs/screenshots/lanlens-snmp-counter-trends.png) | ![LanLens feature controls](docs/screenshots/lanlens-settings-features.png) |

| Applications inventory | Custom dashboards |
|---|---|
| ![LanLens applications inventory](docs/screenshots/lanlens-applications-inventory.png) | ![LanLens custom dashboards](docs/screenshots/lanlens-custom-dashboards.png) |

For the guarded VMware / vSphere workflow, see the [vSphere discovery guide](docs/vsphere-discovery.md). Agent installation, schedules, updates and local diagnostics are covered in the [Windows agent guide](docs/windows-agent-certificate-trust.md) and [Linux agent guide](docs/linux-agent.md).

### Manage installed inventory agents

Create the initial installation command under **Deep Scan → Agents → Install**
for Windows or Linux, then run it on the endpoint as administrator/root. The server
must be reachable over HTTPS. Once installed:

| Task | Windows | Linux |
|---|---|---|
| Check service, last/next sync and version | Open the LanLens tray icon → **Status** | `lanlens-agent status` |
| Change server or reporting schedule | **Settings**; server changes request administrator elevation | `sudo lanlens-agent settings` |
| Send inventory now | **Synchronize now** | `sudo lanlens-agent sync --wait` |
| Read recent messages | **Logs**, with level filter and copy | `sudo lanlens-agent logs` |
| Follow new messages | Keep the Logs tab open and refresh | `sudo lanlens-agent logs --follow` |
| Update the installed agent | **Device → Data sources → Agent updates → Install update** in LanLens | The same LanLens action |

Choose **local** scheduling to manage an interval of 5–1,440 minutes or selected
weekdays and a local time on the endpoint. Choose **central** scheduling to use
the device's schedule in LanLens. The device view shows the last reported owner
and effective schedule; local ownership prevents ineffective central edits.
Manual synchronization works independently of either schedule, without
restarting the service. A recently accepted report may briefly delay another
request to respect the server's reporting limit.

Changing servers requires a fresh installation token from the new server. The
existing registration remains in use until the replacement has been validated
and safely saved. Tokens are entered through the protected settings flow and
never appear in status or logs.

For updates, first deploy the desired LanLens server version, then request the
agent update in the device panel. Connected agents check for requests about
every minute, including when inventory uses a weekly schedule. They verify the
fixed package files against the server's manifest, retain registration and
settings, and restart their service during installation. A failed installation
attempts to restore the previous version and reports the result. Updates are
explicitly requested; there is no silent automatic rollout to all endpoints.
Agents installed before this management feature need **one local rerun of the
current installation command** to enable subsequent central updates. See the
[agent update guide](docs/agent-updates.md) for states, rollback and troubleshooting.

---

## Quick Start

### Requirements

- Docker 20.10+
- Docker Compose v2
- Linux host recommended for direct ARP scanning
- A 64-bit x86 (`amd64`) or ARM (`arm64`) Linux host

### 1. Start LanLens

```bash
curl -fsSL https://raw.githubusercontent.com/AlexRosbach/LanLens/main/docker-compose.yml -o docker-compose.yml && docker compose up -d
```

On first startup, LanLens generates a strong `SECRET_KEY` inside the persistent `lanlens_data` Docker volume. On a fresh database without a configured scan range, LanLens also detects the primary host IPv4 subnet, stores it as the initial scan range and starts an immediate ARP scan so the dashboard can populate without manual Settings work.

Open:

```text
http://<your-host-ip>:7765
```

Default first-run credentials:

```text
admin / admin
```

LanLens forces a password change after the first login. For full MAC/vendor discovery, run it on a Linux host with host networking as shown in the compose file.

---

## Deployment Notes

LanLens uses `network_mode: host` by default because local ARP discovery and first-run subnet detection need raw network access on the host interface. Bridge mode can serve the UI, but direct ARP/MAC discovery will not work the same way and may require manually configured scan targets. Additional routed Nmap targets are tracked by IP so hosts such as Docker ipvlan containers remain separate even when they expose a shared MAC address. Routed discovery disables Nmap's implicit ARP ping and ignores spoofed reset replies so proxy ARP or firewall behavior cannot turn a whole subnet into phantom devices.

Core runtime settings:

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | generated on first start | Encryption/signing key; set manually only when restoring/migrating encrypted credentials |
| `LANLENS_API_TOKEN` | empty | Legacy persistent Bearer token (minimum 32 characters); prefer individually revocable tokens in Settings for new integrations |
| `LANLENS_API_TOKEN_READ_ONLY` | `true` | Restrict the legacy environment token to GET/HEAD/OPTIONS; managed tokens use their own scopes |
| `DEFAULT_ADMIN_PASSWORD` | `admin` | Initial admin password when no user exists |
| `LANLENS_PORT` | `7765` | HTTP port exposed by nginx |
| `BACKEND_PORT` | `17765` | Internal FastAPI port behind nginx |
| `DB_PATH` | `/data/lanlens.db` | SQLite database path |
| `TZ` | `UTC` | Container timezone |

For HTTPS, external databases, Scan Nodes, deep scan permissions, CMDB/i-doit, SNMP, backups, and troubleshooting, use the [LanLens Wiki](https://github.com/AlexRosbach/LanLens/wiki).

### REST API and n8n

Enable **Settings → System → Features & advanced → REST API**, save, then open
**Settings → Inventory tools → API & integrations**.
Create a named token, choose its expiry, and copy it when it is shown once.
`inventory:read` reads supported inventory endpoints; add `scans:trigger` for
integrations that should start existing scan workflows. Send
`Authorization: Bearer <token>` over HTTPS. Turning off the feature blocks managed
and legacy API tokens while the signed-in web interface continues to work.

Existing `LANLENS_API_TOKEN` deployments remain enabled until an operator explicitly
changes the switch. New installations default to disabled. The legacy token retains
its older, broader endpoint permissions; use managed tokens for scoped access.

- [REST API setup, permissions and handling](docs/rest-api.md)
- [Complete integration call reference and JSON examples](docs/rest-api-reference.md)
- [n8n workflows to import](docs/n8n-examples.md)
- On your server: `/api/docs`, `/api/openapi.json`, and authenticated
  `/api/integrations/capabilities` for the installed version's exact contract.

### MCP Companion

LanLens includes an official MCP companion for querying the safe device inventory, services, ports, topology, segments, notifications and network changes from compatible AI clients. It defaults to read-only access, excludes dedicated credential fields and private notes from responses (inventory may still contain sensitive user-entered data), and requires an explicit configuration gate for its limited metadata-write tool.

Use the companion image alongside LanLens:

```bash
docker compose --profile mcp up -d
```

For Claude Desktop, Claude Code, Codex, ChatGPT and authenticated HTTP setup, see the [MCP companion guide](docs/mcp.md).

### ARM64

The main LanLens image supports 64-bit ARM hosts such as recent Raspberry Pi
models running a 64-bit Linux distribution. Use the same Compose file and image
name as on AMD64; Docker selects the matching image platform automatically.
Direct ARP discovery still requires Linux host networking plus `NET_ADMIN` and
`NET_RAW`. A 32-bit ARM userspace is not supported.

Maintainers can validate both supported platforms with `docker buildx bake`. See the [automated Docker build and publication guide](docs/docker-publication.md) for CI/CD, security gates, version tags and maintainer setup.

---

## Learn More

- [LanLens Wiki](https://github.com/AlexRosbach/LanLens/wiki): setup, configuration, scanning behavior, integrations, troubleshooting, and common workflows
- [DNS names and AXFR](docs/dns-names-axfr.md): preferred names, alias inventory, read-only zone transfers, optional TSIG, and least-privilege setup
- [Applications and i-doit catalog](docs/software-inventory.md): grouping, catalog membership, assignment status and filters
- [i-doit HTTPS and matching](docs/idoit-https-and-matching.md): certificate verification, existing entries and application matching
- [Patch history](docs/patch-history.md): Linux and Windows update history, i-doit logbook and custom category fields
- [Staggered agent reports](docs/agent-reporting.md): limits, queue and retries for many servers
- [Linux Agent](docs/linux-agent.md), [Windows Agent certificate trust](docs/windows-agent-certificate-trust.md) and [central agent updates](docs/agent-updates.md): installation, management, updates and recovery
- [VMware vSphere / ESXi discovery](docs/vsphere-discovery.md): vCenter and standalone ESXi, disks, custom attributes, tag categories and SYSID
- [Custom Dashboards](docs/custom-dashboards.md): saved device filters, columns and API access
- [REST API](docs/rest-api.md) and [n8n examples](docs/n8n-examples.md): token management, supported calls, response JSON, pagination and scan starts
- [MCP companion](docs/mcp.md): install LanLens tools in Claude Desktop, Claude Code, Codex, ChatGPT, or another MCP client using stdio or authenticated Streamable HTTP
- [Changelog](CHANGELOG.md): release history and migration notes
- [Security Policy](SECURITY.md): vulnerability reporting and supported versions

---

## Docker Images

Docker images are published at [`alexrosbach/lanlens`](https://hub.docker.com/r/alexrosbach/lanlens). Use the compose file in this repository for the expected host-network deployment model and required environment variables.

Project updates and occasional build notes are posted on [X / @itneedtoknow](https://x.com/itneedtoknow).

---

## Development

Backend:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt

export SECRET_KEY=dev-secret-key-at-least-32-chars-long
export DB_PATH=./data/lanlens.db
mkdir -p data

python backend/cli/init_db.py
python backend/cli/init_admin.py
uvicorn backend.main:app --reload --port 8000
```

Frontend:

```bash
cd frontend
npm install
npm run dev
```

---

## License

MIT License, see [LICENSE](LICENSE).

Dependency note: LanLens uses GPL/LGPL and dual-licensed libraries for network discovery and remote connectivity features. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) before redistributing bundled builds or Docker images.

---

## OpenAI-Assisted Development

LanLens was developed with OpenAI tools as part of the workflow, including Codex-assisted planning, implementation, debugging, documentation, UI review, and demo preparation. OpenAI support helped accelerate several project highlights:

- Building a clearer device inventory and topology experience from scanner, SNMP, and passive discovery data
- Iterating on the React/FastAPI user experience, including dashboards, device detail views, services, network changes, and expert settings
- Improving documentation, release notes, screenshots, and demo material for the OpenAI Hackathon submission
- Validating changes with focused tests, Playwright checks, and review passes before publishing

GPT-5.6 was also used as one of the OpenAI models during development.
