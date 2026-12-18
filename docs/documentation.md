# LanLens — Technical Documentation

## Table of Contents

1. [Overview](#overview)
2. [Quick Start](#quick-start)
3. [Architecture](#architecture)
4. [Database Schema](#database-schema)
5. [API Reference](#api-reference)
6. [Scanning Logic](#scanning-logic)
7. [Authentication](#authentication)
8. [Notification Rules](#notification-rules)
9. [Telegram Integration](#telegram-integration)
10. [Connection Launch](#connection-launch)
11. [Docker Details](#docker-details)
12. [CLI Tools](#cli-tools)
13. [Frontend Structure](#frontend-structure)
14. [Configuration Reference](#configuration-reference)
15. [Deep Scan](#deep-scan)
16. [Scan Nodes](#scan-nodes-experimental)
17. [CMDB / i-doit Integrations](#cmdb--i-doit-integrations-v150)
18. [External Database](#external-database-mariadb--postgresql)
19. [Development Notes](#development-notes)
20. [Troubleshooting](#troubleshooting)

---

## Overview

LanLens is a single-container Docker application for self-hosted network inventory, local network scanning, device inventory, and lightweight network documentation for environments from home labs to enterprise networks. **LanLens — more than just a port scanner:** it helps operators discover MAC/IP devices, keep a practical device inventory, review network changes, collect deep inventory, and prepare CMDB/i-doit export data without requiring a cloud account.

LanLens can:

- receive inventory from an optional outbound Windows agent, including installed software and versions, without opening inbound WinRM access;

- Periodically scan the local network via ARP broadcast
- Identify device vendors from MAC addresses using the offline IEEE OUI database
- Classify devices heuristically and enrich classes through optional LLDP/CDP, multicast and SNMP identity evidence
- Track online/offline state, IP history, DHCP range membership, open services and scan-detected inventory changes
- Flag security-awareness signals such as unknown DHCP servers, ARP/MAC drift and VRRP/HSRP peers
- Poll optional SNMP v1/v2c/v3 targets for IF-MIB inventory, common network-device identity, switch-port context and diagnostics
- Perform per-device, selected-device or network-wide port scans using nmap
- Bulk-edit common device documentation fields and retain manual manufacturer overrides
- Mark several selected devices as no longer new in one step on the dashboard
- Keep operator-defined connection links separate from automatically detected ports
- Provide a React-based dark-themed web UI for management and documentation
- Document device services and group them in the optional Services directory via drag-and-drop or explicit segment selection
- Send notifications through configured Telegram, webhook/Gotify and email channels
- Support SSH link, RDP file download, and web browser connection shortcuts
- Prepare reviewed CMDB/i-doit CSV exports and integration sync workflows

LanLens stores inventory in the configured database volume. There is no product telemetry pipeline; outbound traffic is limited to features that are configured or triggered, such as update checks, notifications, CMDB/i-doit, webhooks or external database/integration targets.

---

## Quick Start

### Requirements

- Docker 20.10+ with Docker Compose v2
- Linux host recommended for direct ARP scanning
- `network_mode: host` and `NET_RAW`/`NET_ADMIN` capabilities for full local MAC/vendor discovery

### Minimal compose flow

Download the compose file:

```bash
curl -O https://raw.githubusercontent.com/AlexRosbach/LanLens/main/docker-compose.yml
```

Then start LanLens:

```bash
docker compose up -d
```

On first startup, LanLens generates a strong `SECRET_KEY` inside the persistent `lanlens_data` Docker volume. If the database is fresh and no scan range exists yet, LanLens detects the primary host IPv4 subnet, stores the resulting host range in **Settings -> Network Discovery**, and starts one immediate ARP scan.

Open the UI:

```text
http://<your-host-ip>:7765
```

Default first-run login:

```text
admin / admin
```

LanLens forces a password change after the first login. For full MAC/vendor discovery and automatic first-run subnet detection, run it on a Linux host with host networking as shown in the compose file.

### Optional HTTP/HTTPS port

Set `LANLENS_PORT` in `docker-compose.yml` when the UI should use another port:

```yaml
environment:
  LANLENS_PORT: "8080"
```

For built-in HTTPS in host-network deployments, open **Settings → System → HTTPS Settings**, upload certificate material, choose the HTTPS port, and enable HTTPS. A central reverse proxy remains the preferred TLS model when the deployment can use one.

### Optional Advanced View

LanLens keeps expert modules hidden by default. Open **Settings → System → Features & advanced** and enable **Advanced View** when the installation needs CMDB/i-doit, Services, Applications, Custom Dashboards, VMware vSphere, DHCP Monitor, Network Topology, TLS checks, ping history, Scan Nodes, SNMP, passive discovery, debug tools or build metadata. Settings are grouped into primary areas, with the related sections shown in a contextual second row.

---

## Architecture

```
Dockerfile (multi-stage build):
  Stage 1 — Node 20 Alpine: npm ci && npm run build → /app/frontend/dist/
  Stage 2 — Python 3.12 Slim:
    - nginx (reverse proxy + static files)
    - uvicorn (FastAPI application server on 127.0.0.1:8000)
    - SQLite database at /data/lanlens.db (Docker volume)

Request flow:
  Browser → nginx:80 → /api/* → uvicorn:8000 → FastAPI
                     → /ws/*  → uvicorn:8000 → WebSocket
                     → /*     → /app/frontend/dist/ (static)
```

### Directory Structure

```
backend/
  main.py           FastAPI application, lifespan, WebSocket endpoint
  config.py         Pydantic settings from environment variables
  database.py       SQLAlchemy engine + SessionLocal factory
  models.py         ORM models (User, Device, PortScan, ScanRun, Setting, Notification, TokenBlacklist)
  schemas.py        Pydantic request/response models
  auth/
    jwt_handler.py  create_access_token, decode_token
    password.py     hash_password, verify_password (bcrypt)
    dependencies.py get_current_user FastAPI dependency
  routers/
    auth.py         /api/auth/* — login, logout, me, change-password
    devices.py      /api/devices/* — CRUD, port scan trigger
    scan.py         /api/scan/* — start, status, history
    settings.py     /api/settings/* — dhcp, telegram, schedule
    notifications.py /api/notifications/* — list, read-all, delete
    connect.py      /api/connect/* — RDP file download
  services/
    scanner.py      ARP scan with scapy, device upsert logic
    port_scanner.py nmap port scan, returns open ports + protocol flags
    mac_vendor.py   OUI lookup via manuf library
    device_classifier.py  Vendor/hostname/port heuristics → device class
    notification.py Telegram message sending via httpx
    scheduler.py    APScheduler background scan loop
  cli/
    init_db.py      Create SQLite tables (idempotent)
    init_admin.py   Create default admin user if none exists
    reset_password.py  CLI tool for password reset

frontend/
  src/
    api/            Axios-based typed API clients per domain
    store/          Zustand state stores (auth, devices, UI settings)
    components/
      ui/           Button, Input, Modal, Badge, Card, Spinner
      layout/       Sidebar, TopBar, Layout
      devices/      DeviceTable, ConnectButtons, DeviceClassIcon, RegisterDeviceModal
    pages/          Login, ForcePasswordChange, Dashboard, DeviceDetail, Settings, Notifications
    utils/          formatters, connectionUtils
    assets/         logo.svg (original SVG design)
```

---

## Database Schema

### `users`

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Auto-increment |
| username | TEXT UNIQUE | Login username |
| password_hash | TEXT | bcrypt hash (cost 12) |
| force_password_change | BOOLEAN | True on first login |
| created_at | DATETIME | UTC |
| last_login | DATETIME | UTC, nullable |

### `devices`

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | Auto-increment |
| mac_address | TEXT UNIQUE | Uppercase colon-separated (XX:XX:XX:XX:XX:XX) |
| ip_address | TEXT | Last seen IPv4 address |
| hostname | TEXT | PTR DNS reverse lookup |
| label | TEXT | User-assigned name |
| device_class | TEXT | Server / VM / IoT / Router / Switch / Workstation / NAS / Printer / Unknown |
| vendor | TEXT | From OUI database |
| notes | TEXT | Free text |
| is_registered | BOOLEAN | User has explicitly labeled this device |
| is_online | BOOLEAN | Seen in last ARP scan |
| first_seen | DATETIME | UTC |
| last_seen | DATETIME | UTC |

### `port_scans`

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | |
| device_id | INTEGER FK | → devices.id (CASCADE DELETE) |
| scanned_at | DATETIME | UTC |
| open_ports | TEXT | JSON array of `{port, protocol, service, state}` |
| ssh_available | BOOLEAN | Port 22 open |
| rdp_available | BOOLEAN | Port 3389 open |
| http_available | BOOLEAN | Port 80 open |
| https_available | BOOLEAN | Port 443 open |

### `scan_runs`

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | |
| started_at | DATETIME | |
| finished_at | DATETIME | Nullable |
| scan_type | TEXT | `arp` / `full` / `scheduled` / `manual` |
| devices_found | INTEGER | Total hosts in this scan |
| devices_new | INTEGER | New MACs discovered |
| devices_offline | INTEGER | Previously online, now absent |
| status | TEXT | `running` / `done` / `error` |
| error_message | TEXT | Nullable |

### `settings`

| Column | Type | Description |
|--------|------|-------------|
| key | TEXT PK | Setting name |
| value | TEXT | String value |
| updated_at | DATETIME | |

**Known keys:**
- `dhcp_start` — Network scan start IP
- `dhcp_end` — Network scan end IP
- `scan_interval_minutes` — Scheduler interval
- `telegram_bot_token` — Telegram bot API token
- `telegram_chat_id` — Target chat/group ID
- `telegram_enabled` — `"true"` / `"false"`
- `notify_on_device_online` — `"true"` / `"false"`
- `notify_on_device_offline` — `"true"` / `"false"`

### `notifications`

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PK | |
| device_id | INTEGER FK | → devices.id (SET NULL on delete) |
| event_type | TEXT | `new_device` / `device_online` / `device_offline` |
| message | TEXT | Human-readable description |
| is_read | BOOLEAN | UI read status |
| telegram_sent | BOOLEAN | Whether Telegram delivery succeeded |
| created_at | DATETIME | |

### `token_blacklist`

| Column | Type | Description |
|--------|------|-------------|
| jti | TEXT UNIQUE | JWT ID claim |
| expires_at | DATETIME | For cleanup |

---

## API Reference

### Authentication — `/api/auth`

#### `POST /api/auth/login`

```json
// Request
{ "username": "admin", "password": "secret" }

// Response 200
{
  "access_token": "eyJ...",
  "token_type": "bearer",
  "force_password_change": false
}
```

#### `GET /api/auth/me`

Returns current user. Requires `Authorization: Bearer <token>`.

#### `POST /api/auth/change-password`

```json
{ "current_password": "old", "new_password": "newpass123" }
```

---

### Devices — `/api/devices`

#### `GET /api/devices`

Query params: `online_only`, `unregistered_only`, `device_class`, `search`

Returns `DeviceListResponse` with `items`, `total`, `online`, `offline`, `unregistered`.

#### `PUT /api/devices/{id}`

```json
{
  "label": "My NAS",
  "device_class": "NAS",
  "notes": "Synology DS920+",
  "is_registered": true
}
```

#### `POST /api/devices/{id}/scan-ports`

Triggers background nmap port scan. Returns immediately with `202`-like response.
Uses the global port range from Settings -> Network Discovery -> Port Scan Range.

#### `GET /api/devices/{id}/ports`

Returns last 5 port scan results.

#### `POST /api/devices/bulk-update`

Updates only the supplied `device_class`, `responsible`, `location` and
`description` fields for up to 1000 selected device IDs. Supplying a field as
`null` clears it; omitted fields remain unchanged.

#### `POST /api/devices/bulk-mark-viewed`

Marks up to 1000 selected device IDs as viewed for the signed-in user, so they
no longer appear as new in that user's dashboard. Body:
`{"device_ids": [1, 2, 3]}`. Unknown IDs are ignored and inventory data is not
changed. The marker is per user; other users still see the devices as new.

#### Network-wide port scan

- `POST /api/devices/bulk-port-scan` starts a scan for all active devices. Send
  `{ "device_ids": [1, 2] }` to scan a selected subset.
- `GET /api/devices/bulk-port-scan/status` returns job progress and counters.
- `POST /api/devices/bulk-port-scan/cancel` stops scheduling further devices;
  currently running nmap processes finish before the job becomes cancelled.

At most four devices are scanned concurrently. Devices without a valid IPv4
address are reported as skipped.

#### Manual connection links

`GET` and `POST /api/devices/{id}/manual-connect` list and create validated
operator links. `PUT` and `DELETE /api/devices/{id}/manual-connect/{entry_id}`
update or remove an entry. Supported schemes are `http`, `https`, `ssh`, `rdp`,
`vnc` and `tcp`. These rows are independent of `PortScan` data.

---

### Scan — `/api/scan`

#### `POST /api/scan/start`

Triggers the manual scan pipeline in the background. LanLens first performs
network discovery and then scans every online, non-ignored device with the
configured port range. `/api/scan/status` remains running until both phases
finish, so clients can refresh the inventory after Connect data is persisted.

#### `GET /api/scan/status`

```json
{
  "is_running": false,
  "last_scan": {
    "id": 42,
    "started_at": "2026-04-04T12:00:00",
    "finished_at": "2026-04-04T12:00:03",
    "devices_found": 14,
    "devices_new": 0,
    "devices_offline": 1,
    "status": "done"
  },
  "current_stats": {
    "total": 17,
    "online": 15,
    "offline": 2,
    "unread_notifications": 3
  }
}
```

`last_scan` describes one completed or running scan. `current_stats` uses the
same live inventory state shown by the GUI and remains useful while a scan is
running.

---

### Settings — `/api/settings`

#### `GET /api/settings` — Returns all settings as `AllSettings`

#### `PUT /api/settings/dhcp`
```json
{ "dhcp_start": "192.168.1.1", "dhcp_end": "192.168.1.254" }
```

#### `PUT /api/settings/scan-schedule`
```json
{ "scan_interval_minutes": 5 }
```

#### `PUT /api/settings/device-retention`
```json
{
  "device_archive_after_days": 30,
  "device_delete_archived_after_days": 90
}
```

Both values are day counts. `device_archive_after_days` moves inactive, unregistered discovered devices out of the normal dashboard into the archived view. `device_delete_archived_after_days` counts from `archived_at` and permanently deletes archived unregistered devices after that many days. Set either value to `0` to disable that step.

#### `POST /api/devices/{device_id}/archive`

Manually archives one device and returns the updated `DeviceResponse`. Manual archive sets `is_archived`, stores `archived_at`, marks the device offline, and records a `device_archived` timeline event. The device moves out of the normal dashboard list and into the **Archived** filter.

#### `PUT /api/settings/telegram`
```json
{
  "telegram_bot_token": "1234567890:ABCdef...",
  "telegram_chat_id": "-1001234567890",
  "telegram_enabled": true
}
```

#### `POST /api/settings/telegram/test` — Sends a test Telegram message

---

### Connect — `/api/connect`

#### `GET /api/connect/{id}/rdp`

Returns a `.rdp` file download with the device's IP pre-configured.

---

## Scanning Logic

### ARP Scan Flow

```
1. On a fresh database, startup detection persists the primary host subnet as scan_start/scan_end and queues one immediate `initial` scan
2. APScheduler triggers run_scan() every N minutes after that
3. scanner.py reads scan_start/scan_end plus optional scan_additional_targets from DB settings
4. scan_start/scan_end are summarized into ARP targets for the directly reachable Layer-2 network
5. scapy: Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=target)
   srp() with timeout=3s
6. Optional routed scan targets are scanned with `nmap -sn -n --disable-arp-ping --discovery-ignore-rst -oX - <target>`. Network and broadcast addresses are excluded for normal IPv4 CIDRs.
7. For each discovered host:
   a. Normalize MAC to XX:XX:XX:XX:XX:XX when available
   b. Routed hosts receive a stable internal `ip:` identifier and are displayed
      as IP-only discoveries, because a MAC reported beyond the direct ARP
      range may belong to a router or a shared Docker ipvlan interface
   c. mac_vendor.py: manuf.MacParser().get_manuf(mac) → vendor string when a real MAC exists
   d. DB upsert:
      - If identifier exists: update ip, last_seen, is_online=True
      - If new identifier: insert with is_registered=False, create Notification
   e. Reverse DNS lookup (socket.gethostbyaddr) in thread pool
7. Devices not found in the current scan are marked offline only after the configured grace period
8. Write ScanRun summary to DB
9. Send pending Telegram notifications
```

### Port Scan Flow

```
1. Triggered by: POST /api/devices/{id}/scan-ports, the selected/network-wide bulk endpoint, the automatic follow-up to **Scan Now**, or the optional scheduled background job
2. port_scanner.py: nmap.PortScanner()
3. Arguments: configured in Settings; default is "-sS -T4 --top-ports 1000" (SYN scan, fast)
   Fallback: "-sT -T4 ..." (TCP connect, no root needed)
4. Parse results: extract open ports, service names
5. Set flags: ssh_available, rdp_available, http_available, https_available
6. Write PortScan row to DB
```

---

## Authentication

### JWT Flow

1. Client sends `POST /api/auth/login` with credentials
2. Server verifies bcrypt hash, creates access token (8h expiry) with `jti` claim
3. Client stores token in localStorage
4. Every request includes `Authorization: Bearer <token>`
5. FastAPI's `get_current_user` dependency decodes + validates token
6. Logout: token is not explicitly blacklisted (stateless) — frontend clears it from localStorage

### Force Password Change

- New users have `force_password_change = True` in the DB
- `/api/auth/me` returns this flag
- Frontend route guard: if `force_password_change`, redirect all routes to `/change-password`
- After changing password: flag set to `False`, guard removed

---

## Notification Rules

Use **Settings -> Notifications -> Notification rules** to choose which events are enabled globally and which external channels receive them. The matrix has one global event column and separate Telegram, webhook/Gotify and email columns, so each channel can subscribe to new-device alerts, the network-change group and each granular network-change type independently while the global column remains the master switch for that event. Network-change alerts can be narrowed by type, including IP address changes, hostname changes, online/offline transitions, archive state changes, MAC drift warnings and unknown DHCP servers.

Channel rules only send when the matching channel is configured and enabled in the same settings tab. Email delivery uses the SMTP settings, webhook delivery uses the configured webhook URL, and Telegram still supports separate update notifications for release checks.

## Telegram Integration

### Setup

1. Create bot: message `@BotFather` on Telegram, send `/newbot`
2. Get Chat ID:
   - Personal: `https://api.telegram.org/bot<TOKEN>/getUpdates` after sending a message to the bot
   - Group: Add bot to group, send message, check `getUpdates` for negative chat ID (e.g., `-1001234567890`)
3. Configure in LanLens Settings → Notifications

### Message Format

```
LanLens — New Device Detected

IP: 192.168.1.42
MAC: AA:BB:CC:DD:EE:FF
Vendor: Raspberry Pi Foundation
Class: IoT
Hostname: raspberrypi.local

Open LanLens to register this device.
```

### Failure Handling

- Failed Telegram, webhook and SMTP sends are logged.
- The Notifications page shows successful Telegram, webhook and email deliveries on each stored in-app notification.
- Delivery is retried by the next scan cycle after a short backoff when a configured external channel fails.

### In-App Cleanup

- The Notifications page can mark all visible entries as read.
- Use **Delete all** to remove all stored in-app notifications after confirmation.
- Bulk deletion does not change device history, network-change events, scan results, or external delivery logs; it only clears rows from the notifications list.

---

## Connection Launch

### SSH

Frontend renders an `<a href="ssh://ip">` link. Clicking opens the system's default SSH client:
- macOS: Terminal
- Linux: depends on xdg-open configuration
- Windows: requires SSH URI handler (e.g., PuTTY configured as default)

### RDP

Frontend calls `GET /api/connect/{id}/rdp` which returns a `.rdp` file with:
```
full address:s:<ip>
authentication level:i:2
prompt for credentials:i:1
```
The browser downloads the file. Double-clicking opens:
- Windows: built-in Remote Desktop Connection (mstsc.exe)
- macOS: Microsoft Remote Desktop (if installed)
- Linux: Remmina or similar

### Web

Opens `http://ip` or `https://ip` in a new browser tab based on which ports are open.

---

## Docker Details

### Why `network_mode: host`

ARP scanning requires sending raw Ethernet frames to the broadcast address. This requires:
1. A raw socket (`AF_PACKET`)
2. Access to the host's physical network interface

`network_mode: host` makes the container share the host's network stack, giving it direct access to the physical NIC. This is the simplest and most reliable approach for ARP scanning.

**Alternative (bridge mode)**: Remove `network_mode: host` and add `ports: ["8080:80"]`. ARP scanning will not work from a bridge network. Additional routed scan targets still use nmap ping sweep (`-sn`), but the primary local ARP range needs host networking/raw-socket access for full MAC/vendor discovery.

### Built-in HTTPS for host mode

Host-network containers cannot also join a Docker reverse-proxy network. For standalone host-mode deployments, LanLens can terminate HTTPS inside its own nginx process:

1. Open **Settings → System → HTTPS Settings**.
2. Upload the certificate and matching private key. An optional CA chain can be uploaded as well.
3. Select the HTTPS port and enable HTTPS.

LanLens stores certificate material under `/data/tls`, validates the certificate/key pair before activation, renders the nginx configuration, and reloads nginx. If the HTTPS port is the same as `LANLENS_PORT`, that port switches from HTTP to HTTPS. If the ports differ, HTTP can optionally redirect to HTTPS.

External reverse proxies remain the better central TLS option when the deployment model allows them.

### Advanced View

The default UI is intended to stay approachable for home-network users. Advanced operational features are grouped behind **Settings → System → Features & advanced**. Advanced View is the master switch for expert modules; individual feature switches then control CMDB/i-doit, Services, DHCP Monitor, Plugin API, passive discovery, TLS certificate checks, ping history, operator debug tools and internal build metadata. When disabled, LanLens hides the related UI surfaces, rejects the related authenticated API calls and stops matching background jobs, while keeping stored settings and historical data intact.

### Network Changes

The **Changes** view shows the structured `device_change_events` history across all devices. It surfaces device discoveries, online/offline transitions, IP and hostname changes, archive/unarchive actions, CMDB ID generation, merge actions, maintenance updates and manual documentation edits. Use the filters to narrow by event type, time range or free-text search across device labels, hostnames, IPs, MAC addresses, fields, sources and event messages.

Each row shows the changed field plus before/after values and links to the affected device detail page. Device Detail keeps its per-device timeline for local context, while the global Changes page answers broader questions such as what changed in the last day, week or month.

Use **Export audit CSV** to download the currently filtered change history for audit or compliance review. The export uses the same event type, time range and search filters as the visible table. CSV cells are escaped before download, and the API also supports `format=json` for machine-readable audit snapshots.

To route scan-detected network changes into alerting systems, enable **Settings -> Notifications -> Notification rules -> Network changes** for the desired in-app and external channels. LanLens creates notifications for scan-detected IP, hostname, online/offline and archive changes, plus security-oriented events such as MAC drift and unknown DHCP servers. Use the per-type switches below the main rule to keep noisy events such as routine offline transitions out of selected channels while preserving higher-signal events elsewhere. Enabled Telegram, webhook/Gotify and email deliveries receive the same event payloads with a device link when `server_url` is configured.

### UI Error Logging

LanLens forwards browser-visible UI failures to the backend log stream so operators can see them in container logs. Failed API responses, toast error messages, runtime exceptions and unhandled browser promise rejections are posted to `/api/client-errors` and logged under `lanlens.client_errors`. The payload is bounded and redacts common token, password, secret and authorization patterns before logging.

### Passive Multicast Discovery

Passive discovery is an opt-in expert module. Enable **Advanced View**, **Plugin API** and **Multicast protocol discovery** under **Settings → System → Features & advanced**, then use **Settings → Network Discovery → Multicast protocols** to run a manual capture or schedule background captures. The same settings card controls the background interval in minutes and the capture duration in seconds; the manual capture button uses that configured duration too.

LanLens stores visible mDNS, SSDP/UPnP, LLDP, CDP, STP/RSTP and generic IPv4 multicast observations. Recognized control-plane traffic such as OSPF, VRRP and HSRP is labelled explicitly; other multicast packets are still stored with source/destination addresses plus UDP ports when visible. LLDP/CDP frames are captured with the multicast/passive-discovery module and parsed for neighbor identity, advertised port and device capabilities. STP/RSTP BPDUs are parsed for root bridge, bridge ID, port ID, path cost and timing values. OSPF hello packets are parsed for router ID, area, DR/BDR and neighbor router IDs. Repeated observations with the same protocol, source, destination and service identity update their latest seen timestamp instead of filling per-device lists with duplicate rows. mDNS deduplication groups recurring packets by source and advertised service type or local host name, so a device does not get duplicate-looking rows just because the mDNS question, answer or summary text changed between packets. Generic multicast deduplication intentionally ignores ephemeral source-port churn and changing MAC metadata when the source, multicast group and destination port are the same. Per-device discovery tables show unique observations that can be linked to the device's current IP, MAC address or recorded IP history. Click an observation row to inspect parsed details and the raw captured payload.

When a linked observation carries a high- or medium-confidence device-class inference, passive discovery can update the matched device's `device_class`. Unknown devices are filled automatically; high-confidence router, switch, access-point, printer and similar observations may also replace broad generic classes such as `IoT` or `Workstation`. LLDP/CDP bridge/switch, router, WLAN access-point, telephone and station capabilities are treated as strong class signals, STP/RSTP bridge BPDUs are treated as switch signals, and OSPF/VRRP/HSRP control-plane traffic is treated as router evidence. More specific existing classes are left unchanged so manually curated inventory data is not overwritten by weak service advertisements. If normal DNS discovery did not provide a usable hostname, linked mDNS observations can also fill `hostname` from advertised `.local` names.

The inventory topology API combines existing device, host/guest and SNMP switch-port relationships with passive topology hints when both endpoints are already known devices. OSPF hello neighbors can add `ospf_neighbor` edges, HA virtual IP observations can add VRRP/HSRP virtual-IP edges, and LLDP/CDP/STP advertisements can add layer-2 edges when the advertised chassis, bridge or device identity matches an existing LanLens device. Unknown external neighbors remain visible in the passive discovery observation metadata instead of creating synthetic inventory devices.

When passive discovery is enabled, LanLens also recognizes outbound TLS
connections to the [documented Sophos Security Heartbeat channel on TCP
8347](https://docs.sophos.com/nsg/sophos-firewall/21.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/SophosCentral/SecurityHeartbeatOverview/SecurityHeartbeat/index.html).
The source IP/MAC can associate the observation with an existing device and
indicate that a Sophos-managed endpoint heartbeat was seen. The health payload
is encrypted, so LanLens deliberately reports the status as unavailable rather
than guessing green, yellow or red. No packet payload is persisted.

![Sophos Security Heartbeat presence on a device](screenshots/lanlens-sophos-heartbeat.png)

The optional **Network Topology** page appears only when **Settings → System → Features & advanced → Network Topology** is enabled together with Advanced View. It renders the existing topology API as a read-only map, shows SNMP port/VLAN context from learned endpoint data, filters by segment, device class, relationship type or VLAN, and keeps compact neighbor, relationship-evidence and recent-change panels beside the selected device. The selected relationship panel explains the peer, evidence type, VLAN, interface alias and last-seen context when those values are available. The map can be dragged, zoomed with the mouse wheel and adjusted through inline zoom/reset controls. This is useful today when LanLens has either SNMP bridge-table data, passive LLDP/CDP/STP/OSPF observations or manually/scan-created host relationships; environments without those signals still show discovered devices but have fewer useful edges.

![LanLens network topology map](screenshots/lanlens-network-topology.png)

Use **Diagnose 10s** in the same settings card when a network is known to send mDNS/UPnP but LanLens shows no observations. The diagnostic runs a short foreground capture and reports the active BPF filter, enabled protocols, matching packets seen, packets parsed, observations stored, linked observations, device classes updated, hostnames updated, duplicates skipped and capture errors. The same card lists recent observations and links matched rows directly to device detail pages. If `packets_seen` is zero, the LanLens host/container is not seeing that traffic. If packets are seen but not parsed or stored, the issue is in the parser, protocol switches or database write path. If observations are stored but not linked, the source IP/MAC has not matched a known device or its IP history yet.

Docker deployments need host networking and raw packet permissions for live capture. If the container runs in bridge mode or without `NET_RAW`, the capture endpoint can start but may not observe LAN multicast traffic.

Passive discovery uses Scapy for packet capture and parsing. The currently installed Scapy package metadata reports `GPL-2.0-only`; keep that license in mind when redistributing LanLens images or changing packet-capture dependencies. LanLens also uses other GPL/LGPL or dual-licensed backend dependencies for network discovery and connectivity features; see `THIRD_PARTY_NOTICES.md` for the maintained dependency license matrix.

### Device Retention

Use **Settings → Network Discovery → Device retention** to keep old discoveries from cluttering the active dashboard. `Archive after inactive days` moves unregistered discovered devices whose `last_seen` is older than the configured threshold into the dashboard's **Archived** filter. Registered/documented devices are not archived or deleted by retention. Archived devices are excluded from the normal device list, online/offline counters and new-device count. If a later scan sees the same device again, LanLens unarchives it automatically.

For immediate cleanup, select one or more rows on the device dashboard and use **Delete selected**. The confirmation removes the selected devices and their attached history. Devices that are still discoverable can reappear on a later scan, so correct the scan range or discovery behavior before deleting false positives.

Use the device detail **Danger Zone** to archive one device immediately without waiting for the retention window. This keeps the device history and documentation but moves it into the dashboard's **Archived** filter.

`Delete archived after days` is a second retention window that starts at `archived_at`. When enabled, unregistered archived devices older than that threshold are permanently deleted by the background retention job or the next completed scan. Set either field to `0` to disable that step.

### Capabilities

- `NET_ADMIN`: Required for interface configuration
- `NET_RAW`: Required for raw socket creation (ARP and passive multicast capture)

### Volume

`/data` is a Docker named volume containing:
- `lanlens.db` — SQLite database (all persistent state)
- `tls/` — optional HTTPS certificate, private key, and HTTPS settings

**Backup:** `docker run --rm -v lanlens_data:/data -v $(pwd):/backup alpine tar czf /backup/lanlens-backup.tar.gz /data`

---

## CLI Tools

### `reset-password`

Located at `/usr/local/bin/reset-password` inside the container.

```bash
# Interactive
docker exec -it lanlens reset-password

# Non-interactive
docker exec lanlens reset-password --password "MyNewPass123"
```

Works with SQLite and with an external database set through `DATABASE_URL`. It updates the password hash, sets `force_password_change` and restores the local administrator role. It does not depend on FastAPI or any other running service.

### `copy-database`

Copies an existing SQLite database to an empty PostgreSQL, MariaDB or MySQL database. See [Move from SQLite](#move-from-sqlite).

### `init_db.py`

Creates all database tables if they don't exist. Safe to run repeatedly.

### `init_admin.py`

Creates the `admin` user with the default password if no users exist in the database. Safe to run repeatedly.

---

## Frontend Structure

### State Management (Zustand)

| Store | Contents |
|-------|---------|
| `authStore` | JWT token, user object, login/logout/refresh actions |
| `deviceStore` | Device list, stats (total/online/offline/unregistered), fetchDevices |
| `uiSettingsStore` | Shared UI preferences such as Services navigation visibility |

### Route Guards

```
/login          → AuthRoute: redirects to / if already logged in
/change-password → PasswordChangeRoute: requires token, no other guard
/*              → ProtectedRoute: requires token, force_password_change=false
```

### Real-time Updates

The `TopBar` polls `GET /api/scan/status` every 2 seconds while a scan is running to detect completion. A future enhancement would use the WebSocket endpoint (`/ws/scan-updates`) for push-based updates.

---

## Configuration Reference

### Docker images

LanLens images are published on Docker Hub under:

```text
alexrosbach/lanlens
```

Use the compose file from this repository for the expected host-network deployment model and set the image tag according to the published build you intend to run.

### docker-compose.yml Environment Variables

```yaml
environment:
  SECRET_KEY: "your-64-char-random-string"   # Optional; auto-generated in /data when omitted
  DEFAULT_ADMIN_PASSWORD: "admin"             # First-run only
  TZ: "Europe/Berlin"                         # Container timezone
  DB_PATH: "/data/lanlens.db"                 # SQLite file path
```

### Supported Timezones

Any standard TZ database name: `UTC`, `Europe/Berlin`, `America/New_York`, `Asia/Tokyo`, etc.

---

## Troubleshooting

### ARP scan returns no devices

1. Verify `network_mode: host` is set in docker-compose.yml
2. Verify `cap_add: [NET_ADMIN, NET_RAW]` is set
3. Check that `dhcp_start` and `dhcp_end` match your actual network range
4. Run `docker exec lanlens ip route` — should show your host's routing table
5. Run `docker exec lanlens arp -a` — should show ARP cache

### Existing credentials cannot be decrypted

LanLens encrypts stored credentials with a key derived from `SECRET_KEY`. When `SECRET_KEY` is omitted, the container persists a generated key at `/data/secret_key`. Keep the `lanlens_data` volume when upgrading or recreating the container. If that key is lost or changed, existing stored credentials must be re-entered.

### Telegram test fails

1. Verify bot token format: `1234567890:ABCdefGHIjklMNOpqrSTUvwxYZ`
2. Verify you have sent at least one message to the bot (for private chats)
3. For groups: ensure the bot is a member and the chat ID starts with `-100`
4. Check container logs: `docker logs lanlens`

### Port scan returns no results

nmap requires the SYN scan to run as root (which it does inside the container). If it still fails:
- Check target device firewall rules
- Try from the host: `nmap -sS -T4 --top-ports 100 <device-ip>`

### Database corruption

```bash
# Restore from backup
docker-compose down
docker run --rm -v lanlens_data:/data -v $(pwd):/backup alpine tar xzf /backup/lanlens-backup.tar.gz -C /
docker-compose up -d
```

### Reset everything (fresh start)

```bash
docker-compose down -v   # WARNING: deletes all data
docker-compose up -d
```

---

## Deep Scan

Deep scan is an **opt-in, credential-based** enrichment mode that collects detailed hardware, OS, service, container, and audit data from managed devices over SSH (Linux) or WinRM (Windows).

### Prerequisites

**Linux targets:**
- SSH service running and accessible from the LanLens host
- A user account with at least read access to `/etc/os-release`, `lscpu`, `free`, `lsblk`, and `systemctl`
- For hypervisor inventory: `virsh`, `qm`, or `pct` installed and accessible to the scan user

A dedicated non-root scan user is recommended:

```bash
sudo useradd -m -s /bin/bash lanlens-scan
sudo passwd lanlens-scan
```

For commands that require elevated read access, grant only the required commands:

```bash
cat <<'EOF' | sudo tee /etc/sudoers.d/lanlens
lanlens-scan ALL=(ALL) NOPASSWD: /usr/bin/lscpu, /usr/bin/free, /usr/bin/lsblk, \
  /usr/bin/systemctl, /usr/bin/docker, /usr/bin/podman, \
  /usr/sbin/virsh, /usr/sbin/qm, /usr/sbin/pct, /usr/bin/k3s
EOF
```

For Proxmox hosts, the scan user must usually be a member of the `kvm` group, or the scan must run as root:

```bash
sudo usermod -aG kvm lanlens-scan
```

**Windows targets:**
- WinRM (Windows Remote Management) enabled: `Enable-PSRemoting -Force`
- NTLM authentication allowed (default)
- Port 5985 (HTTP) reachable from LanLens host
- For server roles/features: PowerShell with `Get-WindowsFeature` available (Windows Server)

Recommended Windows setup:

```powershell
Enable-PSRemoting -Force
Set-Item WSMan:\localhost\Client\TrustedHosts -Value "YOUR_LANLENS_IP" -Force
Add-LocalGroupMember -Group "Remote Management Users" -Member "lanlens-scan"
```

The `windows_audit` profile needs local Administrator rights for Windows Features, licensing, AD, DHCP, IIS, SQL Server, and Hyper-V inventory.

### Credential vault

Credentials are managed in **Settings → Deep Scan Credentials**.

| Field | Description |
|-------|-------------|
| Name | Descriptive name for this credential set |
| Type | `Linux SSH` or `Windows WinRM` |
| Username | Login username on the target device |
| Password/Key | Encrypted at rest using Fernet (key derived from `SECRET_KEY`) |
| Description | Optional notes |

Credentials are **never returned in plaintext** by any API endpoint. The `encrypted_secret` column in the database contains a Fernet token and cannot be decrypted without the original `SECRET_KEY`.

> **Note:** If you rotate `SECRET_KEY`, existing credentials become unreadable and must be re-entered.

### Scan profiles

| Profile | Collects |
|---------|---------|
| `hardware_only` | CPU, RAM, disks, vendor/model from DMI |
| `os_services` | OS release, kernel, hostname, uptime, running systemd services |
| `linux_container_host` | OS + services + Docker/Podman containers, K3s pods |
| `windows_audit` | Windows OS, hardware, installed server roles/features, running services, licensing state, IIS sites, Hyper-V VMs, SQL Server, AD domain, DHCP scopes |
| `hypervisor_inventory` | OS + services + virsh/KVM VM list, Proxmox QEMU and container lists |
| `full` | All of the above |

### Per-device configuration

In the Device Detail page, expand the **Deep Scan** card:

1. Click **Configure**
2. Select a credential from the dropdown
3. Choose a scan profile
4. Optionally enable automatic scans and set an interval (minimum 5 minutes)
5. Click **Save Configuration**
6. Click **Run Deep Scan** to trigger an immediate scan

### Outbound Windows agent

For Windows systems that cannot or should not accept inbound WinRM connections,
open **Deep Scan → Agents → Install**. Create an installation token, choose an
expiry (or **Never expires**), enter the public HTTPS URL of LanLens and choose
an interval or weekday/time reporting plan. LanLens shows a one-time, administrator PowerShell
command containing that token.

The command downloads the small agent source from the selected LanLens instance,
compiles it with the built-in Windows .NET Framework compiler, registers the
result as the `LanLensAgent` Windows service, enrolls it, then starts it. The
service reports operating-system information, active network identity and
installed software including version and publisher over outbound HTTPS. It can
therefore inventory endpoints outside the local LAN as long as they can reach
the configured URL.

Installation tokens are stored as hashes, are shown only at creation time, and
can be revoked from the same tab. Choose a reusable token for a staged Windows
and Linux fleet rollout: it can enroll multiple endpoints until its selected
expiry (including one year or no expiry) and shows its registration count.
Revoking a reusable token stops only future registrations; installed agents stay
active and can be disabled individually. Single-use tokens keep the safer
one-endpoint default and revoke their associated agent. Each enrolled service
receives its own replacement-safe credential and monotonically increasing report
sequence; LanLens rejects revoked credentials and replayed reports. Use HTTPS
with a valid certificate, or an explicitly selected per-integration certificate exception where the integration exposes one. The i-doit exception remains HTTPS-only and is documented in [i-doit HTTPS and matching](idoit-https-and-matching.md). A token's
expiry prevents new enrollment and does not disable an already enrolled agent.

Each new installation reports once immediately. Later reports follow the saved
schedule. Centrally managed settings and update requests are polled about every
minute without forcing additional inventory reports.
Ordinary installer reruns update or repair an active installation while retaining
the saved identity and report sequence. The tray companion provides Status,
Settings and Logs, manual sync, local/central schedule ownership and an elevated
target-server change flow with a fresh registration token. Standard-user
schedule/sync/log operations do not expose service credentials. See the lifecycle
guide for upgrade, uninstall and local logs.

**Device → Data sources → Agent updates** shows installed/available builds and lets
an operator request the verified package shipped by the configured LanLens
server. Managed updates preserve registration/settings, verify fixed file
hashes and attempt rollback if installation fails. Older agents need one local
installer rerun to gain this management channel. See [agent updates](agent-updates.md).

During i-doit synchronization, LanLens resolves each discovered software title
against an existing `C__OBJTYPE__APPLICATION` object and writes the detected
version to the host's `C__CATG__APPLICATION.assigned_version` assignment. Just
like OS reconciliation, an ambiguous or missing match is not guessed; choose
the `create_missing` policy or create the application object in i-doit first.

### Outbound Linux agent

**Deep Scan → Agents → Install** with the system Linux generates the root/sudo installation command. The
systemd service uses outbound HTTPS with normal certificate verification and
rejects redirects during enrollment and reporting. It persists the enrolled MAC
instead of choosing a new identity when interface order changes. Existing
installations without a saved MAC recover their identity through the
authenticated server identity endpoint before submitting inventory.

The agent collects local OS, hardware, software, services and available
Docker/Podman, Proxmox VM/LXC, libvirt and Kubernetes inventory. Docker images
used by local containers are also exposed as Applications, using their image
name and tag/digest as the application and version. Optional
collectors run only when their tools are installed; command duration and output
are bounded. Hypervisor guest identity observations use the same host-linking
logic as SSH Deep Scan. Missing tools or failed observations do not delete stored
inventory. Kubernetes observations are limited to pod/container identity and
image information; secrets and environment values are not collected.

Interval or weekday/time plans can be managed locally or centrally. Use
`lanlens-agent status` for nonsecret service/last/next/version information,
`sudo lanlens-agent settings` for the interactive server/schedule wizard,
`sudo lanlens-agent sync --wait` to request inventory and wait for its result,
and `sudo lanlens-agent logs --follow` to follow diagnostics. The wizard masks
new tokens, confirms the draft before saving and preserves the existing
configuration if switching servers fails. Manual sync does not restart the
daemon. Service events also go to the journal and rotated local logs.

Linux supports the same central update action as Windows. A dedicated fixed
systemd update unit verifies and installs the package, checks the replacement
service and restores the previous files when needed. The 60-second control poll
runs independently of the inventory schedule. See the [Linux guide](linux-agent.md)
and [agent update guide](agent-updates.md) for permissions, status and recovery.

### Finding types

Findings are stored as key/value pairs grouped by `finding_type`:

| Type | Content |
|------|---------|
| `hardware` | CPU, RAM, disks, vendor, model, serial number |
| `os` | OS release, kernel version, hostname, uptime |
| `service` | Running systemd services (Linux) or Windows services |
| `container` | Docker/Podman containers, K3s pods |
| `hypervisor` | VM list from virsh/qm/pct |
| `vm_guest` | Enumerated VMs with MAC/IP where available |
| `audit` | Windows features, licensing, IIS, AD, DHCP, SQL Server |
| `software` | Installed packages/applications with version and publisher |

On Linux, a successful profile that includes OS data also copies the value from
`uname -r` into the device's dedicated **Kernel version** field. This makes the
current kernel visible in the normal device details and API without opening the
raw Deep Scan findings. The field remains manually editable, and a scan that
does not return a kernel value leaves the existing value unchanged.

### Hypervisor guest matching

When a hypervisor scan completes, LanLens attempts to match each discovered guest VM against known devices:

1. **MAC address match** (preferred) — compares guest MAC addresses from `virsh domiflist` against device MAC addresses in LanLens
2. **IP address match** (fallback) — compares guest IP addresses against device IP addresses in LanLens

Matched relationships are stored in `device_host_relationships` and displayed in the **Host / Guest** tab of both the host device and the guest device. Relationships are updated on each hypervisor scan (`last_confirmed_at` timestamp).

### Auto-scan scheduling

When `auto_scan_enabled` is set on a device, the deep scan scheduler (which polls every 60 seconds) will trigger a scan when `interval_minutes` has elapsed since `last_scan_at`. The scheduler ensures only one scan runs per device at a time.

### Security notes

- Credentials are encrypted using Fernet symmetric encryption. The key is derived from `SECRET_KEY` via SHA-256 and URL-safe base64 encoding.
- The `encrypted_secret` column is never returned by any API endpoint.
- All API endpoints require a valid session (HTTP-only cookie or Bearer token). For persistent REST integrations, set `LANLENS_API_TOKEN` to a random value of at least 32 characters and send it as `Authorization: Bearer <token>`. The token permits only GET/HEAD/OPTIONS requests by default. Set `LANLENS_API_TOKEN_READ_ONLY=false` only for an integration that genuinely needs write methods; the token has the authority of the first configured LanLens user and must be protected like an administrator credential. Generate a suitable value with `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`.
- The optional official MCP companion exposes a deliberately smaller, secret-free integration surface for Claude, Codex, ChatGPT and other MCP clients. It supports local stdio and authenticated Streamable HTTP, ships as `alexrosbach/lanlens-mcp`, and has a one-click Claude Desktop bundle. See [MCP companion](mcp.md) for setup, client examples, transports, and its double-gated metadata write tool.
- SSH credential tests and deep scans reject unknown or changed host keys. Put
  verified OpenSSH host-key entries in `/data/ssh_known_hosts` inside the
  container, or point `LANLENS_SSH_KNOWN_HOSTS` at another mounted file. Verify
  a new fingerprint out of band before adding it; do not blindly trust
  `ssh-keyscan` output from an untrusted network. A missing entry produces a
  clear host-key verification failure instead of silently trusting the host.

The SPA and API are served from the same origin, so browser CORS is disabled by
default. If a deployment intentionally hosts a separate trusted frontend, set
`LANLENS_CORS_ORIGINS` to a comma-separated list of exact origins such as
`https://lanlens-ui.example.com`. Do not use a wildcard for a credentialed
deployment.
- WinRM connections use NTLM authentication over HTTP (port 5985). For production use, consider enabling HTTPS (port 5986) on Windows targets and updating the session URL accordingly.

### New database tables (v1.4.0)

| Table | Purpose |
|-------|---------|
| `credentials` | Encrypted credential store |
| `device_deep_scan_config` | Per-device scan settings (one row per device) |
| `deep_scan_runs` | Audit trail of every scan execution |
| `deep_scan_findings` | Structured findings (hardware, OS, services, etc.) |
| `device_host_relationships` | VM-to-host relationships |

All tables are created automatically by the migration script on container start and are cascade-deleted when the parent device is removed.

### New columns (v1.4.1)

| Table | Column | Type | Description |
|-------|--------|------|-------------|
| `credentials` | `auth_method` | `VARCHAR(16)` | `password` (default) or `key` (SSH private key) |
| `devices` | `cmdb_id` | `VARCHAR(64)` | Unique CMDB identifier (e.g. `DEV-0001`), nullable |

### New tables (v1.4.1)

| Table | Purpose |
|-------|---------|
| `auto_scan_rules` | Global rules for automatic deep scans by device class |

---

## CMDB IDs

Each registered device can receive an automatically generated CMDB identifier. The format is `{PREFIX}-{NNNN}` where prefix and digit count are configurable in **Settings → System → CMDB IDs**.

- IDs are generated on first device registration and can be regenerated from Device Detail.
- Uniqueness is enforced by a database unique index; the generator retries up to 3 times on concurrent collision before returning HTTP 409.
- Prefix defaults to `DEV`, digit count defaults to `4` (e.g. `DEV-0001`).

---

## Scan Nodes (experimental)

Scan Nodes are an optional and currently **untested/experimental** way to cover segmented VLAN/site networks from one central LanLens instance.

- Central LanLens owns the UI, database, deduplication, device documentation and i-doit sync.
- A Scan Node is a small Docker container deployed inside a VLAN/site with host networking and `nmap -sn`.
- The node has no inbound API. It only needs outbound HTTPS to Central.
- Central generates the deployment command in **Settings -> Network -> Scan Nodes** with the central URL, node name and token.
- The generated Scan Node image reference should match the Scan Node build published for the LanLens version in use.
- Set `LANLENS_SCAN_TARGETS` to override the node's local auto-detected IPv4 CIDR.
- Set `LANLENS_SCAN_INTERVAL` to control the node loop interval; invalid values fall back to 300 seconds.
- If a node does not report MAC addresses, Central uses IP-only pseudo-identifiers. IP-only matches are intentionally conservative and must not overwrite an existing device with a real MAC address.

Operational notes:

- Test Scan Nodes in a controlled VLAN/site before production rollout.
- Avoid overlapping IP ranges unless devices can be matched by MAC or another stable identifier.
- Treat a lost node token like a credential leak and rotate it from the Scan Nodes UI.
- For prefilled i-doit tenants, keep `idoit_create_policy=match_only` during onboarding so unmatched Scan Node discoveries become `match_required` instead of creating duplicate CMDB objects.

See also:

- [Knowledge Base / FAQ](knowledgebase.md)
- [Quick Start](#quick-start)

---

## CMDB / i-doit Integrations (v1.5.0)

LanLens 1.5.0 adds two CMDB integration foundations:

- **i-doit integration**: configuration, JSON-RPC connection test, local mapping validation, per-device dry-run payload preview, object matching/create/update, scheduled sync and audit logs.
- **Generic CMDB REST**: authenticated inventory export, connector-neutral mapping/config endpoints, per-device dry-run/push, import preview and audit logs for REST-capable CMDB tools.

Security and operational boundaries:

- i-doit, webhook and generic CMDB REST URLs are validated before outbound requests.
- Self-hosted private LAN targets are allowed; loopback, link-local, multicast, reserved, unspecified and cloud metadata addresses are blocked.
- Outbound webhook, i-doit JSON-RPC and generic CMDB REST requests connect to the validated resolved address while preserving the original Host/SNI, reducing DNS-rebinding risk between validation and connect.
- Secrets are not returned in cleartext by config responses; configured flags or masks are returned instead.
- i-doit sync logs include the LanLens device display name, device ID and result details so operators can jump back to the device detail page from the UI. Match-only skips keep direct SYSID lookup attempts, candidate rejection reasons and fallback page counters in the log details.
- LanLens closes every authenticated i-doit JSON-RPC session after connection
  tests, SYSID lookups and synchronization so i-doit can release any object lock
  immediately. Installation-specific category validation failures are recorded
  as per-category warnings while accepted object/category changes remain
  synchronized.
- The optional **Settings → Inventory tools → Debug** section appears when **Debug tools** is enabled in **Settings → System → Features & advanced**. It can filter persistent troubleshooting logs by topic (`CMDB`, `i-doit` or all), text such as CMDB IDs/object IDs/hostnames and level (`Error`, `Warning`, `Info`, `Debug`, `Trace`) so failed sync attempts can be inspected without opening container logs.
- In `match_only` mode, LanLens still searches for an existing i-doit object before skipping. It uses stable identity hints in this order of confidence: stored object ID, manually stored i-doit SYSID, CMDB/inventory ID, MAC address, IP address, hostname and exact object title. Manual SYSID values are also matched when the i-doit tenant stores them in Accounting/Inventory fields together with a CMDB ID. If direct searches return no object, LanLens falls back to a bounded object-list scan and verifies the real SYSID, Accounting/Inventory, network-port MAC, IP or hostname categories before linking. The device detail page includes **Test SYSID** so operators can verify `SYSID -> object id` visibility before running a sync. Only unmatched devices stay in `match_required`; the policy only prevents creating new objects.

Default i-doit JSON-RPC field mapping writes the LanLens values that have reliable standard-category targets. In **Settings → CMDB → i-doit**, the visual field mapping editor is collapsed by default because larger category mappings can be noisy; expand it only when target fields need to be adjusted.

- hostname and IP address -> `C__CATG__IP`
- MAC address -> `C__CATG__NETWORK_PORT`
- vendor, model and serial number -> `C__CATG__MODEL`
- inventory number / CMDB ID -> `C__CATG__ACCOUNTING.inventory_no`
- purpose, description and notes -> `C__CATG__GLOBAL`
- operating system -> exact `C__OBJTYPE__OPERATING_SYSTEM` object lookup and
  `C__CATG__OPERATING_SYSTEM.application` assignment; the detected version is
  written to `assigned_version` and kernel details remain supplemental
  description text
- CPU, memory and drive findings -> their matching hardware categories when deep-scan data is available
- open-port and documented service records -> structured `C__CATG__NET_CONNECTIONS_FOLDER` entries using i-doit's listener fields (`protocol`, `protocol_layer_5`, `port_from`, `port_to`, and `description`)
- TLS certificate records -> structured `C__CATG__CERTIFICATE` entries using `common_name`, `expire_date`, `type`, and a consolidated `description`
- model manufacturers are attempted as i-doit Dialog+ values; installations that reject an unknown manufacturer retain the model while silently skipping that optional value
- container/software findings -> structured `C__CATG__APPLICATION` entries

Network listeners are identified by the complete transport protocol and port
range. A repeated sync updates only the matching listener; a newly discovered
port creates its own category entry.

The scan status and history APIs serialize scan-run timestamps using the
configured `TZ` offset. Persistent REST access reads `LANLENS_API_TOKEN` and
`LANLENS_API_TOKEN_READ_ONLY` directly from the container environment.

Passive discovery data is available as optional mapping sources too. `mdns_discovery`, `upnp_discovery` and `passive_discovery` can be mapped to an operator-chosen i-doit text/category field, and the full LanLens inventory summary includes mDNS and UPnP/SSDP observations when they are linked to the device.

Some i-doit fields such as responsible person, location and selected certificate/application attributes are object references or installation-specific dropdown values in standard i-doit data models, not plain text. LanLens sends the known plain fields and treats uncertain category fields as best-effort optional writes so an unsupported optional field does not block the whole device sync. Operators can still add explicit custom mapping entries once the target i-doit field is known.

Operating systems are handled as real i-doit software objects rather than as
free text. In `match_only` mode the matching Operating System object must already
exist in i-doit. LanLens first uses an exact title and then accepts harmless,
unambiguous variations such as vendor prefixes, `Linux`/`LTS`, edition labels and
point releases; it never guesses when multiple OS objects could match. With
`create_missing`, LanLens may create the detected OS title as
`C__OBJTYPE__OPERATING_SYSTEM` and then link it to the device. Repeated syncs
reuse the matching OS object and update the same device assignment instead of
appending duplicate description entries. Hardware drive and memory capacities
are sent in i-doit's GB unit, regardless of whether discovery reported bytes,
MB, GB or TB.

The built-in SQLite database uses WAL mode and a busy timeout. i-doit sync
releases its local write transaction before waiting for remote JSON-RPC calls,
so other dashboard/API requests can continue writing while a CMDB operation is
in progress.

### Editable i-doit CSV Export (v1.5.2)

LanLens 1.5.2 adds a reviewed CSV export for i-doit. In **Settings → CMDB → i-doit**, use **Load export preview** to build rows from the current inventory, adjust fields in the table, untick rows that should not be included, and download the CSV.

This workflow is deliberately file-based and does not call i-doit JSON-RPC. It is useful when operators want an AutoDoku-style review step before import, or when the i-doit environment expects CSV reconciliation instead of automated writes.

The export can include SNMP-derived identity context when SNMP targets have been polled through **Settings → Network → SNMP targets and switch topology**:

- `SNMP-Switch`
- `SNMP-Port`
- `Identity Confidence`

It also includes `mDNS`, `UPnP/SSDP` and `Passive Discovery` columns when passive-discovery observations match the device by current IP, historical IP or MAC address.

These fields make reconciliation easier in prefilled CMDB environments because a device can be checked against the physical switch port where its MAC address was last seen, instead of relying only on hostname, IP address or stale object IDs.

## SNMP Targets And Switch Topology

LanLens can register SNMP v1, v2c and v3 profiles for common SNMP network devices, then poll inventory from the container using `snmpwalk`. Vendor detection recognizes common Cisco/Meraki, UniFi/Ubiquiti, Sophos, Juniper, MikroTik, Fortinet, Aruba/HPE, Netgear, TP-Link, D-Link, Zyxel, pfSense and OPNsense identities from `sysDescr`/`sysObjectID`, while unsupported agents still fall back to generic SNMP handling. SNMP targets do not have to be switches: routers, firewalls, printers and other SNMP agents can be scanned for system identity, and interface inventory is stored when IF-MIB is available. Switch-port endpoint topology is populated only when a target exposes bridge forwarding tables. IP-scan-only devices can still be linked to an SNMP target by matching the device IP to the SNMP target host, and recognized switch/router/firewall/AP identities with interface inventory can promote an unknown linked device class to the matching class. The SNMP inventory stores:

- switch system name, description and object ID
- interface index, name, description, alias, status, speed and physical address
- bridge forwarding table entries, mapped back from MAC address to interface index where the switch exposes BRIDGE-MIB or Q-BRIDGE-MIB mappings
- detected vendor context from `sysObjectID` and `sysDescr`

Existing SNMP targets can be edited inline in **Settings -> Network Discovery -> SNMP targets and switch topology**. Name, host/IP, assigned profile and enabled state can be changed without deleting learned interface or MAC-table data. The same card can optionally poll enabled SNMP targets in the background at a configurable interval from 1 to 1440 minutes.

Routers, firewalls and some switches may expose IF-MIB without a BRIDGE-MIB or Q-BRIDGE-MIB MAC table. In that case LanLens keeps the interface inventory and returns a completed poll. Missing bridge tables stay visible in the poll diagnostics but are treated as optional context, not as the target's latest error.

SNMP poll troubleshooting details are stored on each target after every manual or background poll and can be opened from the target row's **Details** action. The detail includes the target host/port, target name, selected profile name, SNMP version and SNMPv3 security mode without exposing community strings or passwords. It also lists each attempted SNMP step, the OID used, whether it succeeded, how many rows were returned, and which optional IF-MIB or BRIDGE-MIB/Q-BRIDGE-MIB step failed or was unavailable. Failed polls still surface a compact latest-error badge in the table, while successful polls with optional MIB gaps keep those gaps in the details dialog instead of marking the target as failed.

SNMP data is most useful when the router, firewall, access point or switch exposes IF-MIB, EtherLike-MIB and, for endpoint mapping, bridge forwarding tables. For common SNMP-capable devices, expect the first poll to show system identity, vendor detection and interface inventory. If the device also exposes BRIDGE-MIB or Q-BRIDGE-MIB MAC tables, LanLens can map known device MAC addresses to the learned interface and VLAN. If it does not expose those tables, LanLens still records the target and interfaces, and the SNMP target is shown on the matching device detail page when the SNMP target is explicitly assigned to the device or when its host/IP matches the device IP. Endpoint-to-port topology remains empty until a switch that exposes MAC tables is polled.

SNMP interface polling also stores real-port statistics when the device exposes the related IF-MIB and EtherLike-MIB counters: speed, admin/oper status, unicast/non-unicast packet counters, discards, errors, unknown protocols, CRC/FCS/alignment errors, collisions and frame-too-long fragment counters. Starting with the second valid sample, LanLens calculates inbound/outbound packets per second plus errors, discards and combined Layer-1 errors per minute. A counter reset or wrap produces no rate for that interval, avoiding false negative or extremely large trends. The device detail switch-port hover details show both the current counters and these rates. The switch-port grid accepts common physical interface naming from multiple vendors such as Ethernet, GigabitEthernet, ge/xe/et, ether, port, SFP/QSFP, WLAN/radio, WAN/LAN, PPP and serial names. It filters common virtual interfaces such as loopback, VLAN/SVI, tunnel, bridge, LAG/bond/team, management, stack and port-channel rows so the visualization focuses on real switch/router/firewall/AP ports.

![SNMP switch-port packet-rate trends](screenshots/lanlens-snmp-counter-trends.png)

Custom SNMP queries extend the fixed switch/interface polling for heterogeneous environments. In **Settings -> Network Discovery -> SNMP targets and switch topology**, operators can add arbitrary numeric OIDs as scalar reads or table walks, assign a target tag, choose a value type and keep the latest values per SNMP target. A target tag matches `*`, the linked device class, linked device vendor, detected SNMP vendor key/label or the target name/system name. This covers practical profiles such as `switch` interface extras, `printer` toner/status OIDs or `UPS` battery/runtime OIDs without polling every custom OID against every SNMP device. Custom queries run when the existing manual or background SNMP poll runs, and can also be triggered from the target row with **Custom OIDs**.

![SNMP target settings with learned network device identity](screenshots/lanlens-snmp-targets-settings.png)

When an SNMP target is linked to a LanLens device and the poll returns interfaces, the device detail page shows a switch-port visualization. Each real interface is rendered as a port tile: green means active or carrying learned endpoints, grey means inactive or empty. Hovering a tile shows the interface, status, speed, CRC errors, collisions, fragments, cast packet counters, discard/error counters and learned device/MAC/VLAN context when bridge tables are available; unlabeled endpoints show the MAC once with any VLAN context. Clicking a tile with a matched LanLens device opens that device detail page. Interface-only targets still show their SNMP port inventory with empty endpoint labels so troubleshooting remains possible even when BRIDGE-MIB/Q-BRIDGE-MIB is unavailable.

MAC tables identify known LanLens devices by MAC address and attach switch/port/VLAN context to those devices. A valid unicast MAC that is not yet in the inventory is added as an offline, MAC-only SNMP discovery, including its OUI vendor when known. This makes endpoints in another VLAN visible even when the LanLens host cannot discover them with local ARP. A bridge forwarding table does not provide an endpoint IP address or subnet; enriching these MAC-only devices with IP data still requires IP-MIB/ARP-style evidence from the VLAN gateway/L3 switch or an explicit routed/Scan Node target. LanLens does not infer a routed subnet from a VLAN number alone.

![SNMP-discovered MAC-only VLAN endpoint in Network Topology](screenshots/lanlens-snmp-vlan-discovery.png)

![SNMP poll diagnostics without exposed credentials](screenshots/lanlens-snmp-poll-diagnostics.png)

The API surface is available under `/api/snmp`:

- `GET /api/snmp/profiles`
- `POST /api/snmp/profiles`
- `DELETE /api/snmp/profiles/{profile_id}`
- `GET /api/snmp/switches`
- `POST /api/snmp/switches`
- `PUT /api/snmp/switches/{switch_id}`
- `DELETE /api/snmp/switches/{switch_id}`
- `POST /api/snmp/switches/{switch_id}/poll`
- `GET /api/snmp/custom-queries`
- `POST /api/snmp/custom-queries`
- `PUT /api/snmp/custom-queries/{query_id}`
- `DELETE /api/snmp/custom-queries/{query_id}`
- `POST /api/snmp/switches/{switch_id}/custom-queries/poll`
- `GET /api/snmp/custom-results`
- `PUT /api/settings/snmp-poll`
- `GET /api/snmp/switches/{switch_id}/interfaces`
- `GET /api/snmp/devices/{device_id}/ports`
- `GET /api/snmp/topology/endpoints`
- `GET /api/snmp/devices/{device_id}/identity`

SNMP community strings and SNMPv3 credentials are stored in the application database and masked in API responses. Protect the database volume accordingly. LLDP/CDP/STP passive capability classification and OSPF/HA topology hints are available through passive discovery; the topology API only links passive relationships when both endpoints already exist as LanLens devices.

---

## External Database (MariaDB / PostgreSQL)

Set the `DATABASE_URL` environment variable to use an external database instead of the built-in SQLite file. The drivers for PostgreSQL, MariaDB and MySQL are included in the image. An external database is recommended for large installations, for example more than a few hundred agents.

Example PostgreSQL compose setup (with bridge networking; with `network_mode: host` use `127.0.0.1` and publish the port of the database):

```yaml
services:
  lanlens:
    image: alexrosbach/lanlens:<chosen-tag>
    environment:
      DATABASE_URL: postgresql://lanlens:yourpassword@postgres:5432/lanlens
    volumes:
      - lanlens_data:/data
    depends_on:
      - postgres

  postgres:
    image: postgres:17
    environment:
      POSTGRES_DB: lanlens
      POSTGRES_USER: lanlens
      POSTGRES_PASSWORD: yourpassword
    volumes:
      - postgres_data:/var/lib/postgresql/data

volumes:
  lanlens_data:
  postgres_data:
```

Keep the `/data` volume: it contains the key that decrypts stored credentials, and the HTTPS certificate. Characters such as `@`, `:` or `/` in the password must be URL-encoded.

Example MariaDB compose setup:

```yaml
services:
  lanlens:
    image: alexrosbach/lanlens:<chosen-tag>
    environment:
      SECRET_KEY: your-secret-key-here
      DATABASE_URL: mariadb://lanlens:yourpassword@mariadb:3306/lanlens
    depends_on:
      - mariadb

  mariadb:
    image: mariadb:11
    environment:
      MYSQL_ROOT_PASSWORD: rootpassword
      MYSQL_DATABASE: lanlens
      MYSQL_USER: lanlens
      MYSQL_PASSWORD: yourpassword
    volumes:
      - mariadb_data:/var/lib/mysql

volumes:
  mariadb_data:
```

Connection string formats:

| Database | Format |
|---|---|
| PostgreSQL | `postgresql://user:pass@host:5432/dbname` |
| MariaDB | `mariadb://user:pass@host:3306/dbname` |
| MySQL | `mysql://user:pass@host:3306/dbname` |
| SQLite | Use `DB_PATH`, not `DATABASE_URL` |

When `DATABASE_URL` is set:
- LanLens creates and upgrades the tables itself. Upgrades are tested with SQLite, PostgreSQL and MariaDB.
- The previous spellings `postgresql+psycopg2://` and `mysql+pymysql://` continue to work.
- The database export endpoint returns HTTP 400 (SQLite-only feature).
- **Settings → Database** shows which database is in use.

| Variable | Default | Purpose |
|---|---|---|
| `DB_POOL_SIZE` | 10 | Permanently open connections |
| `DB_MAX_OVERFLOW` | 40 | Additional connections under load |
| `DB_CONNECT_TIMEOUT_SECONDS` | 60 | How long LanLens waits for the database at startup |

### Move from SQLite

1. Update LanLens and start it once with SQLite, so the existing database has the current structure.
2. Stop LanLens and create a backup of the `/data` volume.
3. Create an empty database. Do not start LanLens with it yet.
4. Copy the data with the same LanLens image. Adjust the volume, network and connection:

   ```bash
   docker run --rm --entrypoint copy-database \
     -v lanlens_data:/data --network lanlens_default \
     -e DATABASE_URL="postgresql://lanlens:yourpassword@postgres:5432/lanlens" \
     alexrosbach/lanlens:<chosen-tag> --source /data/lanlens.db
   ```

5. Add `DATABASE_URL` to the LanLens service and start it with the same `/data` volume.

The command never changes the SQLite file and refuses a target that already contains data. It compares the number of rows and either copies everything or nothing. IDs stay the same, so agents continue reporting without reinstallation. Very old databases can contain references to deleted entries; the command lists what it adjusted. To go back, remove `DATABASE_URL` again.

### Backup

Use the tools of the database:

```bash
# PostgreSQL
docker exec postgres pg_dump -U lanlens -Fc lanlens > lanlens.dump
docker exec -i postgres pg_restore -U lanlens -d lanlens --clean --if-exists < lanlens.dump

# MariaDB
docker exec mariadb sh -c 'mariadb-dump -ulanlens -p"$MYSQL_PASSWORD" lanlens' > lanlens.sql
```

Back up the `/data` volume as well.

---

## SSH Key Authentication

Credentials of type `linux_ssh` support two authentication methods:

| `auth_method` | Secret content | Notes |
|---|---|---|
| `password` (default) | SSH password | Standard password-based SSH login |
| `key` | PEM private key (RSA, Ed25519, ECDSA) | Key stored Fernet-encrypted; supports Paramiko's current secure key types |

Select the auth method in the Credential Modal. The private key is stored encrypted and never returned by the API.

---

## UI Languages

The frontend supports four languages, switchable via the TopBar toggle or the Settings page:

| Code | Language |
|------|----------|
| `en` | English |
| `de` | Deutsch |
| `it` | Italiano |
| `zh` | 简体中文 |

---

## Export & Import

**Settings → System → Export & Import** provides:

| Action | Endpoint | Description |
|--------|----------|-------------|
| Export Settings | `GET /api/admin/export/settings` | Downloads all settings as a JSON file |
| Export Database | `GET /api/admin/export/database` | Downloads the SQLite `.db` file (SQLite only) |
| Import Settings | `POST /api/admin/import/settings` | Uploads a previously exported settings JSON |

All admin endpoints require a fully set-up account (`force_password_change = false`).

---

## Development Notes

### Backend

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

### Frontend

```bash
cd frontend
npm install
npm run dev
```

### Build

```bash
docker compose up -d --build
```

The Docker build compiles the React frontend, stamps build metadata into the frontend and backend app files, installs backend dependencies, renders nginx configuration at startup, applies database migrations, and starts nginx plus FastAPI in one container.

### Versioning

LanLens follows Semantic Versioning. The app version is shown in the UI and via `GET /api/health`. Detailed release history lives in [CHANGELOG.md](../CHANGELOG.md), and release-based update checks depend on populated GitHub Releases.
