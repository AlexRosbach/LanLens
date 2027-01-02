# Changelog

User-facing changes are grouped by release. Changes in 1.7.0 are compared with
[the published 1.6.1 release](https://github.com/AlexRosbach/LanLens/releases/tag/v1.6.1).

## 1.8.1 — unreleased

The new pages are off by default. Turn them on under **Settings → Features**.

### Fixed: QNAP host on `br0` still missing in 1.8.0

- LanLens finds its own host again when container networks add default routes to
  other routing tables. `netifaces` then reports no default gateway at all; the
  default interface is now read from the main routing table instead (#132).
- A `/32` address such as a macvlan shim is only used as the identity of the
  host if no other address lies in the scan range.
- The scan log names the interface and address used for the host. The debug log
  also shows where the default interface came from.
- Entries left over from other addresses of the LanLens host, such as the
  macvlan shim or a container bridge, no longer stay online forever: the host
  answered its own ping. They now go offline after the normal grace period.
  Nothing is deleted. Entries with a field you filled in, such as name, purpose
  or location, are still pinged; a CMDB ID alone does not count.

### New: Certificates and cryptographic inventory

- Agents and Deep Scans read the public certificates of a server: the Windows
  stores *Personal*, *Web Hosting* and *Remote Desktop*, and the usual
  certificate directories on Linux. Private keys are never read (#191, #195).
- LanLens can also read the certificates offered on open TLS ports, on request
  or once a day. The same certificate on one device is listed once.
- **Certificates** shows all of them with expiry, issuer, key and location, and
  can send a reminder 30 days before, 7 days before and after expiry.
- All certificates of a device can be transferred to i-doit. This is a separate
  switch; existing entries are recognized by thumbprint and not duplicated.
- **Certificates → Encryption** lists keys, signatures, protocols, ciphers and
  crypto libraries in use, marks outdated ones, and exports the inventory as a
  CycloneDX 1.6 CBOM. **Missing data** names devices without data (#192).
- Agents must be updated to 1.8.1 to report certificates.

### New: Device type estimates

- LanLens estimates the type of unknown devices from vendor, name, open ports,
  LLDP/CDP, mDNS/SSDP, DHCP and SNMP, with a probability and the reasons. You
  confirm, reject or correct it; documented types are never changed (#131).
- Applying very certain estimates automatically is optional and only affects
  devices whose type is still *Unknown*.

### New: Traffic analysis

- LanLens receives NetFlow v5/v9, IPFIX and sFlow v5 from switches and firewalls
  you enter, and shows who talks to whom, a dependency map and the traffic over
  time (#85).
- Addresses outside your network are stored as *Internet* only, unless you turn
  that on. Data is removed after 30 days by default.

### New: AI analysis

- A language model can look for unusual changes, gaps in the topology or
  connections between notifications. Ollama and other local servers work
  without sending anything outside; OpenAI needs an additional switch (#96).
- Names and addresses are replaced before sending by default. A preview shows
  exactly what is sent, and answers without evidence are discarded.

### New: Sort tables by column header

- Click a column header to sort ascending, click again for descending and a
  third time for the original order. Numbers in names, versions and IP addresses
  are compared by value, and empty values stay at the end (#193).
- Installed agents, patches, applications and the VMware inventory are sorted
  across all pages, not only the page shown. The REST calls accept `sort` and
  `direction` for this.
- Input forms such as field mappings and the editable i-doit export keep their
  fixed order.

### Changed

- The vCenter field settings can be reset to their defaults (#143).
- The MCP companion can read certificates, the cryptographic inventory, device
  type estimates and communication relations.

### Maintenance: Dependencies

- Integrated the January dependency updates for the backend, frontend and MCP
  companion, including Node 26 for the Docker builds (#215–#219).
- Python 3.14 and newer use python-nmap 0.8.3 or later; older Python versions
  retain the compatible 0.7 series.
- With bcrypt 5, existing local passwords continue to work. Newly created or
  changed local passwords must fit within 72 UTF-8 bytes; longer passwords
  return a validation error instead of being silently truncated.

## 1.8.0 — 2026-12-18

### New: User management, LDAP and Microsoft Entra ID

- Turn on user management, LDAP / Active Directory and Microsoft Entra ID
  separately under Settings → Features. Each one only exposes its settings,
  API routes and sign-in option while it is enabled.
- Create, edit, deactivate and reactivate local accounts and assign the roles
  administrator, operator or viewer. The backend enforces roles on every
  request, so deactivation and role changes take effect immediately.
- Sign in with directory credentials (LDAP/LDAPS/StartTLS, optional nested AD
  groups) or with “Sign in with Microsoft” (OIDC with PKCE). Directory groups
  or Entra app roles map to LanLens roles.
- A successful connection or sign-in test is required before directory sign-in
  can be switched on. Secrets are stored encrypted and never returned.
- Local administrator sign-in always remains available. The last active local
  administrator cannot be removed, and `reset-password` restores the `admin`
  account in an emergency.
- An access audit log records user lifecycle and sign-in configuration changes
  without secret values.

### New: Patch history for Linux and Windows

- See which updates were installed on a device, and when, under **Device → Patches**: Debian/Ubuntu apt history (including rotated logs), rpm
  installation times on RHEL-family and SUSE systems, and the Windows Update
  history with `Get-HotFix` as a fallback. The view shows the last patch, patches
  in the last 30 and 90 days, failed installations and whether a reboot is
  required.
- Collected by SSH and WinRM Deep Scans and by the Linux and Windows Agents
  without new permissions. Defender signature updates are left out. A collector
  that is unavailable never deletes the existing history.
- New patches appear in the device change timeline.
- Turn on **Patches** under Settings → Features to see patches across all devices,
  below Applications and with the same grouping, filters and drill-down: which
  patch or KB, on which devices, when and with what result.
- The i-doit field mapping is grouped and has its own **Patches** section with
  nine fields, including last patch, pending reboot, failed patches, KB numbers
  and the patch list.
- Optionally write each new patch to the logbook of the linked i-doit object
  (**Settings → CMDB → i-doit**). Entries are transferred once; when the option is first
  enabled, only the 25 most recent entries per object are transferred.
- Map the new *Patch status (summary)* and *Last patch date* sources to fields of
  an i-doit custom category. LanLens keeps one row of a custom category up to
  date.
- Upgrade note: agents pick up the new collector with their next update. The
  database migration adds `idoit_device_sync.patch_logbook_state`.

### New: Staggered agent reports and gradual agent updates

- Agents keep their schedule, but ask LanLens before collecting inventory.
  LanLens lets a limited number report at the same time, overall and per
  segment, and tells every other agent when to ask again. The queue survives a
  LanLens restart.
- **Deep Scan → Agents** lists every installed agent with schedule, last report,
  version and update state. Search and filter the list, edit one agent, or
  select several (also all matches across pages) to change their schedule,
  update or disable them together.
- The same page contains the limits, the random start delay, the slot
  lifetime and the retry limit, together with an estimate of how long a full
  round takes. A segment can have its own limit, for example 1 for a site
  behind a slow VPN link.
- A failed report is repeated the same day with increasing delays. Previously
  an agent with a fixed time only tried again on its next scheduled day.
- Update all outdated agents from **Deep Scan → Agents**, gradually and
  optionally starting with a small test group. Each request, download,
  installation, failure and rollback is recorded in the change history of the
  device.
- Upgrade note: agents need the version included here to take part in the
  queue. Older agents keep reporting directly at their scheduled time and are
  marked as not queue-capable. New agents also work with older LanLens servers.
- The database migration adds the table `agent_report_slots`, the column
  `segments.agent_report_limit` and five columns in `windows_agents`.

### Changed: Device page and patch page

- The device page is divided into overview, hardware, software, patches,
  network, history and data sources instead of one long page. The overview
  names what needs attention, such as a pending restart or an agent update.
- Editing opens next to the page. Archiving and deleting are under **More
  actions**. Installed software can be searched, the history filtered.
- The patch page shows how many devices were patched in the period, have
  failed patches that are still missing, or need a restart. Devices with
  problems come first.
- A port scan no longer appears to run forever in time zones east of UTC.

### Changed: Deep Scan section

- Deep Scan now has four pages: an overview, agents, agentless scans and
  VMware. The overview shows what needs attention and where the data comes from.
- Agents: one list with search, filters and bulk changes, a guided
  installation that shows which servers enrolled, update distribution with the
  agents that need help, and reporting limits including each location's own.
- Agentless scans: rules show how many devices they cover and how the latest
  scans ended. Credentials show where they are used and can be tested.
- VMware: the inventory can be searched and filtered; field mapping, connection
  and schedule have their own pages.
- Addresses of the previous tabs still work.

### Added: Complete data via the REST API

- `GET /api/inventory/export` returns complete device records in pages,
  including software, patches, agent and all Deep Scan findings.
- Integration tokens can also read agents, scan nodes, auto-scan rules, plugins
  and the i-doit/CMDB logs. Credentials and administration stay excluded.
- Lists that were cut off at a limit accept `offset` and state the total in the
  `X-Total-Count` header.

### Fixed: Wrong or invented values in i-doit

- CPU clock speeds no longer appear as `0 GHz` or `2.5 THz`. LanLens always sends
  value and unit together, finds the GHz unit in more i-doit versions and
  corrects wrong entries at the next sync. Remaining warnings name the cause.
- Memory types such as DDR3 were a misread firmware number. LanLens now sends
  the real type or leaves the field empty, and removes the wrong value.
- Virtual machines have one memory entry with the total instead of emulated
  modules. Module entries LanLens created earlier are archived in i-doit.
- Missing information stays missing: placeholders such as `Unknown`, clock
  speeds of 0 and core counts derived from logical processors are not
  transferred. Sizes such as `16Gi` are converted to GB.
- Linux systems with a non-English language report CPU and memory correctly.

### Fixed: Repeated certificates in i-doit

- An existing certificate is recognized again when i-doit returns the expiration
  date in another notation (for example `01.07.2026`), as an object or not at
  all. Previously every sync could create the same certificate again.
- Copies created by earlier versions can be found and archived under **Settings →
  CMDB → i-doit → Duplicate certificates in i-doit**. The search lists them
  first; the oldest entry stays, and manual entries are never touched.

### Fixed and extended: Hardware from VMware

- Memory and guest operating system of VMs are read from vCenter 7 and 8 again.
  LanLens looked for another spelling of these two fields.
- VMs: CPU sockets and cores, network adapters with type and network, storage
  controllers, firmware, Secure Boot, vTPM, hardware version, VMware Tools
  version, passed-through devices and thin or thick disks.
- ESXi hosts: manufacturer, model, serial number, processors, memory, BIOS,
  ESXi version, network adapters and local disks. Previously LanLens read no
  hardware of hosts at all.
- Hosts are also linked to a device through their management adapter when the
  name in vCenter differs from the host name in LanLens.
- The values appear on the device page, in the VMware inventory, in the REST API
  and in the i-doit export. Seven new VMware fields can be mapped to i-doit.

### Fixed: Application matching

- `7-Zip 26.01 (x64 edition)` and titles with a language such as `(x64 de)` match
  their application.
- Container images match the application they contain: `alexrosbach/lanlens` →
  LanLens, `n8nio/n8n` → n8n, `pihole/pihole` → Pi-hole.

### Fixed: Umlauts in the change timeline

- The Windows Agent delivers umlauts correctly on every system language.
  Existing timeline entries and reports from agents that are not updated yet
  are repaired for display.

### Fixed: PostgreSQL and MariaDB

- The Docker image now includes the drivers for PostgreSQL, MariaDB and MySQL.
  They were missing although the documentation described both databases.
- Upgrades of an existing PostgreSQL database no longer fail because of
  SQLite-only column types, and missing indexes are added.
- Findings larger than 64 KB, such as long software lists, can be stored in
  MariaDB and MySQL.
- `copy-database` moves an existing SQLite inventory, including agent
  registrations and history, to an empty external database.
- LanLens waits for a database that is still starting and reports connection
  problems without showing the password. The connection pool is configurable.

### Fixed: `reset-password`

- The command stopped with “passlib is not installed” in the Docker image. It
  works again, now also with an external database.

### Maintenance: Dependencies

- Frontend: react-hot-toast 2.6.1, PostCSS 8.5.35 and the Vite React plugin
  6.3.1.
- MCP server: MCP SDK 2.5.0 (client and server), `@hono/node-server` 2.1.12 and
  Node type definitions 26.6.12. The SDK adds `@opentelemetry/api` as a new
  dependency.
- Backend: raised minimum versions of FastAPI (0.168.1), Uvicorn (0.57.0), HTTPX
  (0.29.0), APScheduler (3.11.3) and pydantic-settings (2.16.4).

### Fixed: QNAP host discovery on `br0`

- Detect a QNAP/QTS host on its LAN-facing `br0` bridge when that bridge owns
  the default route and is inside the configured scan range. Internal bridges
  remain excluded, so container-only interfaces cannot become the host identity.

## 1.7.0 — Build 20261206.0002

### New: Applications inventory and i-doit catalog visibility

- Browse installed applications across the inventory, group them by application
  or device, and drill down to individual versions and installations.
- Expand an application row inline to see the installed device, version,
  architecture and i-doit outcome directly.
- Combine application, publisher, version, architecture, device, device-class
  and collection-source filters.
- See whether an application exists in the configured i-doit catalog, filter by
  catalog status, and refresh the catalog comparison without creating objects
  or synchronizing device assignments. Catalog membership and successful device
  synchronization are shown separately.
- Use application catalog status in saved Custom Dashboard filters and columns,
  and retrieve the same information through the REST API.

### New: Linux Agent and central agent updates

- Install a Linux outbound inventory agent for software, operating system,
  hardware and supported container/virtualization inventory over HTTPS.
- Discover Docker container images in Linux agent software inventory, so
  containerized applications appear in Applications with image name and tag.
- Manage Linux agent settings, server connection, synchronization and logs from
  the CLI; choose intervals or weekdays and a time.
- Allow a self-signed LanLens certificate explicitly and per server origin for
  Linux agent installation, reporting, settings polling and managed updates.
- Roll out Windows and Linux agents with reusable installation tokens, choose a
  one-year or no expiry, see usage counts and revoke tokens without disrupting
  agents that are already enrolled.
- Disable an individual Windows or Linux agent from **Device → Data sources →
  Disable agent**. Stored inventory and other agents are kept; reusable tokens
  created before the revocation cannot restore the same device, so recovery
  uses a fresh installation token.
- Request Windows and Linux agent updates per device from LanLens. View the
  installed/available version and update progress. Updates preserve registration
  and settings, verify package contents and support rollback after a failed
  installation.

### Improved: Windows Agent management

- Manage the existing Windows Agent from native tray **Status**, **Settings**
  and **Logs** views, with connection testing and manual synchronization.
- Change the target server, choose local or central schedule management and use
  interval or weekday/time schedules. Server changes preserve the working
  registration until the replacement connection has been saved successfully.
- See the agent's reported schedule and owner in LanLens. Locally managed
  schedules are clearly identified.
- Rerun the installer to update or repair an existing installation, and remove
  the agent through Windows Settings.

### New: VMware discovery

- Discover vCenter and standalone ESXi hosts, virtual machines, virtual disks,
  custom attributes and vCenter tag categories without guest credentials.
- Match VMware observations to existing devices conservatively; conflicting
  identities remain separate from confirmed device associations.
- Prefer valid VMware CPU, memory and disk data while retaining guest inventory
  as fallback and exposing the original collection sources.
- Map selected custom attributes and tag categories into documentation fields.
  Optionally import or write an i-doit SYSID through a selected custom attribute.
- Schedule VMware discovery by interval or weekdays/time.
- Treat a uniquely matched VM that VMware reports as powered on as online, even
  when the network scan cannot reach it. The gap is recorded once in the device
  timeline, and Connection Info shows whether VMware, an inventory agent or the
  network scan currently confirms reachability.

### Improved: i-doit integration

- Require HTTPS for every authenticated i-doit request; plain HTTP is rejected
  before credentials are sent. Certificate and hostname verification is on by
  default. Isolated installations with a self-signed certificate can opt in to
  **Settings → CMDB → i-doit → Connection → Skip TLS certificate verification
  (insecure)**, which applies to the i-doit connection only.
- Reconcile application assignments by application object and update the
  observed version instead of adding a duplicate assignment on every sync.
- Optionally let LanLens take over duplicate matching inventory rows, including
  manually maintained ones, by updating one stable row instead of skipping the
  entry as ambiguous. Other rows are kept.
- Establish missing per-application evidence once for unchanged devices, so
  earlier successful syncs no longer leave catalog and assignment states
  permanently unknown.
- Match installed applications to i-doit application objects whose title adds
  a technical role to the product name, such as “Openfire 4.7.5” to
  “Openfire XMPP-Server”. Only a unique match with a protocol or service
  qualifier counts; exact titles still take precedence.
- Assign Windows Server Standard like the other editions: the agent caption
  “Microsoft Windows Server 2019 Standard” links the “Windows Server 2019”
  operating-system object and records “Standard” in its variant field. Catalogs
  with a separate “… Standard” object keep matching that object.
- Keep saving the remaining model fields, such as the serial number, when the
  model manufacturer cannot be looked up in i-doit, and show the reason.
- Export CPU clock speeds in GHz again. LanLens now resolves the GHz entry of
  the i-doit frequency-unit dialog instead of sending a fixed ID, which some
  i-doit installations displayed as THz. Existing CPU entries are corrected on
  the next sync; if the unit cannot be resolved, the clock speed is left
  unchanged and the sync log explains why.
- Leave the installation date of new operating-system assignments empty.
  LanLens does not know when an operating system was installed, so new
  assignments no longer receive the sync date. Existing assignments keep their
  installation date.
- Start several manual i-doit syncs at once: further device or bulk syncs now
  wait their turn and run one after another instead of failing with "Another
  manual i-doit sync is already running".
- Reorganize the i-doit and VMware settings into focused sections.

### New: saved Custom Dashboards

- Create reusable device filters and saved dashboards with selected columns,
  application filters, i-doit SYSIDs and up to 5,000 results.
- Find devices by application catalog membership and retrieve saved views through
  the REST API for integrations such as n8n.

### Improved: REST API and integrations

- Generate named integration tokens in **Settings → API & integrations**, choose
  an expiry and permissions, view last use, and revoke individual tokens.
- Enable or disable external token access under **Settings → Features**.
- Read inventory through scoped API tokens; grant scan-trigger permission
  separately when an automation needs to start an existing scan workflow.
- Discover supported integration calls, parameters and JSON response schemas.
- Add REST API and n8n guides, complete call references, expected JSON responses,
  error handling, pagination and importable workflow examples to the Wiki.

### Fixes and usability

- Export the full accepted software inventory to i-doit instead of silently
  stopping after the first 500 application/version assignments.
- Preserve the last software observation when collection fails or exceeds the
  accepted inventory limits.
- Distinguish skipped, partial and failed i-doit synchronization. Intentional
  skips have neutral styling, warnings are amber and actual errors remain red.
- Keep VMware CPU assignments stable across virtual CPU changes, merge compatible
  software aliases and match container images without creating catalog objects.
- Name container applications correctly when an image reference contains both a
  tag and a digest, keep registry ports, and render single-container JSON
  observations like arrays and JSON Lines.
- Fix AXFR synchronization for devices with several DNS addresses. Each A, AAAA
  or PTR address is kept as its own observation instead of failing the sync
  with a database uniqueness error (#144).
- Keep a device's displayed name stable when DNS returns several names. A
  linked VMware VM name, an active inventory agent or a successful WinRM deep
  scan takes precedence over reverse-DNS and scan names; DNS names remain
  available as evidence.
- Mark several selected dashboard devices as no longer new in one step.
- Show agent inventory reports and detailed inventory findings in a dedicated
  **Inventory changes** category in Changes and in the audit export filter.
- Apply current operating-system security updates to the LanLens and MCP
  container images during the build.
- Apply agent schedule changes reliably, handle daylight-saving transitions,
  preserve enrollment identity and harden installation permissions and recovery.
- Keep VMware schedules across restarts, retire obsolete automatically managed
  host links and retain support for older endpoints through SOAP compatibility.
- Validate dashboard filters by field type, preserve exact/literal text matching,
  handle empty values consistently and normalize editor date input to UTC.
- Keep routine settings focused, with advanced modules enabled under Features.
- Group Settings into four primary areas with contextual sub-navigation, so
  operational, lifecycle, integration and diagnostic controls stay reachable
  without competing in one crowded strip.

### Upgrade notes

- Keep the persistent data volume and back it up before replacing the container.
  Database migrations run automatically on startup. On SQLite, the DNS-name
  table is rebuilt once to support several addresses per AXFR name.
- i-doit connections must use an `https://` URL. Prefer a trusted certificate;
  use the i-doit-only option to skip certificate verification only for an
  isolated installation with a self-signed certificate.
- Windows agents installed from an older release need one local installer run
  before they can receive subsequent updates from LanLens. Active registration
  and inventory are retained. The Linux Agent is new in this release.
- Enable Applications, Custom Dashboards, VMware and the REST API as needed in
  Features. Existing environment-based API token configuration remains supported;
  the REST API feature switch also controls that token's access.
- Switching preferred hardware to VMware does not guess which old guest memory
  or disk entries can be deleted from i-doit. Review existing category rows when
  changing sources.

## 1.6.1 — Build 20261123.0004

- Added outbound Windows inventory-agent enrolment with revocable, expiry-controlled installation tokens and an admin PowerShell installer generated in Deep Scan settings.
- Added installed-software/version inventory to Linux and Windows deep scans and to the device findings UI.
- Improved i-doit operating-system reconciliation against existing OS objects and corrected exported drive capacities to GB.
- Synchronize discovered software as versioned assignments to existing i-doit Application objects.

### Additional changes

- Improved i-doit OS-object matching for harmless vendor, Linux/LTS, edition
  and point-release title differences while refusing ambiguous matches. Drive
  and memory capacities are now normalized to i-doit's GB unit instead of
  labelling ordinary GB values as MB.
- Preserved customized v13 i-doit mappings while migrating only their obsolete
  free-text OS mapping. OS assignments now use complete documented OS values,
  never kernel releases, and defer a write when their existing i-doit category
  cannot be read. MCP device output no longer exposes maintenance notes, and
  the Compose MCP upstream follows a customized `LANLENS_PORT` consistently.
- Hardened the MCP companion against malformed HTTP host headers and prevented
  it from exposing service URL credentials, credential-bearing URL components
  or private device-note audit values. Extended-scan results are now discarded
  if discovery changed a device's address while the scan was running.
- Applied manufacturer overrides consistently to mapped generic-CMDB vendor
  fields, prevented i-doit OS-object creation after failed existence checks,
  and refresh the dashboard when it first observes an already-completed scan.
- Changed the manual **Scan Now** workflow to run network discovery first and
  then automatically scan all online, non-ignored devices with the configured
  port range. The scan remains active until both phases finish, so the
  dashboard refresh includes the newly detected Connect actions.
- Added a background extended port scan for every active device or a selected
  subset, with bounded concurrency, live progress, cancellation and automatic
  refresh of the dashboard's Connect actions.
- Added bulk editing for device class, owner, location and description. Only
  explicitly enabled fields are changed, and intentional empty values clear an
  existing field.
- Added per-device manufacturer overrides while preserving the automatically
  detected OUI vendor. Overrides are used consistently in the UI, reports and
  CMDB/i-doit exports and can be cleared to restore automatic detection.
- Added validated manual connection links per device. They appear alongside
  scan-detected SSH, RDP and web actions and remain untouched by future scans.
- Added a dedicated, manually editable Linux kernel version field. Successful
  SSH Deep Scans populate it from `uname -r`, and the value is exposed through
  the device API, inventory reports and generic CMDB export.
- Added an optional pre-Deep-Scan OS-family estimate. It conservatively labels
  devices as Linux, Windows or Unknown from existing class, hostname, vendor
  and open-port evidence, shows its confidence and reasons, and never
  overwrites documented or Deep-Scan-derived operating-system data.
- Added the official LanLens MCP companion for Claude, Codex, ChatGPT and other
  MCP clients. It provides stdio and authenticated Streamable HTTP transports,
  a multi-architecture companion image, a one-click Claude Desktop MCP bundle,
  safe inventory/topology/notification tools and an explicitly enabled,
  allow-listed device metadata mutation.
- Hardened bulk editing and extended scans for inventories above 1,000 devices,
  concurrent discovery, cancellation races and non-blocking result storage.
- Kept extended-scan progress visible when a job starts after the dashboard was
  opened, and protected newly discovered kernel values from stale edit forms.
- Fixed i-doit operating-system synchronization so detected OS data resolves or
  creates a dedicated `C__OBJTYPE__OPERATING_SYSTEM` object and links it through
  `C__CATG__OPERATING_SYSTEM.application`, instead of writing the OS name into a
  description field. Version and kernel details remain structured assignment
  metadata, and repeated syncs reuse the existing relationship.
- Updated the MIT-licensed `follow-redirects` and Hono HTTP runtime packages to
  patched releases after redirect credential-handling, request-routing and
  WebSocket-upgrade advisories.
- Added database migrations, API coverage and end-to-end UI tests for the new
  1.6.1 workflows. The MCP companion adds only MIT- and Apache-2.0-licensed
  runtime dependencies, documented in the third-party notices.

## 1.6.0

### New Features
- Added multi-select and bulk deletion to the device dashboard so accidental
  discovery results can be removed in one confirmed action.
- Added ascending and descending segment sorting by starting IP address, name,
  total capacity, used addresses or free addresses.
- Added the optional **DNS names and aliases** inventory for devices, including
  record type, discovery source, canonical CNAME target, address, first/last
  observation and active/conflicting state.
- Added persistent preferred device names with automatic, discovered-name and
  manual modes. Preferred names survive rescans, drive the primary UI name and
  i-doit object title, while aliases remain searchable for correlation.
- Added a separately controlled, read-only AXFR integration for Microsoft DNS,
  BIND and other authoritative servers. It supports explicit zones, custom
  port/timeouts, optional encrypted TSIG authentication, A/AAAA/PTR/CNAME
  ingestion, connection tests, on-demand synchronization and an isolated
  schedule without blocking normal scans.
- Added an optional persistent REST API Bearer token through
  `LANLENS_API_TOKEN`. Tokens must contain at least 32 characters and are
  read-only by default; write methods require explicitly setting
  `LANLENS_API_TOKEN_READ_ONLY=false`.
- Added current inventory totals, online/offline counts and unread notification
  count to `/api/scan/status`, while keeping the latest scan-run counters
  available separately.
- Added MAC-only inventory discovery from SNMP bridge forwarding tables so
  endpoints in VLANs outside the LanLens host's local Layer 2 can still appear
  as offline inventory devices with switch, port and VLAN context.
- Added Network Topology relationship and VLAN filters so operators can focus the map on SNMP port edges, passive topology hints, host relationships or a specific learned VLAN.
- Added selected-relationship details to the Network Topology side panel, including peer, evidence type, VLAN, interface alias and last-seen context when those values are available.
- Added reproducible frontend installs and multi-platform container validation for AMD64 and ARM64.
- Added SNMP interface counter trends for inbound/outbound packet rates, discard
  and error rates, and Layer-1 error rates. Trends start after a second valid
  poll and ignore counter resets instead of reporting misleading negative rates.
- Added opt-in passive detection for the documented Sophos Security Heartbeat
  TLS channel. LanLens associates observed endpoint traffic with known devices
  but marks health status as unavailable because the payload is encrypted.

### Fixes / Hardening
- Made SNMP-learned MAC-only devices immediately queryable even when session
  autoflush is disabled, and refreshes later sightings without marking those
  endpoints online until a reachability scan confirms them.
- Calculate aggregate SNMP interface rates only when every contributing counter
  has a valid previous/current sample and no component reset occurred.
- Exposed all five SNMP interface rate fields through device API responses and
  aligned the Network Topology host filter with the emitted `vm_on_host`
  relationship type.
- Prevented routed Nmap scans from accepting proxy-ARP replies or spoofed TCP
  resets as proof that every address exists, and excluded IPv4 network and
  broadcast addresses from routed discovery results.
- Processed direct MAC identities before routed IP identities during inventory
  reconciliation, preserving the existing device history of the direct owner.
- Removed per-device service and port-scan database queries from dashboard
  loading by prefetching those relationships in bounded queries.
- Kept routed Nmap discoveries as separate IP-based inventory entries even
  when Docker ipvlan, proxy ARP or another shared interface reports the same
  MAC address for multiple reachable hosts, including when ARP and routed scan
  ranges overlap, and repaired already-collapsed inventory rows without taking
  the shared MAC identity away from its directly discovered owner.
- Kept the Settings UI compatible with older settings responses by deriving the
  initial DHCP range from the legacy start/end fields when `dhcp_ranges` is
  absent.
- Carried the completed 1.5.8 maintenance fixes into the 1.6.0 release branch,
  including persistent-token environment loading, timezone-aware scan history,
  i-doit synchronization reliability and restored SSH private-key support.
- Included the LanLens host's primary interface identity in local host-network
  scans when it falls inside the configured ARP range.
- Rendered Docker and Podman JSON-lines deep-scan findings as a readable,
  horizontally scrollable container table.
- Fixed switch-port mapping for UniFi US firmware that exposes a correct
  BRIDGE-MIB base-port map alongside a misleading Q-BRIDGE-MIB map pointing at
  VLAN pseudo-interfaces. The valid physical-port mapping now takes precedence.
- Updated Axios, React Router, Vite, PostCSS and Playwright, pinned the remaining
  vulnerable transitive multipart package to its patched release, and committed
  the frontend lockfile for reproducible dependency audits.
- Refreshed React Router and transitive frontend build dependencies to their
  patched releases; the production and full frontend dependency audits report
  no known vulnerabilities. The updates retain the existing MIT, ISC and
  Apache-2.0 license set and add no direct dependency.
- Added a checked-in Docker Buildx Bake target for repeatable AMD64/ARM64 builds.
- Build the platform-neutral frontend stage natively on the Buildx host so ARM64
  images do not need to run the Node/Vite toolchain under QEMU.
- Kept build metadata outside dependency-install cache keys so release rebuilds
  reuse npm and Python/system dependency layers across build-number changes.
- Reused the existing Scapy capture path for Sophos Heartbeat presence; no new
  dependency or license obligation was added.
- Replaced `python-jose` with MIT-licensed PyJWT for the existing HS256 token
  flow, removing the unused and unpatched `ecdsa` dependency chain.
- Documented the client-only React Router RSC audit exception and kept the
  current router rather than downgrading into known client-side redirect/XSS
  advisories.
- Changed SSH credential tests and deep scans to reject unknown or changed host
  keys and load verified entries from the persistent data volume.
- Hardened nmap XML parsing with `defusedxml`, shell-quoted discovered libvirt
  domain names and marked the non-cryptographic IP identifier hash explicitly.
- Disabled wildcard credentialed CORS by default and added an exact-origin
  `LANLENS_CORS_ORIGINS` opt-in for split frontend deployments.
- Replaced the last person-specific-looking passive-discovery test fixture with
  a neutral demo device name so committed test data stays clearly synthetic.

## v1.5.8 — Network topology and custom SNMP queries

### New Features
- Added multiple independently editable DHCP ranges. Existing single-range
  settings are migrated transparently and remain available through the legacy
  `dhcp_start` and `dhcp_end` API fields.
- Added live `new` and `archived` device counters to `current_stats` in
  `/api/scan/status`.
- Added an optional persistent REST API Bearer token through
  `LANLENS_API_TOKEN`. Tokens must contain at least 32 characters and are
  read-only by default; write methods require explicitly setting
  `LANLENS_API_TOKEN_READ_ONLY=false`.
- Added current inventory totals, online/offline counts and unread notification
  count to `/api/scan/status`, while keeping the latest scan-run counters
  available separately.
- Fresh installs now detect the primary host IPv4 subnet, persist it as the initial ARP scan range and start an immediate first-run network scan so the dashboard can populate without opening Settings first.
- Added custom SNMP OID/table polling: operators can define arbitrary OIDs, scope them to target tags/device classes such as switch, printer, UPS or `*`, store the latest values per SNMP target and run them during the existing SNMP poll cadence.
- Added Settings UI and API endpoints for custom SNMP queries and latest custom SNMP results so heterogeneous SNMP devices can expose useful data without hardcoding every vendor-specific MIB into LanLens.
- Added an opt-in **Network Topology** view under **Settings -> Features** that visualizes known device relationships, SNMP switch-port mappings and passive topology edges without changing the default LanLens navigation.
- Grouped the main sidebar into **Monitor**, **Analyze**, **Manage** and **Admin** sections so optional expert views such as Network Topology have a clearer home.
- Made the Network Topology map roomier and interactive with drag-to-pan, mouse-wheel zoom, inline zoom/reset controls, an offline-device visibility toggle and draggable device cards whose relationship lines stay attached, including multi-row device placement so dense device groups no longer stack on top of each other.

### Fixes / Hardening
- Made overlapping routed scan targets order-independent when an address is a
  subnet boundary in one target but a usable host in another.
- Split dashboard bulk deletion into API-sized batches and kept failed-batch
  selections available for retry after earlier batches succeed.
- Prevented routed Nmap scans from accepting proxy-ARP replies or spoofed TCP
  resets as proof that every address exists, and excluded IPv4 network and
  broadcast addresses from routed discovery results.
- Processed direct MAC identities before routed IP identities during inventory
  reconciliation, preserving the existing device history of the direct owner.
- Removed per-device service and port-scan database queries from dashboard
  loading by prefetching those relationships in bounded queries.
- Kept routed Nmap discoveries as separate IP-based inventory entries even
  when Docker ipvlan, proxy ARP or another shared interface reports the same
  MAC address for multiple reachable hosts, including when ARP and routed scan
  ranges overlap, and repaired already-collapsed inventory rows without taking
  the shared MAC identity away from its directly discovered owner.
- Kept Settings compatible with older settings responses by deriving an initial
  DHCP range from the legacy start/end fields when `dhcp_ranges` is absent.
- Fixed the documented `LANLENS_API_TOKEN` and
  `LANLENS_API_TOKEN_READ_ONLY` environment variables so persistent tokens are
  actually loaded by the application.
- Returned scan-run timestamps with the offset configured through `TZ` instead
  of serializing timezone-naive UTC values.
- Removed German fallback text from the English Deep Scan view and translated
  the Scan Nodes settings panel.
- Fixed i-doit listener synchronization so each transport protocol and port
  range is matched as one composite identity instead of repeatedly overwriting
  the first listener that shares a protocol.
- Corrected i-doit network-listener exports to use the supported protocol,
  port-range and description fields, and certificate exports to use common
  name, expiration date, type and description.
- Reused matching i-doit listener and certificate entries on repeated syncs,
  and treated rejected optional manufacturer dialog values as non-fatal.
- Closed i-doit JSON-RPC sessions after connection tests, SYSID lookups and
  synchronization so upstream object locks are released immediately.
- Kept i-doit category validation failures as visible per-category sync warnings
  instead of aborting after a partial object update, and preserved mandatory
  title data during field-level retries.
- Released SQLite write transactions before remote i-doit calls and enabled WAL
  plus a busy timeout so parallel UI writes no longer fail while a sync waits
  for the CMDB.
- Included the LanLens host's primary interface identity in local host-network
  scans when it falls inside the configured ARP range, because a sender does
  not receive its own ARP discovery request.
- Rendered Docker and Podman JSON-lines deep-scan findings as a readable,
  horizontally scrollable container table instead of an unbroken raw-text
  block.
- Restored SSH private-key credential tests and deep scans with Paramiko 4 and newer by treating the removed legacy DSS key class as optional.
- Ignored common Linux bridge interfaces such as `br0` and `bridge0` during first-run subnet detection so Docker hosts prefer the real LAN interface.
- Limited the Settings SNMP custom-result request to the visible result count and kept SNMP vendor detection coverage in the dedicated vendor test.
- Kept custom SNMP query failures isolated from the main switch poll once core SNMP polling succeeds, while still recording the custom-query failure in diagnostics.
- Cached SNMP endpoint lookups in the Network Topology view and completed missing Italian and Chinese topology/sidebar translations.
- Kept Network Topology stable when the topology API temporarily fails and made the unknown device-class filter use a stable internal value across language changes.
- Reused existing inventory topology, SNMP endpoint and network-change data for the topology visualization; no new packages or license obligations were added.

## v1.5.7 — i-doit matching, notifications and passive topology

### New Features
- Added a per-device i-doit SYSID lookup button that tests whether the configured SYSID resolves to a visible i-doit object before running a sync.
- Added an opt-in Settings Debug tab behind **Settings -> Features -> Debug tools** with topic, text and level filters for persistent CMDB/i-doit troubleshooting logs.
- Added granular network-change notification type switches for IP address changes, hostname changes, online/offline transitions, archive state changes, MAC drift warnings and unknown DHCP servers.
- Added STP/RSTP passive discovery parsing so bridge/root-bridge topology advertisements are stored, shown in multicast observations and can classify linked devices as switches.
- Expanded OSPF passive discovery metadata for hello packets, including router ID, area, DR/BDR and neighbor router IDs.
- Enriched the inventory topology API with passive control-plane edges for known OSPF neighbors, HA virtual IP peers and known LLDP/CDP/STP bridge relationships when both endpoints already exist as LanLens devices.

### Fixes / Hardening
- Expanded i-doit match-only diagnostics so skipped sync logs keep direct SYSID lookup attempts, candidate rejections and fallback page counts even when large payload details are truncated.
- Paginated the i-doit `match_only` fallback scan so manually entered SYSID values can match objects beyond the first i-doit object page.
- Advanced i-doit fallback pagination by the returned page size so tenants with smaller server-side page caps do not skip objects during SYSID matching.
- Allowed clearing device text fields such as Label, Asset Tag, CMDB ID and documentation notes from the device detail form instead of silently keeping the previous values.
- Extended `match_only` i-doit matching with a bounded category-verified object scan for MAC/IP/hostname/CMDB identity when direct i-doit object search does not return category-field matches.
- Matched manual i-doit SYSID values even when the tenant stores them in Accounting/Inventory fields together with CMDB IDs, added a bounded verified object-list fallback for tenants that do not support direct SYSID filters, and added identity-match diagnostics to skipped sync logs.
- Made the large CMDB/i-doit field mapping editor collapsible so Settings stays usable while still keeping advanced mapping controls available.
- Matched existing i-doit objects during `match_only` sync by stable LanLens identity fields such as CMDB ID, MAC address, IP address, hostname and object title instead of requiring a previously stored i-doit object ID.
- Changed the default i-doit sync mapping for open ports, services, TLS certificates and container/software findings to structured i-doit category entries instead of dumping those values into category description fields.
- Extended notification-rule channel controls to every granular network-change type, not just the two top-level notification rows.
- Reworked the notification rules UI for mobile viewports so notification settings are stacked and no longer clipped by the desktop matrix layout.
- Routed manual and retention-driven archive events through the granular archive notification subtype so archive rules suppress and deliver consistently.
- Reused the existing Scapy passive-discovery dependency for STP/RSTP and OSPF parsing; no new packages or license obligations were added.

## v1.5.6 — Network security awareness

### New Features
- Added an authorized DHCP server allowlist with API and UI management for expected server IP/MAC identities.
- Marked DHCP observations as authorized or unknown so unexpected DHCP servers stand out immediately in the DHCP Monitor.
- Added network-change notifications for unknown DHCP server observations.
- Added ARP/MAC drift detection for local scans and scan-node ingests when a known IP appears with a different real MAC address.
- Added passive VRRP/HSRP group awareness that summarizes recent high-availability peers from multicast discovery.
- Added visible multicast capture cadence controls in **Settings -> Network Discovery -> Multicast protocols** and reused the configured capture duration for manual captures.
- Added client-side UI error logging so visible browser/API/runtime failures are also written to the LanLens container logs.
- Added configurable background port-scan scheduling in **Settings -> Network Discovery**, including enablement, interval and the existing port range/list.
- Added inline editing for existing SNMP switch topology targets in **Settings -> Network Discovery**.
- Added configurable background SNMP switch polling in **Settings -> Network Discovery**, including enablement and interval.
- Added detailed SNMP poll troubleshooting output with attempted OIDs, per-step result counts and sanitized target/profile context.
- Added an SNMP diagnostics details dialog so successful polls and failed polls can show full troubleshooting steps without filling the target table.
- Added SNMP real-port statistics for device detail and switch-port hover context, including speed, cast packet counters, discards, CRC/FCS errors, collisions and fragment counters where the target exposes IF-MIB/EtherLike-MIB data.
- Generalized SNMP vendor and class detection for common SNMP network devices beyond Cisco, including Juniper, MikroTik, Fortinet, Aruba/HPE, Netgear, TP-Link, D-Link, Zyxel, pfSense, OPNsense, Sophos, UniFi/Ubiquiti and Cisco Meraki identities.
- Expanded SNMP real-port detection for common interface names such as Ethernet, ge/xe/et, ether, port, SFP/QSFP, WLAN/radio, WAN/LAN, PPP and serial interfaces.
- Filtered common virtual SNMP interfaces such as loopback, VLAN/SVI, tunnel, bridge, management, stack, LAG/bond/team and port-channel rows from the switch-port visualization so it focuses on real ports.
- Relaxed SNMP polling so routers, firewalls, printers and other non-switch SNMP targets can be scanned for identity/interface data even when IF-MIB details or bridge MAC tables are unavailable.
- Linked SNMP targets now appear on matching device detail pages and CMDB export fields even when the target has no switch MAC table, using explicit device assignment or host/IP matching.
- Added SNMP interface-only port visualization for linked switches when IF-MIB is available but BRIDGE-MIB/Q-BRIDGE-MIB MAC tables are not.
- Added LLDP/CDP passive discovery parsing so linked devices can be classified from advertised switch, router, access-point, telephone and station capabilities.
- Added a bulk delete action on the Notifications page to clear all in-app notifications after confirmation.
- Added a general notification rule matrix in **Settings -> Notifications** with global event rules and per-channel Telegram, webhook/Gotify and email rules for new-device and network-change events.

### Fixes / Hardening
- Made first-run Docker setup one-command friendly by generating and persisting `SECRET_KEY` in the data volume when it is not supplied.
- Mapped additional LanLens service, open-port, TLS certificate and container/software summaries to i-doit standard category description fields by default where i-doit exposes reliable text targets.
- Deduplicated repeated DHCP unknown-server and MAC-drift security notifications to avoid noisy repeat alerts.
- Enforced global notification rules as master switches for channel delivery so queued events stay silent when the global event is disabled.
- Made unknown-DHCP-server notifications honor the global network-change notification rule.
- Validated authorized DHCP server IP and MAC entries on create/update to reject typoed allowlist identities.
- Added best-effort per-IP throttling to unauthenticated client-error logging to reduce container log spam.
- Made client-error throttling use the nginx-forwarded browser IP when available so one noisy proxied client does not silence error logs for everyone.
- Hardened client-error logging to redact bearer authorization headers, protect the shared rate-limit state from concurrent requests and prune stale client buckets.
- Deduplicated passive DHCP server replies during fallback capture so repeated offer/ack packets do not inflate DHCP Monitor counters.
- Limited notification delivery lookups to event rules for channels that are actually configured, avoiding repeated reprocessing of unsendable queued notifications.
- Prevented MAC-drift notifications for routed scan-node/IP-only device identifiers.
- Kept the Notifications bulk-delete UI unchanged when the backend delete request fails.
- Replaced the SNMP target edit row's raw enabled checkbox with a compact inline toggle that fits the Settings table action layout.
- Avoided duplicated MAC addresses in SNMP switch-port hover details when a learned endpoint has no matched device label.
- Treated missing BRIDGE-MIB/Q-BRIDGE-MIB MAC tables as optional SNMP diagnostics instead of marking otherwise successful interface polls as latest errors.
- Classified unknown IP-scan-discovered switch, router, firewall and AP devices from linked SNMP target identity and interface inventory.
- Reused the existing DHCP Monitor, passive discovery and network-change infrastructure; no new packages or license obligations were added.
- Bumped backend, frontend and image metadata to 1.5.6.

## v1.5.5 — Network change log

### New Features
- Added a global Network Changes view that shows recent device and infrastructure changes across the inventory.
- Added filters for change type, time range and search so changes can be narrowed by device, field, source or event type.
- Added an authenticated `/api/inventory/changes` endpoint with device labels, IPs, MAC addresses and classes for each change event.
- Added a filtered audit export for Network Changes so the visible change history can be downloaded as CSV or JSON for compliance review.
- Added before/after columns to Network Changes so field-level diffs are visible without opening device detail.
- Added opt-in network change notifications that reuse the existing in-app, Telegram and webhook delivery flow.
- Linked change rows directly to the affected device detail page while preserving the existing per-device timeline.

### Fixes / Hardening
- Cached the opt-in network-change notification setting per scanner database session so scans do not repeat the same settings lookup for every recorded change.
- Escaped dynamic Telegram HTML for network-change notifications, including device labels, change messages and device links.
- Made passive device type assignment more conservative so generic IPP/mDNS printer sharing from Macs or workstations does not classify the device as a printer.
- Tightened device type assignment across all classes: generic RTSP, SMB, SSH, AirPlay, MQTT and broad hostname fragments now stay as weak hints instead of automatically assigning Camera, NAS, TV, IoT or other classes.
- Reorganized Settings with clearer categories: Network Discovery now keeps scan ranges, manual multicast diagnostics, scan nodes, SNMP topology and port-scan configuration; Automation now contains recurring scan, ping and passive-discovery background jobs; device retention moved into the new **Lifecycle** category.
- Reused the existing `device_change_events` table and current frontend/backend dependencies; no new packages or license obligations were added.
- Bumped backend, frontend and image metadata to 1.5.5.

## v1.5.4 — Plugin discovery foundation

### New Features
- Added an optional plugin registry foundation for advanced LanLens modules.
- Added opt-in settings for plugin API visibility, passive discovery, mDNS analysis and SSDP/UPnP discovery.
- Added backend plugin status endpoints that report available plugin modules and enabled discovery protocols.
- Added passive multicast discovery storage for observed protocol metadata, including generic IPv4 multicast packets in addition to recognized OSPF/VRRP/HSRP control-plane traffic.
- Added visible passive-discovery capture and per-device mDNS/SSDP/multicast observations.
- Added passive-discovery device-class hints with confidence and reasons for common mDNS/SSDP/multicast advertisements.
- Added automatic passive-discovery device-class updates for linked observations when the inferred class is confident enough.
- Added automatic mDNS hostname fill-in for linked devices when normal discovery did not produce a usable hostname.
- Added device retention settings to automatically archive inactive discovered devices and optionally delete archived devices after a separate retention period.
- Added a manual device archive action in the device detail danger zone so individual discoveries can be moved to the archived view immediately.
- Added a passive-discovery diagnostic capture that reports packets seen, parsed, stored, linked, device classes updated, hostnames updated, duplicates skipped, active filter, enabled protocols and capture errors.
- Added passive-discovery device matching status and recent observation links in Settings so captured multicast packets can be traced directly to matching devices.
- Added clickable per-device multicast discovery rows with a detail dialog that shows parsed fields and the raw captured observation payload.
- Added direct device links for new-device notifications in the app UI and external notification payloads.
- Added mDNS, UPnP/SSDP and passive-discovery summaries to i-doit mapping sources and editable CSV exports.
- Added reachable device-detail SNMP switch-port topology mappings.
- Added SNMP switch, port and VLAN identity to device detail pages.
- Added a device-detail SNMP switch-port visualization for switches with interface plus MAC/VLAN table data, including active/inactive port state, hover endpoint context and click-through to learned devices.
- Expanded the default i-doit sync mapping so notes and descriptions write to the global description, operating-system text writes to the OS description, and serial numbers write to the model category.

### Fixes / Hardening
- Enforced feature switches in the backend as well as the UI, so disabled expert modules reject API access and background jobs instead of only disappearing from navigation.
- Constrained automatic device retention archive and purge steps to unregistered discovered devices so registered inventory documentation is never purged by retention.
- Aligned frontend plugin feature gates with backend dependencies so passive discovery cannot render without Plugin API enabled.
- Included device IP history in per-device passive discovery lookups so observations remain visible after an address change.
- Avoided per-device SNMP identity lookups on dashboard lists by using the existing bulk identity resolver.
- Excluded archived devices from the background ping monitor so archived discoveries stay out of active reachability updates.
- Updated async ping helpers to use the running event loop explicitly for modern asyncio runtimes.
- Bounded passive discovery service identifiers before persistence so long SSDP/UPnP locations cannot exceed database column limits.
- Fixed mDNS DNS-section parsing for Scapy packet-list sections so service names and service types are extracted correctly.
- Matched passive-discovery observations against current device IPs, MAC addresses and device IP history so captures still link when a device address has changed.
- Deduplicated repeated passive-discovery observations so recurring mDNS/UPnP/multicast packets update the latest seen time instead of flooding device detail lists and i-doit summaries.
- Tightened mDNS deduplication so repeated packets for the same source and advertised service or `.local` host do not appear as duplicate-looking multicast rows when question/answer summaries vary.
- Tightened generic multicast deduplication so packets with the same source, multicast group and destination port update the latest seen time even when ephemeral source ports or MAC metadata vary between captures.
- Added Playwright coverage for the device multicast discovery table and detail dialog to prevent duplicate-looking multicast rows from returning.
- Added Playwright coverage for enabling CMDB/i-doit features so i-doit settings are not requested before the UI settings save has reached the backend.
- Added focused parser and capture-report coverage for mDNS packets, UPnP/SSDP M-SEARCH payloads, UPnP/SSDP response packets and generic IPv4 multicast packets.
- Fixed a Settings race where enabling CMDB/i-doit visibility could show “Failed to load i-doit settings” before the feature toggle was persisted.
- Moved build metadata into backend and frontend app constants, with Docker builds stamping the app files from build args instead of runtime environment variables.
- Bumped backend, frontend and image metadata to 1.5.4.

## v1.5.3 — Language persistence, TLS checks and ping history

### New Features
- Added lightweight reachability history samples for devices, captured during discovery and manual status checks.
- Added a compact ping-history view on device detail pages.
- Added per-service TLS certificate checks for HTTPS services, including status, expiration, issuer, SANs and errors.
- Added feature categories in Settings so new expert functions can stay opt-in unless promoted to the base experience.
- Exposed TLS certificate findings in i-doit/CMDB export and mapping data alongside the full LanLens inventory snapshot.

### Fixes / Hardening
- Hardened language persistence with a cookie fallback so the selected UI language survives refreshes even when browser local storage is unavailable.
- Gated TLS checks and ping history behind Feature settings.
- Bumped backend, frontend and image metadata to 1.5.3.

## v1.5.2 — Editable i-doit export, HTTPS, SNMP identity and build metadata

### New Features
- Added optional internal build metadata with build code, branch, commit and build time for Docker and frontend builds.
- Added a dedicated Settings → Features tab with switch-style controls for Advanced View, CMDB/i-doit visibility, optional navigation modules and build metadata.
- Added an editable i-doit CSV export preview in Settings → CMDB.
- Added backend endpoints for i-doit export preview and reviewed CSV download.
- Export rows include object type, title, network identifiers, hardware fields, inventory/CMDB IDs, location, responsible person, notes and LanLens ID.
- Added optional built-in HTTPS settings for host-network deployments, including certificate/key upload, nginx reload and optional HTTP-to-HTTPS redirect.
- Added an SNMP v1/v2c/v3 switch topology foundation with Cisco, Sophos, UniFi/Ubiquiti and generic SNMP vendor detection, profiles, switch polling, interface/MAC-table storage and i-doit export enrichment for switch, port and identity confidence.
- Added SNMP profile and switch-target deletion from Settings, including backend cleanup for assigned profile references and learned switch data.
- Added optional feature visibility settings that keep CMDB/i-doit, SNMP, Scan Nodes, Services, DHCP Monitor and detailed port-scan controls hidden from simpler home-network setups until explicitly enabled.

### Fixes / Hardening
- Added CSV export test coverage for excluding unchecked rows.
- SNMP poll failures now surface the backend error details in the Settings UI and keep the latest switch error visible in the SNMP table.
- SNMP polls now keep interface inventory when BRIDGE-MIB/Q-BRIDGE-MIB MAC tables are unavailable, which avoids generic poll failures on routers/firewalls that do not expose switch forwarding tables.
- Added SNMP parser and identity-resolution test coverage.
- Added certificate/key validation and restrictive private-key permissions for uploaded HTTPS material.
- Bumped backend, frontend and image metadata to 1.5.2.

## v1.5.0 — i-doit CMDB sync foundation

### New Features
- Added backend foundation for one-way LanLens → i-doit sync.
- Added configurable i-doit URL/API key settings, JSON-RPC path for Cloud/on-prem deployments, mapping JSON, sync status field, and auto-sync flag storage.
- Added i-doit connection test, local mapping validation, per-device dry-run preview, manual validation/state endpoint, and sync log API. Live i-doit writes remain intentionally disabled in this foundation slice.
- Added per-device i-doit sync state and audit log database tables.
- Added generic CMDB REST API foundation with authenticated inventory export, connector-neutral mapping/config endpoints, per-device dry-run/push endpoints, import preview, and audit logs for bidirectional CMDB workflows.
- Added generic webhook notifications for new devices, including Gotify-compatible JSON payloads and a test-send action in Settings → Notifications.
- Added Simplified Chinese UI language support.

### Documentation
- Added first setup notes for i-doit Cloud/on-prem JSON-RPC access, generic CMDB REST exchange, safe first-run workflow, mapping, status field selection, and troubleshooting.
- Hardened outbound integration URL handling: webhook/i-doit/CMDB URL validation now reports invalid ports cleanly, CMDB URLs are trimmed before storage, and docs clarify the SSRF guard boundaries. i-doit and generic CMDB REST requests now use the validated, pinned resolved address to avoid DNS rebinding between validation and connect.
- Changed DHCP Monitor probe execution from in-process Starlette background execution to a dedicated daemon thread after atomically reserving the capture slot, avoiding duplicate queued probes and blocking API workers during packet capture.
- Improved translation coverage for Device Detail documentation and danger-zone copy across English, German, Italian, and Simplified Chinese.

## v1.4.5 — Multi-subnet discovery

### New Features
- Added optional routed scan targets in Settings → Network Discovery. Additional IPv4 CIDRs/addresses are discovered with `nmap -sn`, enabling host discovery beyond the directly connected Layer-2 LAN.
- Added stable IP-only tracking for routed hosts where MAC/vendor data is unavailable. These devices are shown as IP-only discoveries instead of exposing synthetic identifiers in the UI.

### Documentation
- Documented local ARP discovery versus routed subnet discovery, including the expected MAC/vendor limitation for routed networks.
- Docker Hub images are published as `alexrosbach/lanlens:latest` and `alexrosbach/lanlens:1.4.5`.

## v1.4.4 — Network discovery stability improvements

### Bug Fixes
- Fixed false offline status changes caused by single missed ARP replies during scheduled discovery.
- Devices now remain online until they have been absent for a grace period derived from the configured scan interval, with a minimum of 15 minutes.

### New Features
- Added manual device status re-checks for offline devices from Device Detail.
- Added per-device IP history based on MAC address so previous addresses remain visible in Device Detail.
- Added optional Services navigation with a Services directory page for opening configured device services directly.
- Added Service segments so users can create/manage groupings, drag services into them, or use an explicit segment dropdown per service card for reliable mobile/touch assignment.
- Added custom service icon URLs; official brand logos are not bundled by default because individual logos may have brand/trademark restrictions despite Simple Icons being CC0 as a package.
- Split Settings into a tabbed sub-navigation for System, Database, Network Discovery and Notifications.
- Docker Hub images are published as `alexrosbach/lanlens:latest` and `alexrosbach/lanlens:1.4.4`.
- Dashboard device table now sorts by IP address by default.
- Added `Apple Workstation` as a device class and enabled custom device classes in registration/detail editing.
- Consolidated the dashboard `Unregistered` counter with `New` device semantics so both show the same user-visible state.

## v1.4.3 — Windows deep scan readability and audit cleanup

### Improvements
- Improved Windows deep scan rendering so services, hardware details and audit results are shown in readable summaries/tables instead of raw CIM/PowerShell dumps.
- Fixed Windows running-services summaries so JSON results are counted and previewed correctly.
- Filtered WinRM CLIXML/progress noise from saved findings to avoid useless SQL/audit output.

## v1.4.2 — Device delete fix and stability improvements

### Bug Fixes
- Fixed device deletion from Device Detail. Devices with related VM host/guest relationships can now be removed cleanly together with their dependent records instead of failing during delete.

## v1.4.1 — Deep Scan improvements, OS-specific device classes, VM-host linking, CMDB, MariaDB & more

### Bug Fixes
- **Fixed `TypeError: 'str' - int` in device list** — memory-total extraction inside the hardware summary batch query was shadowing the `total` device-count variable, causing the `/api/devices` endpoint to crash and the dashboard to show no devices.
- **Fixed Proxmox hypervisor scan returning only the first VM** — the previous approach launched one `qm config <VMID>` subprocess per VM via SSH. With more than a handful of VMs the 20-second `exec_command` timeout was exceeded and only partial output was received. The scan now reads config files directly from `/etc/pve/qemu-server/*.conf` and `/etc/pve/lxc/*.conf` (same format, no subprocess overhead). Snapshot sections (`[snap-name]`) are skipped to avoid duplicate MAC/name entries.
- Fixed Proxmox LXC container name parsing (`pct list` with empty Lock column).
- Fixed **last scan time** in Deep Scan panel: UTC timestamps from the backend are now correctly interpreted (appends `'Z'` suffix before parsing).
- Fixed timestamp rendering in Host/Guest panel (same UTC fix).

### New Features
- **CMDB IDs** — auto-generated unique identifier per device (format configurable, e.g. `DEV-0001`). Generated on first registration; regeneratable via Device Detail. Prefix and digit count adjustable in Settings → System → CMDB IDs.
- **MariaDB / external database support** — set `DATABASE_URL` environment variable to use an external MariaDB (or any SQLAlchemy-compatible DB) instead of the built-in SQLite file. All migrations are now dialect-aware (`sqlalchemy.inspect()` instead of SQLite-only PRAGMAs). See README for docker-compose example.
- **Export & Import** — Settings → System: export all settings as JSON, download the SQLite database file, or import settings from a previously exported JSON.
- **SSH Private Key authentication** — credentials now support `auth_method: password` (default) or `auth_method: key`. When using key auth, the PEM private key (RSA, Ed25519, ECDSA, DSS) is stored encrypted and used for SSH connections. The Credential Modal shows an auth-method selector and a textarea for pasting the key.
- **SMTP email notifications** — configure an SMTP server in Settings → Notifications to receive email alerts. Includes a test-send button.
- **Credential type separation in Auto-Scan Rules** — `linux_ssh` credentials can only be assigned to Linux-class device classes; `windows_winrm` credentials can only be assigned to Windows-class device classes. The rule modal filters available credentials and device classes accordingly.
- **Hardware summary in device list** — shows CPU model + RAM total (e.g. `Intel Core i3-7100U · 16 GB RAM`) derived from deep-scan findings beneath the device MAC address.
- **VM / hypervisor indicator in device list** — VM-class devices show their linked hypervisor host name directly in the dashboard table.
- **Port scan buttons removed from dashboard** — Connect buttons in the device table now hide scan/rescan and single-port fields; those remain available only in the Device Detail view.

### Settings Reorganisation
- Settings page split into sections: **System** (app info, export/import, CMDB), **Database** (connection info, MariaDB guide), **Network Discovery**, **Notifications** (Telegram + SMTP).
- Deep Scan credentials moved entirely out of main Settings into the **Deep Scan Settings** page.

### Deep Scan Improvements
- Added OS-specific device classes: `Linux Server`, `Windows Server`, `Linux VM`, `Windows VM`, `Linux Workstation`, `Windows Workstation` — coloured dot indicator (green = Linux, blue = Windows).
- Added Auto-Scan Rules with OS-based credential/class filtering.
- Improved findings display: compact mode shows one-line summary per key; full view collapsible per block.
- Added VM host assignment card in Device Detail for VM-class devices.
- Added manual host/guest relationship endpoints (`POST`/`DELETE`).
- Added suggestion panel in Host/Guest tab (apply detected VM name as device label).
- Added delete button per relationship row in Host/Guest tab.

### Documentation
- Added README section: **Using MariaDB / External Database** with docker-compose example, connection string table, and backup notes.
- Added README section: required Linux / Windows user permissions for deep scan.

### Database Schema
- Added `auto_scan_rules` table.
- Added `credentials.auth_method` column (`password` / `key`), default `password`.
- Added `devices.cmdb_id` column (VARCHAR 64, unique).
- All migrations are idempotent and run automatically on container start.

## v1.4.0 — Deep Scan

- Added encrypted credential vault (Fernet, key derived from `SECRET_KEY`) for storing SSH and WinRM credentials. Secrets are never returned in plaintext via the API.
- Added deep scan feature: per-device SSH (Linux) and WinRM (Windows) scans with configurable profiles: `hardware_only`, `os_services`, `linux_container_host`, `windows_audit`, `hypervisor_inventory`, `full`.
- Added structured finding storage per scan run: hardware, OS, services, containers, hypervisor, VM guest, and audit findings.
- Added hypervisor intelligence: detects Proxmox, KVM/libvirt, and Hyper-V hosts; enumerates guests; maps VMs to known LanLens devices by MAC address first, then IP address.
- Added VM-to-host relationship tracking with periodic reconciliation.
- Added auto deep scan policies: per-device scheduled deep scans with configurable interval (minimum 5 minutes), polled every 60 seconds.
- Added credential manager in Settings with masked display, per-type badge, and live connection test.
- Added Deep Scan panel in Device Detail with tabbed findings view (Hardware, OS, Services, Containers, Audit, Host/Guest).
- Added `paramiko` (SSH) and `pywinrm` (WinRM) as new backend dependencies.
- Database schema bumped to v1.4.0 — five new tables: `credentials`, `device_deep_scan_config`, `deep_scan_runs`, `deep_scan_findings`, `device_host_relationships`. Migration is idempotent and runs automatically on container start.
- Added global configurable port scan range in Settings (supports `top:N`, `1-65535`, `22,80,443`, `1-1024,8080,8443`). Default remains `top:1000`.
- Added single-port scan in Device Detail — scan one specific port number and merge result into the existing port scan record without overwriting other findings.

## v1.3.1 — Separate scan range from DHCP tagging

- Added dedicated `scan_start` and `scan_end` settings so scan targeting is no longer coupled to the DHCP range.
- Restored DHCP settings to their intended role for DHCP tagging only.
- Settings UI now exposes separate sections for DHCP tagging and ARP scan range.
- Clarified in the UI and docs that ARP scanning works directly only on the locally reachable Layer-2 network, not automatically across routed subnets.
- Keeps auto-detected host subnet defaults for the scan range when no explicit scan range is saved.

## v1.3.0 — Flexible scan ranges and smarter subnet defaults

- Added automatic host network detection via `netifaces` so LanLens no longer defaults to `192.168.1.0/24` when deployed on a different subnet.
- The configured `dhcp_start` and `dhcp_end` values now define the real IPv4 scan range instead of forcing a `/24` derived only from `dhcp_start`.
- Added support for extended scan ranges by summarizing the configured start/end range into one or more scan targets.
- Settings now show the detected host subnet range by default when no explicit scan range has been saved yet.
- Added validation so `dhcp_start` cannot be greater than `dhcp_end`.
- Improved logging to show whether the active scan range came from configuration, host auto-detection, or fallback defaults.
- Fixes #17 and addresses the requested flexibility from #5 and #6.

## v1.2.6 — Configurable host-mode port and release docs

- Added configurable `LANLENS_PORT` support so LanLens can listen on a custom HTTP port even when running in `network_mode: host`.
- Added `BACKEND_PORT` environment override for the internal nginx → FastAPI hop.
- Updated entrypoint startup output to show the configured host-mode URL instead of assuming port 7765.
- Updated Docker Compose and image healthchecks to use the configured external port.
- Clarified README release documentation so GitHub Releases are explicitly documented as required for release-based update checks and Telegram update notifications.

## v1.2.5 — Update detection & notification hardening

- Added backend `/api/settings/update/check` endpoint so update detection no longer depends only on a direct frontend GitHub call.
- Frontend update hook now consumes backend update-check results instead of hitting GitHub directly.
- Update notification endpoint now skips cleanly when no newer release exists.
- Existing server-side dedupe for already-notified versions remains in place.

## v1.2.4 — Server-side sessions & NEW badge state

- Removed browser `localStorage` / `sessionStorage` persistence from the LanLens app flow.
- Switched authentication to HTTP-only cookie-based session handling instead of browser-stored bearer tokens.
- Added server-side per-user device view tracking via `device_views`.
- NEW badge state is now computed on the backend and stays consistent across direct access and reverse-proxy access.
- Added `/api/devices/{id}/mark-viewed` for server-side viewed-state updates.
- Hardened migration logic so the `device_views` unique index is created even when the table already exists.

## v1.2.3 — Reverse-proxy path fix

- Fixed frontend base-path handling for reverse-proxy / subpath deployments.
- BrowserRouter now respects the deployed Vite base path instead of assuming `/`.
- Login redirect on 401 now resolves through the frontend base path.
- Logo asset paths and RDP download URLs now work correctly behind proxied subpaths.
- Added `frontend/src/vite-env.d.ts` so `import.meta.env.BASE_URL` builds cleanly in TypeScript.

## v1.2.2 — Bug fix: TopBar new-device counter

- Fixed the TopBar new-device counter to stay consistent with the Dashboard logic.

## v1.2.1 — Bug fixes & segment enhancements

- Fixed unregistered counter behavior for viewed devices.
- Improved segment filtering and IP usage display.

## v1.2.0 — Server URL, Telegram update notifications, sortable table & more device classes

- Added server URL setting for reverse-proxy deployments.
- Added Telegram update notifications.
- Added sortable device table and more device classes.
