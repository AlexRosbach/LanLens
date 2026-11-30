# Linux outbound inventory agent

Use the Linux Agent tab in Deep Scan settings to create an installation command for a trusted LanLens HTTPS endpoint. The installer requires root, systemd, Python 3 and curl. HTTPS certificate verification uses the operating system CA trust store. Enrollment, identity checks and reports refuse redirects, including redirects to another HTTPS host. Mount or install the appropriate private CA before installation when needed.

Each endpoint uses one single-use installation token. Token expiration limits enrollment; revocation disables the associated installed agent. The secret reporting credential is stored only in `/etc/lanlens-agent/agent.json`, under a private root-owned directory. Status and error output never print it.

## Identity, updates and recovery

New enrollment prefers the default-route interface and persists its MAC as the device identity. A later interface-order change, Docker bridge or temporarily unavailable adapter does not replace that identity. Older configurations without a saved MAC obtain it from the authenticated server identity endpoint before sending inventory. They do not guess an identity from the current interface list.

Running the installation command again for the same server updates an active installation without consuming another token. The installer stops the service while it validates and saves configuration, retains enrollment and schedule settings, replaces the downloaded source only after validation, and restarts the previous service if preparation fails. A revoked registration requires a fresh installation token. A revoked legacy configuration without a saved MAC must have its enrolled `primary_mac` restored before recovery; a different server URL is rejected.

The first report runs after service start. Following reports use either the selected interval or local Monday–Sunday weekdays and time. Weekly delays use the operating system timezone rules: a spring DST gap advances the selected wall time by the gap, and a repeated autumn time is scheduled only at its first occurrence. Central changes arrive with the next successful report. Sequence state is saved atomically before a request, so a lost acknowledgement cannot cause the same sequence to be replayed after restart.

## Existing local commands and diagnostics

- `sudo lanlens-agent status`: service state and a safe subset of schedule configuration.
- `sudo lanlens-agent restart`: restart the service and trigger the initial report.
- `sudo lanlens-agent logs`: recent service journal messages.

The service also writes `/var/log/lanlens-agent/agent.log`, rotates daily in UTC, and retains up to 29 daily archives plus the current file. Logs contain acceptance status, sequence numbers and actionable HTTP/network/configuration failures; they do not contain raw reports, credentials or response bodies. HTTP 401 requires checking revocation; HTTP 409 requires checking saved identity/sequence; HTTP 422 indicates report validation; HTTP 429 indicates the reporting limit. A redirect is rejected and must be fixed in the configured endpoint or reverse proxy.

## Inventory coverage and limits

The agent reports hardware, OS/kernel, installed packages and running services. Where installed and permitted, it also collects Docker/Podman containers, Docker engine metadata, Kubernetes pod identity/status/images, libvirt guests and networks, and Proxmox QEMU/LXC inventory. Missing optional tools do not fail the whole inventory.

Container and Kubernetes output includes selected inventory fields rather than command lines, environment variables or credentials. Proxmox configuration observations retain names, MAC addresses and selected numerical hardware fields; raw configuration files and snapshot sections are not uploaded. Confirmed guest MACs reuse the same host/guest reconciliation contract as SSH scans. Ambiguous identities, unmatched guests and manual host relationships are not silently replaced; unmatched observations remain available as findings without creating new devices.

Collector subprocesses have execution deadlines and bounded output; timed-out process groups are terminated. Findings and reports have additional size limits, and omitted oversized findings are logged. Large inventories can reach these limits; the log identifies the affected collector. A failed, oversized or over-2,000-package software snapshot is marked unavailable and leaves the previous software observation intact instead of claiming packages were removed. This is a bounded local inventory collector, not an unrestricted copy of host configuration.
