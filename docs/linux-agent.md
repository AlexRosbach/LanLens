# Linux outbound inventory agent

Use the Linux Agent tab in Deep Scan settings to create an installation command for a trusted LanLens HTTPS endpoint. The installer requires root, systemd, Python 3 and curl. HTTPS certificate verification uses the operating system CA trust store by default. Enrollment, identity checks and reports refuse redirects, including redirects to another HTTPS host. Mount or install the appropriate private CA before installation when needed.

## HTTPS certificates

For a self-signed or otherwise untrusted server certificate, enable **Explicitly
trust an untrusted certificate** before generating the Linux installation
command. This adds an explicit installer option and persists it in the private
root-owned agent configuration. It applies to the bootstrap download,
enrollment, reporting, settings polling and centrally requested updates. HTTPS,
a presented certificate, the configured origin, checksum validation and redirect
refusal remain required; the system trust store is not modified.

**Security warning:** this exception disables certificate-chain, hostname and
validity-date verification for that server. A network attacker could impersonate
the server, modify the downloaded installer or intercept enrollment/reporting
credentials. Prefer a certificate issued by a trusted private or public CA, and
enable the exception only for a trusted endpoint and network. Reuse the same
option when repairing an existing agent. When changing to another server with
`sudo lanlens-agent settings`, the wizard asks for a fresh, explicit choice and
defaults to normal verification.

By default, each endpoint uses one single-use installation token. Token expiration limits enrollment; revocation disables the associated installed agent. For staged fleet rollouts, create a **reusable** installation token in LanLens: it can enroll multiple Windows and Linux endpoints until it expires (or indefinitely when selected). Revoking a reusable token stops new registrations but does not disable already installed agents; disable those individually from their device instead. The secret reporting credential is stored only in `/etc/lanlens-agent/agent.json`, under a private root-owned directory. Status and error output never print it.

## Centrally disabling an agent

Sign in to LanLens, open **Device → Data sources → Disable agent**, and confirm the
action. The server immediately rejects that registration's subsequent reports,
settings requests and update progress. The device, its inventory and scan history
remain available. This works for Windows and Linux, including agents enrolled
with a reusable token; other fleet agents and the shared installation token are
unaffected. A running local service is not uninstalled remotely.

To restore the same device, create a **new installation token/command** and run
it on the endpoint. The original reusable token cannot reactivate that revoked
registration. If the reusable installation token itself may have been exposed,
also revoke it in **Deep Scan settings** to prevent enrollment of new devices.
Already enrolled, uncompromised fleet agents keep working.

## Identity, updates and recovery

New enrollment prefers the default-route interface and persists its MAC as the device identity. A later interface-order change, Docker bridge or temporarily unavailable adapter does not replace that identity. Older configurations without a saved MAC obtain it from the authenticated server identity endpoint before sending inventory. They do not guess an identity from the current interface list.

Running the installation command again for the same server updates an active installation without consuming another token. The installer stops the service while it validates and saves configuration, retains enrollment and schedule settings, replaces the downloaded source only after validation, and restarts the previous service if preparation fails. A revoked registration requires a fresh installation token. A revoked legacy configuration without a saved MAC must have its enrolled `primary_mac` restored before recovery; a different server URL is rejected.

The first report runs immediately after a fresh installation. Later service restarts retain the saved next run instead of forcing an extra inventory. Following reports use either the selected interval or local Monday–Sunday weekdays and time. Weekly delays use the operating system timezone rules: a spring DST gap advances the selected wall time by the gap, and a repeated autumn time is scheduled only at its first occurrence. Centrally managed settings are refreshed by the control poll and successful report acknowledgements. Sequence state is saved atomically before a request, so a lost acknowledgement cannot cause the same sequence to be replayed after restart.

## Local commands and diagnostics

The installed `lanlens-agent` command talks to the running daemon. It does not
start a second inventory process. Status is readable without root; settings,
manual synchronization, logs and restart require root or `sudo`.

| Command | Result |
|---|---|
| `lanlens-agent status` | Service state, target, last/next sync, effective schedule, timezone and agent version |
| `lanlens-agent status --json` | The same nonsecret status for scripts |
| `sudo lanlens-agent settings` | Interactive settings wizard with a final confirmation |
| `sudo lanlens-agent sync` | Queue a scan without restarting the service |
| `sudo lanlens-agent sync --wait` | Wait for the result; report success only after server acknowledgement |
| `sudo lanlens-agent logs --lines 100` | Read recent local messages |
| `sudo lanlens-agent logs --follow --level warning` | Follow warnings and errors |
| `sudo lanlens-agent restart` | Explicitly restart the systemd service |

The settings wizard covers the HTTPS target, a masked enrollment token when
changing servers, schedule ownership, and either a 5–1,440 minute interval or
selected Monday–Sunday weekdays and `HH:mm`. It shows the proposed settings
before saving. Type `cancel` or press Ctrl+C while entering values to discard
the draft. No token is placed in shell history or printed in the confirmation.
After confirming and sending a change, Ctrl+C only stops waiting for its reply;
the daemon may still complete it. The CLI returns exit code 2 for an unconfirmed
result. Check `lanlens-agent status` before attempting another registration.

**Local** ownership keeps the endpoint's schedule even when the central desired
schedule changes. **Central** ownership fetches the current server settings.
Schedule changes recalculate the next run immediately. A separate control poll
checks central settings and update requests about every minute without forcing
an inventory scan. The LanLens device view shows the last reported owner and
actual schedule; switching ownership becomes visible there after the next
accepted inventory report.

To switch servers, obtain a fresh installation token from the new LanLens
instance and use the wizard. The daemon checks the new HTTPS endpoint and
registration before atomically replacing its saved configuration. Until that
succeeds, the previous server and credentials remain active. Only after saving
does it attempt to revoke the old registration. If cleanup at the old server
fails, disable that registration in the old server's **Device → Data sources** view.
Revoking a reusable installation token alone does not disable it. Inventory already
stored on either server is retained. The Linux client uses normal certificate
verification for a new server unless the settings wizard explicitly enables the
untrusted-certificate exception; install the new server's CA in the operating
system trust store whenever possible.

Before collecting, the agent asks LanLens whether it may start. While it waits,
`lanlens-agent status` shows the position in the queue next to **Next sync**; the
service state stays `idle`. A failed report is repeated the same day. See
[Staggered agent reports](agent-reporting.md).

Manual and scheduled inventory share one worker. A request during a scan joins
that work instead of creating an overlapping scan; a request immediately after
a report waits for the server's reporting limit. Inspect status or use
`sync --wait` to distinguish a queued request from an accepted report.

The service also writes `/var/log/lanlens-agent/agent.log`, rotates daily in UTC, and retains up to 29 daily archives plus the current file. Logs contain acceptance status, sequence numbers and actionable HTTP/network/configuration failures; they do not contain raw reports, credentials or response bodies. HTTP 401 requires checking revocation; HTTP 409 requires checking saved identity/sequence; HTTP 422 indicates report validation; HTTP 429 indicates the reporting limit. A redirect is rejected and must be fixed in the configured endpoint or reverse proxy.

## Updates requested from LanLens

Use **Device → Data sources → Agent updates** to inspect the installed version and
request the bundle shipped by the current LanLens server. The daemon retrieves
the request through its outbound HTTPS connection; no SSH or inbound port is
needed. A separate root-owned systemd update service verifies the fixed manifest
and both package files, stages the update, retains identity/settings, and checks
the replacement service. Failure restores the previous files when possible and
reports the actual result. A failed request is not repeatedly installed: retry
explicitly from LanLens after fixing the reported problem.

An older installation without this update service must run the current
installation command once locally. See [centrally managed agent updates](agent-updates.md)
for the complete workflow and status meanings.

## Inventory coverage and limits

The agent reports hardware, OS/kernel, installed packages and running services. Where installed and permitted, it also collects Docker/Podman containers, Docker engine metadata, Kubernetes pod identity/status/images, libvirt guests and networks, and Proxmox QEMU/LXC inventory. Missing optional tools do not fail the whole inventory.

When Docker is available, every distinct local container image (including
stopped containers) is additionally reported as an application. LanLens uses
the image repository/name as the application name and its tag or digest as the
version; it marks the publisher as **Docker image**. This makes the image
visible in **Applications** alongside ordinary package-manager software without
requiring Docker access for the server.

Container and Kubernetes output includes selected inventory fields rather than command lines, environment variables or credentials. Proxmox configuration observations retain names, MAC addresses and selected numerical hardware fields; raw configuration files and snapshot sections are not uploaded. Confirmed guest MACs reuse the same host/guest reconciliation contract as SSH scans. Ambiguous identities, unmatched guests and manual host relationships are not silently replaced; unmatched observations remain available as findings without creating new devices.

Collector subprocesses have execution deadlines and bounded output; timed-out process groups are terminated. Findings and reports have additional size limits, and omitted oversized findings are logged. Large inventories can reach these limits; the log identifies the affected collector. A failed, oversized or over-2,000-package software snapshot is marked unavailable and leaves the previous software observation intact instead of claiming packages were removed. This is a bounded local inventory collector, not an unrestricted copy of host configuration.
