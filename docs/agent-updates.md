# Agent updates managed by LanLens

LanLens can request updates for its Windows and Linux outbound inventory agents.
The endpoint retrieves the request through the same HTTPS server it already
trusts. No inbound WinRM/SSH port, remote shell command or separate enrollment
token is needed for an active registration.

## Request an update

1. Deploy the desired LanLens server version. The agent package comes from that
   running server, not from an unverified download URL or an independent latest
   release feed.
2. Open the device in LanLens and choose **Data sources → Agent updates**.
3. Check **Installed** and **Available**, then choose **Install update**.
4. Wait for the endpoint to contact LanLens. Connected managed agents poll about
   every 60 seconds, independently of their inventory interval/weekly schedule.
5. Check the final result and installed build. The agent service restarts during
   installation; device inventory, enrollment identity and schedule are retained.

Each request targets one device and one exact package digest. LanLens never
starts updates on its own. Repeated clicks while an update is active return
the same request. The update button is unavailable for revoked registrations.
Use **Device → Data sources → Disable agent** to revoke one Windows or Linux agent
without deleting its inventory or disabling other agents that share a reusable
installation token. The action requires a signed-in user and rejects subsequent
agent authentication; it does not remotely uninstall the local service or cancel
work already downloaded and running. Re-enrollment requires a new installation
token. Revoke a potentially exposed shared token separately to block new devices.
The existing read-only API token cannot submit update requests.

### Managing installed agents

**Deep Scan → Agents** lists all registered agents. Search by device, address or
version, or filter by status, platform and location.

- **Edit** changes one agent: schedule, update, disable.
- Select several agents to apply the same action to all of them. **Select all**
  extends the selection to every match of the current filter, not only the
  visible page.
- Agents that manage their schedule locally are skipped when schedules change.
  Only the device itself can switch back to central management, in the Windows
  tray settings or with `sudo lanlens-agent settings`.
- **Disable** rejects further reports and keeps the inventory. Disabled agents
  remain available under the filter **Disabled**. They need a new installation
  token to report again.
- A central schedule that the agent has not picked up yet is marked in the list.

Only administrators can use bulk actions.

### Updating many agents

**Deep Scan → Agents → Updates → Start distribution** requests the update for all outdated
agents. LanLens hands it out gradually: the next agent receives its update once
another one has finished.

1. Enter a small **Test group first**, for example 5, and choose **Start
   distribution**.
2. The progress bar shows how many agents are up to date, in progress or
   waiting. **Need help** lists agents that are stuck, with the reason.
3. If the test group works, leave the number empty and start the rest.

To choose the agents yourself, select them in the list and use **Update**. This
also repeats an update that failed before.

**Simultaneous updates** (default 10) limits how many agents download and
install at the same time. An agent that received its request but does not start
within 10 minutes, or does not finish within 30 minutes, no longer holds back
the others. **Stop rollout** withdraws all requests that no agent has received
yet; updates already started will finish. Agents whose last attempt at the same
version failed are skipped until you choose **Include failed updates**.

### Tracing an update

The device keeps every step in its change history (event `agent_update`): who
requested the update, the previous and the target version, download,
installation, success, failure with its reason, and a restored previous
version. The agent row itself only shows the most recent request.

### Enabling this on an older agent

Older agents cannot receive code for a management channel they do not yet have.
Run the current installation command from **Deep Scan settings** once on the
endpoint as administrator/root. An active saved registration is reused. After
the updated agent reports its capabilities, subsequent updates can be requested
from LanLens. The device panel displays this prerequisite instead of offering a
button that the older service cannot execute.

## Status meanings

| Status | Meaning and action |
|---|---|
| Waiting for agent | The request is saved. An offline endpoint keeps this state until it reconnects. |
| Downloading | The agent is fetching and verifying the fixed package files. |
| Installing | The replacement is being installed and the service restarted. |
| Up to date / succeeded | The endpoint confirmed the requested package, or an inventory report arrived from that exact package. |
| Cancelled | The rollout was stopped before the agent received the request. |
| Update failed | Download, validation or installation failed. Inspect the displayed reason and local logs. |
| Previous version restored | The replacement did not become usable and the updater restored the old installation. |

Failed requests do not cause an endless update loop. Fix the issue and choose
**Retry update** to create a new request. An old request's delayed completion
cannot overwrite the result of a newer one. If the server is replaced while a
queued request points to an earlier package, the agent refuses a mismatched
manifest; request the newly available package explicitly.

## Package verification and trust

The server advertises a small fixed manifest containing platform, version,
build, bundle ID, expected filenames, byte lengths and SHA-256 values. Windows
includes the installer/uninstaller, service/tray sources and icon. Linux
includes the agent and installer. Agents accept only their platform's known
paths under the configured server, refuse redirects, impose download limits
and verify every file before execution. Staging and update state remain private
to the privileged service. The server cannot supply arbitrary command strings
through the update API.

SHA-256 detects incomplete or mismatched files; server authenticity depends on
the configured HTTPS certificate policy. Linux uses system CA trust. Windows
uses the saved trust/pin policy for its existing server. A new target server
does not inherit another host's certificate exception. Explicitly bypassing
certificate verification also weakens authentication of downloaded agent code;
prefer a trusted certificate. Manifest checks do not replace TLS authentication.

On Windows, the service launches the verified installer separately so it can
stop the old service and replace locked binaries. On Linux, a fixed root-owned
systemd update unit performs the privileged replacement outside the inventory
daemon's restricted filesystem. Both retain rollback files and enrollment
configuration. If rollback itself fails, LanLens reports that condition and the
endpoint needs local repair; it is not shown as a successful update.

## Troubleshooting

- **Still waiting:** check that the endpoint service is running and can reach
  its configured HTTPS server. A long inventory schedule does not delay the
  separate control poll.
- **Verification failed:** check that the LanLens container and reverse proxy
  serve one consistent build. Do not bypass the hash check or execute the
  partially downloaded files.
- **Certificate/download failure:** fix DNS, connectivity and CA/pin trust;
  changing the server URL is a separate enrollment operation.
- **Install/restart failure:** inspect the Windows tray **Logs** or
  `sudo lanlens-agent logs` on Linux. For Linux also inspect
  `journalctl -u lanlens-agent-update.service`.
- **Revoked identity:** restore registration using a fresh installation command
  before requesting an update. An update does not reactivate revoked credentials.

If Linux rollback itself fails, the updater retains its recovery bundle under
`/opt/lanlens-agent/.recovery-<request_id>/`, with `recovery.json` describing the
saved files. A failed restore during a local installer run retains its
`.previous.*` directory and `backups.json`; the installer prints that path.
Keep these files for repair. Do not delete or rewind `agent.json`: enrollment
identity and the latest report sequence are deliberately preserved separately.

The agent reports bounded status/error codes, versions and package identity.
Enrollment tokens, bearer credentials and raw inventory are never included in
the update status shown in LanLens.
