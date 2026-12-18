# Windows inventory agent

The Windows service collects inventory under LocalSystem. A separate companion
in the signed-in user's notification area provides **Status**, **Settings** and
**Logs**. The service keeps running when the window is closed or the companion
is exited.

## HTTPS certificates

TLS verification is enabled by default. Under **Deep Scan → Agents → Install**, open **More options** and enable **Trust an untrusted certificate** if necessary. No certificate fingerprint is required.

The generated installation command allows untrusted certificate chains for downloading the installer, compiling and enrolling the agent, and subsequent inventory reports. The setting is persisted as a boolean in the protected agent.json configuration. HTTPS and a presented server certificate are required; redirects are disabled. With the explicit exception, chain, hostname and validity-date verification are bypassed. Bootstrap and installer use request-local certificate callbacks instead of PowerShell web cmdlets. The Windows trust store is not changed. Existing explicit fingerprint configurations retain their pin checks.

**Security warning:** an untrusted certificate chain cannot authenticate the server. An attacker could impersonate the server, deliver modified executable code, or intercept enrollment and reporting credentials. Prefer a normally trusted private or public CA certificate. Only enable the exception where the network and endpoint are trusted.

The Linux agent always uses the system CA trust store; see [Linux agent operation](linux-agent.md).

## Local diagnostics and updating existing Windows agents

Run the ordinary installation command again to update an existing Windows agent. No update switch or new enrollment token is required for an active registration, even if the original token has already been used or expired. Revoking a used single-use installation token disables that agent; expiration alone does not. Revoking a reusable token only blocks new enrollments. Deep Scan → Windows Agent also lets you copy that command without creating another token. Run elevated using the original server URL and certificate option. The existing agent registration, report sequence and configuration are retained. The service writes `C:\ProgramData\LanLensAgent\agent.log` (UTC); daily archives are named `agent-YYYY-MM-DD.log`. Older archives are removed after 30 calendar days when logging. Logs include collector status, report endpoint, counts, sequence, HTTP status and accepted device/run IDs, but never enrollment tokens, bearer credentials or inventory payloads. New enrollments persist the selected MAC to prevent switching adapters on reboot. Existing configurations without a saved MAC continue using the previous selection behavior; a 409 identity mismatch requires checking the enrolled device MAC. In Device → Deep Scan, agent status reports the last accepted sequence and run, and findings are grouped by source even without SSH/WinRM configuration. First and changed reports appear in Change Timeline; identical reports update the last-report status without adding timeline noise.

To disable a lost or compromised endpoint, sign in and use **Device → Data sources →
Disable agent**. Reports, settings and update progress from that registration are
then rejected; inventory/history and other fleet agents are retained. This works
independently of the installation token, including reusable tokens. Re-enrollment
of that device requires a new installation token: the old reusable token cannot
undo the revocation. If the shared installation token was also exposed, revoke
it separately in **Deep Scan settings** to prevent enrollment of new devices.

## Tray and reporting schedule

Open the LanLens tray icon or use its **Settings** and **Logs** menu items.
You can also open **Start → LanLens Agent** to show the window.
The companion uses German on a German Windows locale and English otherwise.

| View/action | What it shows or changes |
|---|---|
| Status | Service state, configured server, last successful/next scheduled sync, local timezone, version and update result |
| Settings | Server connection test and change action, schedule ownership, interval or weekday/time schedule |
| Synchronize now | Queue an inventory run on the existing service; no restart and no overlapping scans |
| Logs | Recent messages, severity filter, refresh and copy |

In **Settings**, choose **local** to manage a 5–1,440 minute interval or select
Monday–Sunday checkboxes and a local time. Choose **central** to retrieve and use
the schedule in the device's LanLens **Deep Scan** panel. Saving waits for the
service's acknowledgement and recalculates the next run. Central settings and
update requests are polled about every minute without forcing another inventory
run. The device view shows the last reported owner and effective schedule; local
ownership disables central edits until the endpoint switches back and reports.

Manual requests share the same inventory worker. An existing run is not
duplicated, and a request shortly after a report is queued until the server's
reporting limit permits it. The status distinguishes queued, running, accepted
and failed work. An unavailable service is shown as unavailable, not as success.

The normal companion can read safe status/logs, request synchronization and
change the schedule without reading the service's enrollment credentials.
Commands go through a local Windows named pipe with caller permissions. The
client checks that it is connected to the actual service process before sending
sensitive data. On the first start after an upgrade, legacy
`UserSettings\tray-settings.json` is imported once and the effective schedule is
retained with an explicit owner. Subsequent changes use the service; an old
settings file no longer competes with the selected local or central owner.

### Change the target server

1. Create a fresh installation token on the new LanLens server.
2. Open **Settings → Change server** and accept the Windows administrator/UAC
   prompt. Enter the new HTTPS URL and token in that elevated dialog.
3. Use the connection test, then apply the change.

The token is never passed on a command line or stored in the shared user
settings directory. The old registration is kept until the new endpoint,
registration and device identity are verified and the new private configuration
is saved. The service then sends inventory to the new server and attempts to
revoke the old registration. If old-server cleanup fails, the result tells you
to revoke the old registration manually. Use **Device → Data sources → Disable
agent** on the old server; revoking a reusable token alone is insufficient.
Previously stored server inventory remains.
Failure during validation or saving leaves the existing configuration usable.

Certificate exceptions and pins belong to their server. The new server starts
with normal certificate verification; an exception must be selected explicitly
for that target. A connection test does not send the existing agent secret to a
different host.

Every fresh installation performs one initial inventory report immediately after the service starts. The selected interval or weekly schedule controls all following reports.

## Updates requested from LanLens

Open **Device → Data sources → Agent updates** in LanLens to compare installed and
available builds, then request the verified package from the configured server.
The service downloads only the fixed package files, checks their size/SHA-256,
stages them privately and launches the verified installer separately. The
installer stops the service, preserves registration and settings, replaces the
binary and verifies startup. Failed installation restores the previous files
when possible and reports a failure or rollback instead of success.

The tray shows installed version and update progress. A service restart may
briefly make it unavailable. The installer closes the old companion before
replacing it; reopen **Start → LanLens Agent** afterward, or it starts at the next
sign-in. A failed request needs an explicit retry in
LanLens; it does not loop indefinitely. Older installations must run the current
installation command once locally to gain this management channel. See the
[agent update guide](agent-updates.md) for all states and recovery instructions.

### Upgrade, uninstall and source timeline

For an active saved identity, running the installation command for the same server upgrades the local binary without requesting another registration. A missing service or executable is repaired without replacing `agent.json`; the saved enrollment, MAC, reporting interval, TLS settings and sequence are preserved. The downloaded command always fetches the current installer, so a previously copied command can be reused after upgrading LanLens. If an update cannot start, the installer restores the previous executable when available. A missing or damaged local enrollment cannot be recovered from a single-use token: restore the original `agent.json`, or disable the previous agent in Device → Deep Scan before enrolling with a new installation token. Windows Settings → Apps → Installed apps → LanLens Inventory Agent supports uninstall after upgrade or new installation. Uninstall stops/removes the service, attempts authenticated revocation, removes owned local files/logs and the Windows app registration, and retains server inventory. A failed local cleanup retains the uninstall entry and script so it can be retried. App registration uses the native registry view and removes legacy 32-bit entries. If revocation fails, use Device → Deep Scan → Disable agent on the server; revoking a reusable token alone is insufficient. The device Deep Scan badges distinguish configured/enrolled sources without data from sources with stored observations; green means data exists, not that a source is currently online. Inventory changes are compared within each source, with individual findings and bounded before/after summaries. Missing collectors do not delete observations.


### Recovering a revoked registration

Create a **new installation command** under Deep Scan → Agents → Install and run it on the existing installation. The installer checks the saved identity through the authenticated `/api/agents/identity` endpoint. An active identity keeps its credentials and ignores the command's enrollment token. Only a definitive HTTP 401 allows registration with the supplied fresh token; used, expired or revoked tokens are still rejected by the server. A timeout, temporary server failure or an older server without this endpoint never causes automatic registration or deletion of local credentials. The installer may still update local program files if the asset downloads succeed, and warns when identity verification was unavailable.

Recovery uses the saved MAC and requires that adapter to be available. A legacy configuration without a MAC must have its enrolled `primary_mac` restored first; the installer never guesses which adapter was registered. A platform or saved-MAC mismatch is an error. Recovery stops the service and waits for its process to exit before reading its latest saved settings and replaces the configuration atomically after successful enrollment. The new identity starts at sequence zero; reporting interval, TLS settings and other saved options remain. If the new executable cannot start, the previous executable is restored with the newly issued credentials, never with the revoked identity. Missing or corrupt local credentials still require restoration or an explicit fresh installation.

The agent and tray executables embed the LanLens logo. Windows app registration also references the installed icon. Users receive read access to the icon and the uninstall launcher, read/execute access to the tray executable and Modify access only to its nonsecret `UserSettings` directory. The uninstall launcher requests administrator elevation before reading the private credentials or removing service files. Credentials and service code remain private. Updates stop an existing tray process before replacing it and retain a backup for rollback; the companion starts again at the next sign-in. Uninstall stops the companion and removes its owned files and settings together with the service files. Unrelated files are retained.

Every install or repair replaces the access rules on the installation directory and existing owned files, removes previous explicit grants and sets the owner to Administrators before reading credentials or downloading code. A linked installation directory or owned file is rejected. This also repairs a directory previously created with another user's write access; changing inherited permissions alone would leave those explicit grants intact.

Weekly schedules use the Windows local time zone and account for daylight-saving changes. A nonexistent spring time moves forward by the clock-change gap (02:30 becomes 03:30 for a one-hour change). A repeated autumn time runs at its first occurrence only. If installed-software collection fails, has no registry source or exceeds 2,000 applications, the report marks that collection unavailable and preserves the previous software inventory; it never reports a truncated list as a complete snapshot.
