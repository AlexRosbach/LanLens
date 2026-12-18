# Patch history (Linux and Windows)

LanLens records which updates were installed on Linux and Windows devices and
when, shows them under **Device → Deep Scan → Patches** and across all devices
under **Patches**, and can transfer them to i-doit.

## Sources

| Platform | Source | Contents |
|---|---|---|
| Debian, Ubuntu and derivatives | `/var/log/apt/history.log`, including rotated `history.log.N.gz` | One entry per apt run: time, command, upgraded, installed and removed packages with old → new version, errors |
| RHEL, Rocky, Alma, Fedora, SUSE | `rpm -qa` installation times | Packages installed within 10 minutes of each other form one entry |
| Windows | Windows Update history (`Microsoft.Update.Session`), plus `Get-HotFix` | Title, KB, date, result (succeeded, failed, …), install/uninstall |

All four collection paths deliver the same data:

| Collection path | Linux | Windows |
|---|---|---|
| Deep Scan with credentials | SSH | WinRM |
| Outbound agent | Linux Agent | Windows Agent |

The collectors are read-only and need no new permissions. They are part of every
Deep Scan profile that already collects software.

- **Reboot required:** on Debian/Ubuntu LanLens also checks `/var/run/reboot-required`.
- **Defender signature updates** are left out of the Windows history because they
  arrive several times a day and would hide the actual patches.
- **Limits:** the newest 150 KB of the apt history, the newest 2,500 rpm records, and
  up to 200 Windows Update entries plus 150 hotfixes are read. LanLens keeps the
  200 newest entries.
- **Nothing is deleted:** if a collector fails or is unavailable (for example on
  Alpine), the previous patch history remains.
- **rpm:** rpm only knows the currently installed version of each package. An entry
  therefore means "these packages were installed or updated at this time".
- **Time zones:** apt times are the device's local time. rpm and Windows Update
  times are UTC (marked with `Z`). `Get-HotFix` only gives a date.

## In LanLens

**Device → Deep Scan → Patches** shows the last patch, the number of patches in
the last 30 and 90 days, failed installations, and whether a reboot is required.
The table below lists each entry with its date, change, type, result and
packages/KB. The compact view only shows the summary line.

"Patch" means a successful update (apt upgrade, rpm update, Windows update or
hotfix). A newly installed or removed package appears in the table, but it does
not count as the last patch.

New patches appear in the device's change timeline (`patch/patch_history`)
together with the new entries. The REST API returns the normalized history via
`GET /api/devices/{id}/deep-scan/findings?finding_type=patch`.

## Patches across all devices

Enable **Settings → Features → Inventory → Show Patches in sidebar** (Advanced
View). The **Patches** entry appears below **Applications** and works the same way:

- Group by patch to see which devices have it, or by server/device to see its
  patches. Open a row for version, date and result of every installation.
- Windows updates are grouped by KB number, Linux updates by package. Newly
  installed or removed packages are listed under Applications, not here.
- Filter by device, patch or KB, version, device class, source, type, result,
  platform and period. The default period is the last 90 days.
- The view uses the latest patch history of each active device. An update run
  with more than 100 packages keeps the names of the first 100; the page states
  how many are not listed.

The same data is available via `GET /api/inventory/patches`.

## Transfer to i-doit

i-doit has no built-in category for the patches installed on a server. Its
*Version* category has a *Patch level* field, but belongs to applications,
operating systems and services. Those objects are shared by many servers, so
LanLens does not write there.

There are two independent ways, and both can be used together.

### 1. i-doit logbook (recommended)

Enable **Settings → CMDB → i-doit → Write patch history to the i-doit logbook**. During
each sync, LanLens writes every new entry as an entry in the logbook of the
linked object (`cmdb.logbook.create`, source *External*). The message reads,
for example:

```
LanLens: Patch: 2024-12 Cumulative Update for Windows 11 … (KB5048667)
LanLens: Patch: apt: 14 upgraded (libssl3, openssl, linux-generic +11)
```

The description contains the time, type, result, source, command and the
package list.

- **No duplicates:** LanLens stores, per device, the newest transferred entry for
  the linked object. A further sync without new patches writes nothing.
- **First activation:** only the 25 most recent entries per object are transferred,
  and at most 50 per sync after that. Larger backlogs continue in the next sync.
- **Relinked or recreated object:** it receives its own bounded history.
- **Errors:** if i-doit rejects an entry (for example because of missing logbook
  permissions for the API user), the sync is marked *with warnings*. The entries
  that were already written stay; the rest are retried on the next sync.
- **Dry run:** the preview lists the pending entries under `patchLogbook`.

No custom category is needed. The logbook is the native place for history in
i-doit.

### 2. Status fields in a custom category

For a quick view in the object (or for reports), map these sources in the i-doit
mapping to fields of a custom category:

| LanLens field | Content | Suitable i-doit field |
|---|---|---|
| `last_patch_at` – *Last patch date* | `YYYY-MM-DD` | Date |
| `patch_last_title` – *Last patch (title)* | Title of the latest installed patch | Text |
| `patch_reboot_required` – *Reboot required* | `yes` or `no`; empty if the system does not report it | Text |
| `patch_failed_count` – *Failed patches* | Failed or aborted installations in the stored history | Text |
| `patch_count_30d`, `patch_count_90d` – *Patches in 30/90 days* | Number | Text |
| `patch_kb_numbers` – *Installed KB numbers* | `KB5031364, KB5030219, …` (Windows) | Text area |
| `patch_list` – *Patch list* | The latest 50 patches with date and packages | Text area |
| `patch_summary` – *Patch status (summary)* | Last patch, number of patches in 30/90 days, failed entries, reboot status, the 10 latest entries | Text area |

Example: create the custom category *Patch status* in i-doit
(**Administration → Data structure → Custom categories**), assign it to the
object types you need, and enter the targets in LanLens, for example:

```
patch_summary  →  C__CATG__CUSTOM_FIELDS_PATCHSTATUS.f_textarea_c_1734000000000
last_patch_at  →  C__CATG__CUSTOM_FIELDS_PATCHSTATUS.f_date_c_1734000000001
```

The constant and field keys are shown in i-doit under the custom category
configuration. LanLens keeps exactly one row of a custom category up to date. If
an object already has several rows, LanLens does not write and reports the
ambiguity in the sync log. Both fields are unmapped by default.
