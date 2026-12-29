# Category reconciliation and manual sync jobs

## Select devices for bulk sync

Under **Settings → Inventory tools → CMDB → i-doit → Device sync policy**, choose **Custom conditions**. For example, choose **All selected conditions (AND)**, check **Known i-doit SYSID** and **LanLens agent installed**, then save. **Sync all now** and the scheduler use the saved selection. **Any selected condition (OR)** includes devices that meet at least one of the checked conditions.

Only registered devices qualify. A known SYSID is a nonblank SYSID saved in LanLens. An installed agent means an agent identity linked to this device that has not been revoked. It can be offline. **Sync enabled on the device** checks the individual opt-in. Scheduled runs always require that opt-in in addition to the selected policy. The **Sync now** button on a single device still allows an explicit manual sync.

The original three policies keep their behavior. The equivalent custom selection for the example above is a partial update to `PUT /api/idoit/config`.

```json
{
  "idoit_sync_scope": "custom",
  "idoit_sync_match": "all",
  "idoit_sync_conditions": ["known_sysid", "agent_installed"]
}
```

Use `any` for OR and `manual` for the individual opt-in condition. An empty custom selection is rejected.

## What appears in the logbook

LanLens compares the linked object's title with the value from `cmdb.object.read` before sending `cmdb.object.update`. An explicit `C__CATG__GLOBAL.title` mapping takes precedence. Manual syncs and retries still compare categories, even when the local inventory looks unchanged. An unchanged comparison completes successfully with `upstream_write_performed: false`. LanLens keeps its own sync history for diagnostics.

[i-doit records changes in its object logbook](https://kb.i-doit.com/de/grundlagen/logbuch.html). Leave logging enabled. If patch history is enabled, new patches and the initial bounded backfill still generate their own entries. A mapped field that changes every scan, such as a last-seen timestamp, also counts as a change.

## Category comparison

Each target category is read once per sync run; the in-memory snapshot is advanced after acknowledged writes. Missing, ambiguous or duplicate incoming identities are not written. Reads that fail prevent writes to that category. Only changed fields are sent for an existing entry. No deletion of foreign or stale inventory is performed; the only exceptions are the archiving of LanLens' own memory modules on virtual machines and the certificate cleanup an administrator starts, both described below. The category save response must supply an entry ID on create (see https://kb.i-doit.com/en/i-doit-add-ons/api/methods/v1/cmdb.category.html). No speculative retries after failed or uncertain saves.

Applications use object ID plus assigned version; parallel installed versions remain distinct. Old versions are not automatically removed. OS uses object ID. Memory module identity is stored in the title using the slot or valid serial; legacy observations without identity are skipped. Linux total memory is a separate aggregate; individual Linux modules require working dmidecode and sufficient privileges. Disk identity uses serial and the existing locator matching logic. Certificates use serial or common name plus expiry, independent of the date notation i-doit returns (see below); connections use protocol and port range. Unknown categories require a title or a known singleton identity. Unresolved containers never produce raw application rows.

Different installed names such as x86/x64 aliases can resolve to the same Application object and version. Compatible assignments are combined before reconciliation; parallel versions remain separate. Generated publisher/container/image evidence is retained. Conflicting publishers, licenses or operator-provided descriptions still produce an ambiguous result and no write for that identity.

VMware CPU inventory has a stable source identity, independent of the current vCPU count or the availability of a guest-reported model. A VM without a guest model uses the title `Virtual CPU [LanLens VMware]`. A uniquely identified older LanLens `N vCPU` row with its matching VMware description and core count is updated in place. Multiple legacy rows require manual resolution; LanLens does not delete them or guess which one to reuse. Similarly named operator-owned rows are preserved.

Unmatched applications remain warnings in the sync log, with a retryable synced_with_warnings state and no device last_error solely for missing applications. The bulk run shares an application catalog and title lookup cache. A matching revision change invalidates old payload hashes.

POST /api/idoit/devices/{id}/sync and POST /api/idoit/sync-all now return HTTP 202 with a job_id; GET /api/idoit/sync-jobs/{job_id} reports queued/running/completed/partial/failed and bulk progress. A completed task is evaluated against its actual result: complete failure and mapping errors are failed jobs; mixed results, category warnings and skipped matches are partial jobs. Bulk results retain success/failure/skipped counts and a warnings count (the number of synchronized devices with warnings). The UI distinguishes failures, warnings, missing matches and an empty eligible-device selection instead of reporting every finished task as successful. Jobs and the manual/automatic synchronization lock are process-local (single backend worker). A restart interrupts a job; restart the sync to reconcile from the upstream snapshot. The sync log records per-category created, updated, unchanged, ambiguous, failed counts.

The device page shows translated status labels with a short explanation. Policy skips and missing object matches are neutral, preview-only states indicate that no write has taken place, and synchronization with notes is amber. Red is reserved for an actual synchronization or mapping failure. Technical diagnostics remain available in collapsed details instead of displaying every stored message as a red error block.

No live i-doit data is included in the regression fixtures.

### Guest operating system

The CSV export, dry run and live sync use the latest usable OS from a successful WinRM, SSH or agent scan. If none is available, LanLens checks the documented device OS, then a [verified VMware guest name](vsphere-discovery.md#guest-operating-system). For example, `Debian GNU/Linux 12 (64-bit)` yields version `12`. The normal match-only or create-missing policy applies to the OS object.

When LanLens creates a VMware fallback assignment, it records the target, entry ID and assigned values locally. A later guest scan can update that row in place if its contents still match. An existing match for the new OS takes precedence. LanLens never redirects an unrelated row or moves a license to another product. Manual edits, an installation date or a license protect the old assignment from redirection. In those cases the new OS can appear alongside the old one. Repeated comparisons of identical values skip the write.

### Windows operating-system editions

Recognized Windows Server and Windows desktop editions (including **Standard**) are split from the product name. The canonical OS object (for example `Windows Server 2019`) is resolved first; the detected edition is resolved in `C__CATS__APPLICATION_VARIANT` on that object and linked by ID via `C__CATG__OPERATING_SYSTEM.assigned_variant`. Catalogs without a canonical object that model each edition as its own OS object (for example `Windows Server 2019 Standard`) are matched exactly by the detected edition instead; the edition is then part of the object, so no variant is added. The existing OS-object creation policy remains in effect; missing variant entries on a resolved object are created only after an unambiguous read. Existing uniquely identified edition-specific assignments without a linked license are updated in place when possible; ambiguous matches are not rewritten. Other operating-system names retain the existing behavior. No legacy OS objects are deleted or renamed.

Multiple service observations for a shared transport port are consolidated before reconciliation. Incomplete TLS checks without a certificate name and expiration are excluded; consistent certificate observations from multiple endpoints are combined. Model manufacturer resolution reads the documented dialog once per synchronization run and uses existing IDs; ambiguous or failed lookups do not change the manufacturer. Because the model title is a Dialog+ that depends on the manufacturer, a failed or ambiguous manufacturer lookup also leaves the model title unchanged so the remaining model fields (such as the serial number) still save, and a changed model title is always sent together with its manufacturer. Hardware manufacturer evidence takes precedence over a MAC vendor, except for a manual vendor override.

### Amounts, units and missing data

Clock speeds and capacities are always sent together with their unit. i-doit converts an amount with the unit of the same request, so sending only the changed half used to produce values such as `0 GHz` or `2.5 THz`. The next sync corrects existing entries.

- **Frequency unit:** LanLens reads the `frequency_unit` dialog and looks for the constant `C__FREQUENCY_UNIT__GHZ`, then for the title `GHz`. If the dialog cannot be read, it uses the unit ID found in the object's own CPU entries, then the ID documented by i-doit (3), and reads the entry back to verify it. If the unit stays unresolved, neither value is written and the warning states the reason and the titles the dialog returned.
- **Clock speed:** only values between 0.1 and 10 GHz count. If the system reports none, LanLens uses the base clock in the model name (`… @ 2.50GHz`); otherwise the field is left alone.
- **Memory type:** firmware reports a number, which i-doit would read as the ID of one of its own dialog entries. LanLens sends the name (`DDR4`) or nothing. A wrong type left by an earlier version is replaced or cleared; a type maintained by hand is kept.
- **Placeholders** such as `Unknown`, `Not Specified` or `To be filled by O.E.M.` are not transferred.

### Memory of virtual machines

A virtual machine has no memory modules. Hypervisors emulate them, for example three "modules" of 16 GB for 48 GB. LanLens writes one entry named `System memory` with the total. It recognizes a virtual machine by its VMware link or by its own firmware (VMware, Hyper-V, KVM/QEMU, Xen, VirtualBox and others), never by the MAC address vendor. Physical servers keep one entry per installed module.

Module entries that LanLens wrote for a virtual machine (`[LanLens memory: …]`) are archived once the total exists; they can be restored in i-doit. Emulated VMware modules without that marker are archived only if **overwrite existing values** is enabled. Other entries are left unchanged and mentioned in the sync log.

### Container application matching

Docker/Podman JSON lines, the earlier tab-separated agent output and Kubernetes-shaped pod inventory are parsed as container observations. The image repository is the Application product name; an explicit tag or digest becomes the assigned version. Registry ports and repository paths remain part of the product identity. An existing Application object with exactly that name is used first; otherwise the product name in the path is matched, so `alexrosbach/lanlens` belongs to `LanLens`, `docker.n8n.io/n8nio/n8n` to `n8n`, `portainer/portainer-ce` to `Portainer` and `vaultwarden/server` to `Vaultwarden`. Spaces, hyphens and capitals do not matter (`pihole/pihole` and `Pi-hole`). Separate programs stay separate: `grafana/agent` is not matched to `Grafana`. Several matching objects are reported as ambiguous. Container names and image references remain in the assignment description; repeated containers using the same product/version are combined. Docker engine metadata and malformed structured observations are not application names. Existing plain product-name observations remain supported. Containers only match existing Application objects; they never create new catalog objects automatically.

## Certificates

A certificate is the same entry when the common name and the expiration date match. The date is compared as a calendar day, so `2026-07-01`, `01.07.2026` and a date returned as an object are equal. A different readable date is a renewal and gets its own entry. If i-doit returns no readable date, LanLens reuses an entry of the same name only when its description contains `Discovered by LanLens`.

Earlier versions compared the raw date text and could create the same certificate on every sync. If several such copies exist and all were written by LanLens, the one with the lowest entry ID is maintained. A sync does not change or delete the other copies.

### Clean up existing copies

**Settings → CMDB → i-doit → Duplicate certificates in i-doit** (administrators only) searches all linked objects and lists the copies. The search only reads. After confirmation LanLens archives the selected copies; i-doit keeps archived entries and can restore them.

- The entry with the lowest ID stays. It is the one later syncs maintain.
- An entry is a copy only if name, expiration date, subject, issuer and SANs are equal and its description contains nothing but lines written by LanLens. Manually created entries and entries with added notes are never archived.
- Entries without a readable expiration date are only counted, because they could be renewals.
- Each object is read again right before archiving. Entries that no longer qualify are skipped and reported.
- Each changed object gets an entry in the sync log with the archived entry IDs.
- The task waits for a running sync. After three consecutive connection failures it stops and reports how many objects were not processed.

API: `POST /api/idoit/certificate-copies/search` and `POST /api/idoit/certificate-copies/archive` with `{"objects": [{"object_id": 1, "entry_ids": [2, 3]}]}`. Both return HTTP 202 with a `job_id` for `GET /api/idoit/sync-jobs/{job_id}`. Integration tokens cannot use them.
