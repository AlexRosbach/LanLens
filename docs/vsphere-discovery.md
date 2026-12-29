# VMware vSphere, vCenter and standalone ESXi

LanLens discovers virtualization inventory directly from a configured VMware endpoint. Discovery reads inventory only. The optional i-doit SYSID action writes one explicitly selected custom attribute after a successful CMDB association; it never changes VM power, networking, disks or notes.

## Setup and supported endpoints

1. Enable Advanced View and **Settings → System → Features & advanced → VMware**.
2. Open **Deep Scan → VMware** and save the HTTPS origin, username and password.
3. Test the connection, select inventory fields and mappings, then start discovery. **Reset to defaults** restores the standard fields and removes all mappings; it takes effect when you save.

One endpoint is configured at a time. vCenter 7+ uses the REST session and inventory APIs. Standalone ESXi 7+ is detected from SOAP `ServiceContent.about.apiType = HostAgent` when the REST session endpoint is unavailable. It uses a session-scoped ContainerView and the paginated PropertyCollector. Failed authentication or TLS verification does not trigger a fallback to an insecure transport. Both paths use the same validated, DNS-pinned HTTPS transport, response-size limits and session cleanup.

Use a dedicated account with inventory read access and `System.View` on the relevant hosts and VMs. The account needs no guest credentials or VM control privileges. Visibility restrictions affect which objects and tags can be read. Additional write privileges are required only if SYSID writeback is enabled.

Certificate and hostname verification are on by default. Prefer the system trust store or mount a combined CA bundle read-only and set `SSL_CERT_FILE`. An administrator can explicitly disable verification for this endpoint; the choice also applies to REST, VI/JSON and SOAP. The UI warns that this can expose credentials and inventory to interception. Passwords are encrypted using the existing Fernet credential store and are never returned by configuration APIs. Changing the origin or username requires entering the password again.

Disabling VMware blocks discovery, tests and mapping-definition lookups, and preserves configuration and observations. Disabled or ambiguous observations do not supply preferred hardware or VMware i-doit mapping values.

## Inventory and matching

Discovery collects accessible hosts, VMs, datacenters, clusters and networks. Host placement supplies cluster/datacenter relationships when unambiguous. Powered-off or suspended VMs remain visible without VMware Tools or guest IP addresses. Their power state does not establish network reachability. Standalone ESXi supplies its host and VM inventory through SOAP; it has no vCenter CIS tagging service.

VM observations contain available instance/BIOS UUIDs, hardware MAC addresses, guest IPs, guest OS, provisioned vCPU/RAM, disks, the hardware details listed below and selected attributes. A standalone VM without a vCenter instance UUID uses its BIOS UUID only when the ESXi host UUID is available, within that endpoint/host scope. Missing host UUIDs disable this fallback and standalone SYSID writeback. Duplicate UUIDs, contradictory identities or a changed/disappearing ESXi host UUID are treated as conflicts, never as permission to merge devices. Repeated scans retain the original scope check; a conflicting scan cannot establish a replacement identity by itself.

Existing devices are matched conservatively by real MAC, unique guest IP and exact case-insensitive VM name/hostname. Prior scoped VM identity protects existing associations when hardware changes. Conflicting candidates remain inventory-only. A scanner-generated IP identifier can be upgraded to a verified MAC; real MACs and operator data are not replaced. Unmatched VMs with non-conflicting real MACs are created as unregistered devices. Hosts are linked to existing LanLens devices by exact hostname or IP. If the name in VMware matches no device, the MAC or IP address of a VMkernel adapter is used, except for addresses that also belong to a VM (nested ESXi). Unmatched hosts stay in the VMware inventory; no device is created for them.

A successful scan marks previously observed objects that are absent from its result as stale. It also retires obsolete **VMware-generated** host relationships when a VM moves to an unlinked host, disappears or becomes ambiguous. Manual and other collectors' host relationships are preserved. The change is recorded in the device timeline; an old ESXi host is no longer exported as a current VMware relationship.

The limits are 100 hosts, 5,000 VMs, 2,000 networks and 128 disks per VM. Discovery runs as a background job with a 900-second collection deadline. REST requests are concurrency-limited; SOAP inventory is retrieved in pages of up to 100 objects, with bounded total objects and checked continuation tokens. A failed discovery does not replace the previous inventory snapshot. Manual and scheduled operations share a lock.

## Hardware details

| Object | Values |
|---|---|
| VM | vCPU, sockets and cores per socket, RAM, disks with capacity, datastore and thin/thick provisioning, network adapters with type, MAC and network, storage controllers, firmware, Secure Boot, vTPM, VM hardware version, VMware Tools version, passed-through devices and vGPU profiles |
| ESXi host | Manufacturer, model, serial number or service tag, asset tag, processor model, sockets, cores and threads, RAM, BIOS version, ESXi version and build, physical network adapters with driver and speed, local disks |

**System, firmware and adapters** in the field selection switches these details on or off. It is on by default, also for selections saved by an earlier version.

Host details, VMware Tools versions and full guest OS names are read with the SOAP PropertyCollector, in small pages. If SOAP is unavailable, VI/JSON supplies the main host values. Missing read access costs only these values: discovery continues and reports a warning. Values VMware does not report stay empty. Placeholder serial numbers such as `To be filled by O.E.M.` are ignored. Shared storage is not listed as a disk of a host. VMware does not report individual memory modules.

vCenter 7 and 8 name the RAM and guest OS fields `memory_size_MiB` and `guest_OS`, later versions use lower case. Both are supported.

For a linked host without its own agent or scan data, the standard i-doit export contains manufacturer, model, serial number, processor (cores per processor; number of processors and total cores in the description), RAM, local disks and ESXi version. Data from an agent or scan on the host is more detailed and takes precedence there. Additional mapping sources for VMs are guest OS, CPU topology, network adapters, storage controllers, firmware, VM hardware version and VMware Tools version; they are not mapped by default.

## Guest operating system

A successful Deep Scan (WinRM, SSH or agent) takes priority over VMware, even when VMware runs later. LanLens uses the most recent usable OS name across those scans. Empty responses and kernel-only reports do not replace it. The next choice is the OS documented on the device, followed by a specific guest report from VMware.

For VMware, enable **Guest OS** and run discovery again after upgrading. Older inventory lacks the distinction between the configured VM type and the reported OS. Only a single current link to a VM on an enabled connection can supply the fallback. LanLens reads `guest.guestFullName` via SOAP or the guest identity endpoint on a running vCenter VM. The configured type, generic names like “Other Linux”, guest IDs and ambiguous version ranges cannot supply the standard OS assignment. The VMware tab can still show the configured type.

Device details expose the chosen name as `effective_os_info` and its source as `os_info_source`. The editable `os_info` remains separate. Discovery no longer initializes that field with a VM type. Existing documentation is preserved.

## Disks and hardware source priority

REST VM details provide disk labels, capacities and backing paths. vCenter 8.0 Update 1+ can enrich them with backing UUIDs through VI/JSON. Where VI/JSON is unavailable, the SOAP PropertyCollector supplies disk metadata and UUIDs when permissions allow. Standalone ESXi uses SOAP directly. If enrichment cannot be read, REST disk data remains available and discovery reports a warning. A missing UUID stays unknown.

Disk identity is the VM-scoped hardware key, not the disk UUID alone. UUIDs are not assumed unique across clones or independent endpoints. No guest disk serial or filesystem UUID is invented. Hiding virtual disks skips optional REST-path disk enrichment; SOAP still needs the hardware device property to identify network adapters, but hidden disk data is not retained in the observation.

For one uniquely linked current VM, available VMware vCPU count and provisioned RAM take precedence in the Hardware tab, dashboard/device summary and standard i-doit export. Guest observations fill missing fields and retain details such as CPU model, clock, system model and serial. A complete disk snapshot with unique keys and positive capacities can supply preferred virtual disks. Incomplete, invalid, hidden, stale, disabled or ambiguous VMware observations do not replace usable guest hardware.

Original Agent, SSH and WinRM findings remain available through source filters and history. Source preference does not rewrite those observations. Existing i-doit category identities are protected; switching from guest disk/memory rows to VMware rows can leave older guest entries alongside the preferred entries because there is no guessed cross-source deletion.

## Custom attributes and tag category mappings

The VMware page loads compatible custom-attribute definitions. Attribute reads use the selected VI/JSON or SOAP transport; SOAP also provides compatibility when VI/JSON is unavailable. Select only the attributes to retain, optionally rename their read-only display fields, save, then discover again.

Each selected attribute can populate an existing LanLens documentation field. Empty fields are filled by default. Replacing a nonempty value requires the per-mapping overwrite option. A destination can be mapped once. Network identity, credentials and CMDB object IDs are not writable through these mappings. A unique current VM identity and a matching hardware MAC are required.

On vCenter, the **VMware tags** inventory field reads attached tags using the read-only batch association API and resolves their category/tag names. It is included in the default inventory selection after VMware is enabled. Disabling the field avoids tag reads unless an explicit category mapping still needs them. **Tag category mappings** use the stable category ID rather than the editable category name. Selected category values can be displayed as named fields or imported into the same protected LanLens documentation fields. Multiple tag names are sorted and joined with `; `. An invalid SINGLE category, missing value, incomplete response or permission failure cannot clear an existing device field. LanLens never attaches, detaches or edits VMware tags.

The optional i-doit mapping source **VMware tags** contains `Category: Tag` lines. Other VMware sources include instance/BIOS/vCenter UUIDs, host, cluster, datacenter, power state, disk UUIDs and disk inventory. These targets are blank by default; use the CMDB mapping editor and dry-run preview to select compatible categories. Only a current unambiguous VM from an enabled connection contributes values.

Attribute/tag values are not copied into diagnostic logs. The device timeline records inventory changes and mapped documentation updates; raw custom-attribute change values are redacted. Repeated unchanged observations produce no duplicate change event.

## Optional i-doit SYSID import and writeback

Select a VM-compatible numeric custom attribute as the SYSID field after saving the connection. Inbound SYSID import requires a unique current VM identity, matching MAC, a unique syntactically valid SYSID and an empty local SYSID/object association. Conflicts never replace an existing association. Tag categories cannot be used as a SYSID writeback destination.

Writeback is separately opt-in and occurs after successful i-doit association. VI/JSON is used where available; SOAP supports older vCenter and standalone ESXi. The current VM UUID is verified before writing. Known vCenter/ESXi scope identities are also checked. The selected field must exist, a different nonempty value is protected, and the written value is read back for verification. A failure is reported without undoing an otherwise successful CMDB synchronization. No VM notes are modified.

## Automatic discovery and timezones

Automatic discovery is disabled by default. Choose either an interval of 5–10,080 minutes or selected weekdays and a time. Weekly times use the application's `TZ` setting, shown explicitly next to the time input. Timestamps returned by the API are UTC and the UI formats run timestamps in the browser's locale.

The backend checks schedules every minute. Weekly due times are derived from a persisted configuration anchor and the last actual scan attempt; polling slightly after the chosen time still runs the scan. Restarts coalesce missed occurrences into one discovery, and the recorded attempt prevents duplicate execution. Enabling or changing the weekly schedule establishes a new anchor rather than replaying runs from before that change. Legacy configurations without an anchor use their last scan attempt/success and can catch up once.

At the spring DST transition, a nonexistent local time moves forward by the DST gap. At the autumn transition, an ambiguous local time runs once at its first occurrence. Manual scans also update the last attempt. A failed attempt consumes that interval/weekly occurrence to avoid a retry storm; an operator can retry manually. Overlapping operations, disabled features and incomplete connections are skipped.

## Validation and API references

Regression coverage exercises the actual scheduler polling path, restart/DST boundaries, fresh configuration APIs, host relationship retirement, paginated SOAP XML parsing, standalone powered-off VMs without guest addresses, scoped identity conflicts, disk data, tag mappings, TLS propagation and protected custom-field writeback. API fixtures use generic example data. No claim of live acceptance is made by these tests; validate the endpoint account and representative inventory against the target VMware installation before production rollout.

- [vSphere Automation API](https://developer.broadcom.com/xapis/vsphere-automation-api/latest/)
- [Tag associations: list attached tags on objects](https://developer.broadcom.com/xapis/vsphere-automation-api/latest/api/cis/tagging/tag-association__action%3Dlist-attached-tags-on-objects/post/)
- [SOAP ServiceInstance and ServiceContent](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.ServiceInstance.html)
- [SOAP ViewManager and ContainerView](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.view.ViewManager.html)
- [SOAP PropertyCollector and pagination](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vmodl.query.PropertyCollector.html)
- [VI/JSON API](https://developer.broadcom.com/xapis/virtual-infrastructure-json-api/latest/)
