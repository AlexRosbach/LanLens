# Applications inventory and i-doit catalog

Enable Advanced View and Applications in **Settings → System → Features & advanced → Inventory and
CMDB**, then save. Open Applications from the sidebar. The inventory reads the
latest successful `installed_software` observation per active, non-ignored device,
including agents and Deep Scan. A subsequent unrelated or failed scan does not
erase the last software observation. Viewing installed software itself does not
need an i-doit connection.

Products are grouped by observed name and publisher, with version and architecture
shown per installation. Inventory grouping does not guess names or merge products
using fuzzy matching. Select a product to see installations and follow device links.
Results and installation details are paginated. Existing inventory is reused;
observations describe the last collected snapshot.

## Filters and grouping

Combine device/IP, application, publisher, version, architecture, device class,
collection source, i-doit catalog status and assignment status with global search.
Filters apply to the same installation before aggregation and pagination; counters
and installation details reflect them. Switch between Application and Server/device
grouping. Select a device to see products on that exact device.

## Catalog membership and synchronization

These columns answer two different questions:

| Catalog status | Meaning |
|---|---|
| `present` | A unique compatible Application object was found in the configured i-doit catalog. |
| `missing` | A successful, complete catalog lookup found no compatible object. |
| `ambiguous` | More than one compatible object exists; LanLens cannot choose safely. |
| `unknown` | No reliable evidence is available for the current connection, including failed or incomplete lookups. |

Catalog membership alone does not mean an installation was assigned to a device.
The separate synchronization status derives from actual assignment reconciliation,
including the software version and linked device object:

| Synchronization status | Meaning |
|---|---|
| `synced` | The current application/version assignment was successfully reconciled with the linked i-doit device. |
| `partial` | A product or device group contains successful and unsuccessful/unknown assignments. |
| `not_synced` | The catalog lookup found no match, so the installation could not be assigned. |
| `error` | Assignment reconciliation failed. |
| `unknown` | There is no reliable current evidence. |

The `partial` filter selects partially synchronized products in the product view
and partially synchronized devices in the device view. A selected device keeps
that device-level qualification through its product and installation drilldowns;
text and catalog filters apply before the group is evaluated. Individual
installations keep their own status. A green overall device indicator does not
turn every application green. Changing the i-doit connection invalidates old
evidence; changing the linked device object or software version prevents an older
assignment from being reported as the current one.

Mixed product/device groups expose counts for each catalog state. Their aggregate
`catalog_status` is `unknown` when several states occur; use the counts to distinguish
a mixed group from installations that all lack evidence. A present product with no
assignment evidence still has synchronization status `unknown`.

Use **Refresh i-doit catalog** to compare all currently observed application titles.
The comparison runs in the background so a large catalog does not depend on one
long browser request. It reads i-doit and updates local evidence; it does not create
Application objects or write device assignments. CMDB integrations and a valid
i-doit connection must be enabled. Existing synchronization also updates evidence
as it reconciles assignments. A running comparison continues if you navigate away.

## Custom Dashboards and API

The Custom Dashboard field `application_idoit_catalog` supports the same catalog
states. Combine it with an application name to find devices that have that
application but lack a catalog match. The column shows counts by state; see
[Custom Dashboards](custom-dashboards.md) for precise matching behavior.

`GET /api/inventory/applications` exposes these fields to tokens with
`inventory:read`. Filters, groupings and installation details are available to n8n
with the same semantics as the interface. Use offset/limit pagination; do not treat
the first page as the complete inventory. See the [REST API guide](rest-api.md),
[call reference](rest-api-reference.md) and [n8n examples](n8n-examples.md).

## Software export limits

All accepted, deduplicated application/version assignments are passed to i-doit.
The former additional 500-assignment export cutoff is removed. Collection still
uses the existing 2,000-entry accepted software limit; an oversized or failed
collection retains the preceding valid observation. Collection is not unlimited.
