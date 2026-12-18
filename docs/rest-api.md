# REST API and integrations

This guide covers the 1.7.0 integration contract. LanLens already had an API and
an environment-based Bearer token; 1.7.0 adds managed tokens, explicit scopes,
an external-access feature switch and application catalog status. See the
[complete call reference](rest-api-reference.md) for all supported calls and JSON
examples, and [n8n examples](n8n-examples.md) for importable workflows.

## Enable access and issue a token

1. Sign in, open **Settings → System → Features & advanced**, enable **REST API** and save.
2. Open **Settings → API & integrations**. Name the token, for example
   `n8n inventory`, and choose its expiry.
3. Keep the default inventory-reading permission. Select scan permission only
   when that integration should start scans.
4. Create the token and copy the full value immediately. LanLens displays it
   only once and stores its cryptographic hash, not the reusable secret.
5. Store it in your integration's credential store. Revoke a lost token and
   create another; it cannot be recovered from the token list.

The UI offers 30, 90 or 365 days and no expiry. The administration API accepts
1–3,650 days or `null`; its default is 90 days. The list shows creation, expiry,
last successful authorized use, and revoked/expired status. Revocation applies
to subsequent requests; it does not cancel a scan already accepted by the server.
List/revoke remain available while external access is disabled. Tokens belong
to their creator and stop working if that user is removed.

The REST API switch is independent of Advanced View. Turning it off blocks both
managed and legacy environment tokens. It does not log users out or disable the
web interface's internal API requests. Individual inventory modules still require
their corresponding feature settings.

## Authentication and URLs

Use the externally reachable LanLens URL and append `/api`. For a reverse proxy
hosting LanLens below a path, include that prefix, for example
`https://inventory.example/lanlens/api/devices`. API calls use the same origin as
the interface; no additional public backend port is needed.

```bash
export LANLENS_URL='https://lanlens.example'
read -rs -p 'LanLens API token: ' LANLENS_TOKEN
printf '\n'
curl --fail-with-body --silent --show-error \
  -H "Authorization: Bearer ${LANLENS_TOKEN}" \
  -H 'Accept: application/json' \
  "${LANLENS_URL}/api/devices"
unset LANLENS_TOKEN
```

Replace the example URL. Send the credential in `Authorization`, not in a URL,
query parameter or request body. Use HTTPS and a trusted certificate. A reverse
proxy must forward Authorization. An invalid Bearer token is rejected even if
the browser also has a valid session cookie. The following curl examples assume
the URL and token variables are set again before use.

## Permissions and supported data

| Scope | Allowed operations |
|---|---|
| `inventory:read` | Registered inventory GET routes: devices, ports, services, segments, topology, changes, software, dashboards, scan history/status, Deep Scan findings and relationships, VMware, SNMP, DNS/DHCP observations, inventory reports, the complete export, patches, agents, scan nodes, auto-scan rules, i-doit/CMDB logs, passive discovery and notifications. |
| `scans:trigger` | Registered scan POST routes: network discovery, port scans, device status refresh, Deep Scan, VMware discovery, SNMP polls, passive/DHCP capture, configured DNS AXFR synchronization and TLS checks. |

Managed tokens use an explicit method-and-route allowlist. They cannot change
settings, read credential administration, export database backups, manage users,
create/revoke tokens, edit/delete inventory or request agent updates. The read
permission includes documented inventory fields and user-entered inventory text;
grant it to systems that should see that information. Dedicated credentials are
excluded from the integration contract.

The scan scope starts **existing configured** workflows. It does not provision new
credentials or scan settings. A scan can update local inventory and invoke
downstream actions already configured in LanLens, such as i-doit synchronization
or VMware SYSID writeback. Give this permission deliberately. There is no standalone
`/firmware/scan` endpoint: available firmware values are part of collected hardware
findings, refreshed through the supported inventory workflow.

Stored DNS-name reads use the read scope. The optional `refresh=true` query on
`GET /api/dns-names/devices/{device_id}` also requires `scans:trigger` because it
performs a fresh lookup. Capabilities describes this conditional permission.

## Discover the installed contract

- `/api/docs`: interactive documentation for the full web application's API.
- `/api/openapi.json`: the full OpenAPI document for that installed build.
- `GET /api/integrations/capabilities`: authenticated integration allowlist,
  caller's scopes, permission decisions, module prerequisites, parameters,
  request bodies, response schemas and referenced schema definitions.

The full OpenAPI document includes administrative endpoints a managed token cannot
call. Use capabilities for the integration subset. `permitted: true` means the token
has the scope; it does not mean a module is enabled, credentials are configured or
a scan can start immediately. Parameter validation and feature checks still apply.
Reference examples use fictional inventory, not your actual data.

```bash
curl --fail-with-body --silent --show-error \
  -H "Authorization: Bearer ${LANLENS_TOKEN}" \
  "${LANLENS_URL}/api/integrations/capabilities"
```

## Complete data export

`GET /api/inventory/export` returns everything LanLens knows about each device,
including archived devices: master data with VMware, SNMP and i-doit status, services,
manual connections and ports, IP history, all Deep Scan findings, installed
software with i-doit status, the patch history, agent, host/guest relationships,
DNS names, passive discovery, DHCP and SNMP results.

- `include=software,patches` limits the answer to the named sections.
- `changed_since=2026-12-17T00:00:00Z` returns only devices seen or changed since then.
- `device_id=<id>` returns one device.
- `disabled_sections` names sections whose module is switched off, with the
  setting. A missing section is therefore never mistaken for missing data.
- `software` and `patches` are `null` if no collector has reported them yet.

```bash
curl --fail-with-body --silent --show-error \
  -H "Authorization: Bearer ${LANLENS_TOKEN}" \
  "${LANLENS_URL}/api/inventory/export?limit=50&offset=0"
```

Histories that grow with every event have their own paged routes: timeline and
changes, ping history, port scans, Deep Scan runs, notifications. Credentials, users,
tokens, connection settings, backups and the diagnostic log are never available
to integration tokens.

## Pagination, counts and completeness

There is no universal pagination mechanism. Use the contract for each route:

| Endpoint | Handling |
|---|---|
| `/api/devices` | `items` array without offset/limit pagination. `total`, `online`, `offline`, `unregistered` and `archived` are inventory counters, not the number of filtered rows. Use `items.length` for returned rows. |
| `/api/inventory/applications` | `offset` starts at 0; `limit` is 1–100, default 25. `total` is the count in the selected grouping/detail view before paging. Increment offset by returned rows until offset + returned rows reaches total. |
| `/api/inventory/patches` | Same paging as applications. Read `patches`, `devices` (`group_by=device`) or `installations` (`patch_id=<id>` or `selected_device_id=<id>`). `days=0` returns the entire stored history. Requires the Patches feature. |
| `/api/dashboards/{id}/preview` | `limit` is 1–5,000, a result ceiling with no offset. Compare `devices.length` with `total`. Partition larger results with narrower saved filters. |
| `/api/inventory/export` | Complete device records. `limit` is 1–50, default 25; continue with `next_offset` until it is `null`. |
| `/api/agents/overview` | `limit` 1–500 and `offset`; `item_total` is the number of matching agents. |
| Lists returned as a plain array | Timeline, changes and their export, ping history, port scans, Deep Scan runs, DHCP observations, scan history, notifications, SNMP endpoints and results, i-doit and CMDB logs accept `limit` and `offset`. The response header `X-Total-Count` contains the number of matching rows; a shorter array is a page, not the complete list. Passive discovery merges repeated observations; use `raw=true` to read every stored one with paging. |

For application grouping read `products`; for `group_by=device` read `devices`;
for `application_id=<id>` read `installations`. The other arrays are empty by
design. Preserve filters and grouping on every page. An empty first page with
`total: 0` is a complete empty result. Offset pages are live reads, not a
transactional snapshot; if inventory changes while fetching, deduplicate by IDs
and repeat for a consistent operational report.

Catalog status is `present`, `missing`, `ambiguous` or `unknown`. A failed lookup
is not evidence that software is missing from i-doit. The separate `sync_status`
describes installation assignments. See [Applications](software-inventory.md).

## Starting scans and waiting for results

For network discovery and the configured automatic port-scan phase:

```bash
curl --fail-with-body --silent --show-error -X POST \
  -H "Authorization: Bearer ${LANLENS_TOKEN}" \
  "${LANLENS_URL}/api/scan/start"
```

Accepted response:

```json
{"message":"Network discovery and port scan started","success":true}
```

An already running network scan returns HTTP 200 with `success: false` and
`message: "Scan already running"`. Inspect JSON as well as HTTP status. Poll
`GET /api/scan/status` until `is_running` becomes false, then inspect
`last_scan.status` and `last_scan.error_message`. A successful POST acknowledges
the start; it is not a successful completed inventory run.

For VMware prefer `POST /api/vsphere/discover/start` and poll
`GET /api/vsphere/discover/status`. The older synchronous `/discover` route is
also supported but can exceed proxy timeouts on larger inventories. Other scan
routes have their own result/status shapes in the reference. Poll at reasonable
intervals, bound the wait, and report a timeout as still running unless the server
actually reported failure. Do not retry scan POSTs blindly after a connection
timeout: the first request may already have started work.

## Errors and retries

Errors normally use a JSON `detail` field; validation errors use a list of
locations/messages rather than a single string:

```json
{"detail":"API token does not permit this operation"}
```

| HTTP status | Meaning and handling |
|---|---|
| 400 | Request cannot run with current configuration; inspect `detail`. |
| 401 | Missing, invalid, expired or revoked token. Correct credentials. |
| 403 | External API disabled, insufficient scope, or required feature disabled. Check Features, permissions and `detail`. |
| 404 | Resource or route absent; confirm ID and installed version. |
| 409 | Conflict, such as a discovery already running. Inspect its status. |
| 422 | Invalid query/body. Correct fields, enum values, ranges or IDs. |
| 429 | Rate limit from LanLens or a proxy. Honor `Retry-After` when supplied and back off. |
| 5xx / timeout | Service or upstream failure. Retry reads with bounded backoff; check status before repeating scan requests. |

Do not treat an HTTP error, unknown catalog state or disabled module as successful
data synchronization. n8n examples leave “Never Error” off and report incomplete
bounded results explicitly.

## Legacy environment token and migration

`LANLENS_API_TOKEN` remains supported with its minimum of 32 characters.
`LANLENS_API_TOKEN_READ_ONLY=true` remains the default. If an environment token
exists and no REST API feature setting was saved, external access stays on to
preserve integrations. An explicitly saved off setting blocks it.

Legacy read-only means an HTTP-method restriction; it is broader than managed
`inventory:read` and does not adopt the new route allowlist. Token administration
requires a signed-in user even for a legacy write token. For new n8n integrations,
create a managed token per workflow purpose, switch the credential in n8n, verify
it, then remove the unused environment token from deployment config. Do not remove
a token still used by the MCP companion.

## Token administration API

These calls use a signed-in user session/access JWT, not an integration token:

| Call | Purpose |
|---|---|
| `GET /api/api-tokens` | Own tokens and current enabled/legacy-configuration flags. |
| `POST /api/api-tokens` | Create with `{"name":"n8n inventory","scopes":["inventory:read"],"expires_in_days":90}`; HTTP 201 contains the one-time `token`. |
| `DELETE /api/api-tokens/{id}` | Revoke an owned token; repeated revocation is safe. |

List and revoke responses contain public metadata only: `id`, `name`,
`token_prefix`, `scopes`, `created_at`, `expires_at`, `last_used_at`, `revoked_at`.
The list envelope adds `enabled`, `legacy_configured`, `legacy_read_only` and
`tokens`. There is a maximum of 100 unrevoked tokens per user. These responses
use `Cache-Control: no-store`.
