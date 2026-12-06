# n8n workflows for LanLens

These four workflows use LanLens's scoped REST API. Import a JSON file, set your LanLens URL, select an n8n credential in each HTTP Request node, and run it manually.

| Workflow JSON | What it returns | Token scopes |
| --- | --- | --- |
| [Read devices](examples/n8n/read-devices.json) | One n8n item per returned device | `inventory:read` |
| [Applications missing from the i-doit catalog](examples/n8n/missing-catalog-applications.json) | Every matching application product, across all pages | `inventory:read` |
| [Read a saved dashboard](examples/n8n/read-saved-dashboard.json) | One item per matching device, including selected dashboard values | `inventory:read` |
| [Start a network scan and wait](examples/n8n/start-network-scan.json) | The newer completed manual discovery run and current inventory statistics | `inventory:read`, `scans:trigger` |

The files contain a **Manual Trigger**, have `active: false`, and contain no token, credential ID or credential-name binding. They do not send email or notifications. Their final output can feed your own n8n nodes.

## 1. Enable the API and create an n8n credential

1. Enable **REST API** in LanLens Settings and create a token with the scopes shown above. Copy the full token when it is issued.
2. In n8n, create a **Header Auth** credential. Set **Name** to `Authorization` and **Value** to `Bearer ` followed by the full LanLens token, including one space after `Bearer`.
3. Import the selected workflow JSON. Open **every HTTP Request node**, keep **Generic Credential Type → Header Auth**, and select that credential. The scan workflow has three HTTP Request nodes, all of which need the credential.
4. Open **Configure LanLens** and replace `https://lanlens.example.test` with the address reachable from the n8n server.
5. Execute the workflow manually. Inspect the last node's output before adding further actions or a schedule.

Keep the token in the n8n credential. It does not belong in **Configure LanLens**, a Code node, a URL, a query parameter or an exported JSON file. For a containerized n8n installation, `localhost` refers to its own container; use a hostname or address that n8n can reach.

The base URL includes your reverse-proxy prefix when one is configured:

```javascript
const baseUrl = 'https://inventory.example.test/lanlens';
```

The workflow appends paths such as `/api/devices`, producing `https://inventory.example.test/lanlens/api/devices`. Do not add `/api` to the configured base URL. Use the final URL: the examples disable redirects and retain certificate validation. Install the appropriate CA in n8n's runtime when using a private CA.

See [REST API](rest-api.md) for token lifecycle, available operations and feature requirements. `GET /api/integrations/capabilities` provides the operations permitted by the selected token.

## 2. Read devices

Import [read-devices.json](examples/n8n/read-devices.json).

The HTTP node requests `GET /api/devices`. This endpoint returns an object whose `items` array contains the matching devices. It has **no offset/limit pagination**. The final Code node validates the array, removes duplicate device IDs and returns one n8n item per device.

The endpoint's `total`, `online` and `offline` values describe the active inventory globally. They are not a filtered-page count. If you add `search`, `device_class` or `online_only` query parameters, use the number of returned `items` for that selection; do not loop until the global `total` is reached.

Example of one output item; real responses include additional device fields:

```json
{
  "id": 12,
  "hostname": "server-01",
  "ip_address": "192.0.2.12",
  "device_class": "Server",
  "is_online": true
}
```

An empty device selection produces zero output items.

## 3. Find applications missing from the i-doit catalog

Import [missing-catalog-applications.json](examples/n8n/missing-catalog-applications.json).

Enable Applications in LanLens Features. Before relying on the result, refresh the i-doit catalog from the Applications page or run an i-doit synchronization. The API reads the saved comparison evidence; it does not contact i-doit for each GET. An unknown or ambiguous match is excluded from the `missing` filter. Catalog presence is separate from whether a specific installation was synchronized to its device.

The HTTP Request node sends:

```text
GET /api/inventory/applications?catalog_status=missing&group_by=application&limit=100&offset=0
```

Its built-in pagination advances `offset` by 100 and waits 250 milliseconds between requests. There is no fixed page-count cap. Each response is an object containing `products` and `total`, so pagination stops on an empty `products` array or when the returned page reaches `total`.

The imported node uses these expressions:

```javascript
// Offset before a request: $pageCount starts at zero.
{{ $pageCount * 100 }}

// Completion after a response: n8n has already incremented $pageCount.
{{ !Array.isArray($response.body.products)
   || !Number.isInteger($response.body.total)
   || $response.body.products.length === 0
   || ($pageCount - 1) * 100 + $response.body.products.length >= $response.body.total }}
```

A malformed page stops pagination and then fails validation. The final Code node combines all pages, deduplicates by product ID and verifies that the unique product count equals `total`. A changing total, repeated rows that leave gaps, or an incomplete result fails the workflow. Rerun after inventory settles if it changes while paging; this API does not provide an atomic snapshot across multiple requests.

Example output item, shortened:

```json
{
  "id": "example-product-id",
  "name": "Example Application",
  "publisher": "Example Vendor",
  "versions": ["1.0"],
  "device_count": 2,
  "installation_count": 2,
  "catalog_status": "missing",
  "catalog_object_id": null,
  "sync_status": "not_synced"
}
```

Actual product IDs are SHA-256 identifiers. Zero missing products is a valid result and produces zero output items. It does not establish that unknown products exist in the catalog. To work on unknown evidence, change the query value to `unknown` and update the Code node's expected `catalog_status` accordingly.

## 4. Read a saved dashboard

Import [read-saved-dashboard.json](examples/n8n/read-saved-dashboard.json). Enable custom dashboards and save the desired filters/columns in LanLens first.

Set `dashboardId` in **Configure LanLens**. Obtain the ID from `GET /api/dashboards`; names are not accepted in the ID path. The workflow requests:

```text
GET /api/dashboards/1/preview?limit=5000
```

The response contains `devices`, `total` and the selected columns. The final node validates IDs and returns each device, retaining its `values` object.

```json
{
  "id": 12,
  "name": "server-01",
  "is_online": true,
  "values": {
    "application_idoit_catalog": {
      "present": 18,
      "missing": 2,
      "ambiguous": 0,
      "unknown": 1
    }
  }
}
```

The preview supports at most **5,000 devices and has no offset parameter**. The workflow fails when `total` exceeds the returned unique device count; it will not silently treat the first 5,000 as the whole result. Narrow the saved dashboard's filters if that happens.

## 5. Start one network scan and wait

Import [start-network-scan.json](examples/n8n/start-network-scan.json). Its credential needs both `scans:trigger` for starting and `inventory:read` for status requests.

The workflow:

1. Reads `GET /api/scan/status` and refuses to start while a scan is already running.
2. Captures the previous scan ID and sends **one** `POST /api/scan/start`.
3. Requires `success: true` in the response. HTTP 200 with `success: false` is a failure, including a race where another scan started after the first status read.
4. Polls `GET /api/scan/status`, using a five-second Wait node between checks.
5. Outputs a result only when scanning has stopped and a newer manual discovery run has `status: "done"` and a finish time.

The loop stops with an error after 120 status checks or approximately ten minutes while still running. Request latency can extend the final check. The HTTP nodes also fail on non-success HTTP responses and have a 30-second request timeout. The start POST has **no automatic retries**. If its response is lost, the scan may have been accepted; inspect LanLens before starting it again.

Polling uses a normal HTTP/Code/IF/Wait loop. Unchanged status responses are normal during a scan; n8n's pagination helper rejects repeated identical page bodies and is therefore unsuitable for this loop.

Example final output, shortened:

```json
{
  "discovery_complete": true,
  "polls": 4,
  "last_scan": {
    "id": 24,
    "scan_type": "manual",
    "status": "done",
    "finished_at": "2026-01-01T10:00:00Z"
  },
  "current_stats": {
    "total": 42,
    "online": 36,
    "offline": 6
  }
}
```

The status endpoint is global and the start response does not return a job ID. The example compares the previous scan ID and checks for a newer manual run; avoid overlapping scan automations. `discovery_complete` confirms the network discovery result. Detailed port-scan outcomes are available separately from `GET /api/devices/bulk-port-scan/status` and the device port results.

## Common failures

| Result | What to check |
| --- | --- |
| 401 | The selected credential contains the full, unexpired, unrevoked token and the `Bearer ` prefix. |
| 403 | REST API is enabled, the token has the operation's scope, and the relevant feature is enabled. |
| 404 | Base URL/prefix, saved dashboard ID and feature availability. |
| 422 | Query names, types and bounds; application `limit` is at most 100. |
| Certificate or connection error | Address/DNS routing from n8n and trust in the server certificate. |
| Start response has `success: false` | A scan was not accepted. Read its status before trying again. |
| Incomplete application/dashboard result | Follow the validation error; do not continue downstream with a partial inventory. |
| Scan timeout | The scan may still be running. A timeout does not cancel it. |

## Maintaining these examples

Run the local expression and JSON checks with:

```bash
node scripts/validate-n8n-examples.mjs
```

The check executes the actual exported Code-node bodies and pagination expressions using synthetic responses, including page boundaries, empty and incomplete data, rejected starts, repeated status responses, errors and timeouts. It does not connect to a real n8n or LanLens server.

The HTTP Request nodes use type version **4.2**, with the parameter structure from n8n's official implementation. Relevant upstream references:

- [HTTP Request node version mapping](https://github.com/n8n-io/n8n/blob/master/packages/nodes-base/nodes/HttpRequest/HttpRequest.node.ts)
- [HTTP Request authentication, response and pagination parameters](https://github.com/n8n-io/n8n/blob/master/packages/nodes-base/nodes/HttpRequest/V3/Description.ts)
- [Header Auth credential](https://github.com/n8n-io/n8n/blob/master/packages/nodes-base/credentials/HttpHeaderAuth.credentials.ts)
- [Pagination execution and page-count semantics](https://github.com/n8n-io/n8n/blob/master/packages/core/src/execution-engine/node-execution-context/utils/request-helpers/pagination.ts)
