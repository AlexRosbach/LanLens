# REST API reference

This reference describes the **scoped integration API in LanLens 1.7.0**. It is derived from the route declarations, request/response models and explicit token allowlist in this PR. Example hosts, IDs, counters and timestamps are fictional; examples illustrate response shapes, not a live system.

For enabling access, issuing a token and n8n setup, see [REST API setup](rest-api.md). The installed server exposes Swagger at `/api/docs`, OpenAPI at `/api/openapi.json`, and an authenticated integration-specific catalog at `GET /api/integrations/capabilities`. The latter includes each allowed operation's real input parameters, request body, response schemas and referenced schema definitions.

Generated tokens use `Authorization: Bearer <token>` only. `inventory:read` reads the listed inventory routes. Add `scans:trigger` for the listed scan controls. Token creation/revocation, application-catalog refresh, arbitrary writes, credentials, configuration export, debugging and agent code updates are outside these scopes. A browser session manages those functions separately. Public health remains public; discovery accepts any valid integration token.

Inventory includes operator-supplied descriptions, notes, URLs, VMware attributes and diagnostic text. These scopes do not promise to detect a secret manually entered into inventory. Built-in credential/configuration endpoints are not exposed by the managed-token allowlist. Legacy environment tokens retain their documented compatibility permissions.

**Response conventions:** JSON unless explicitly marked Markdown/CSV; `list[X]` means a JSON array of X objects. `Optional[T]` / `T | None` means the value can be null. Datetimes are ISO 8601 strings; scan timestamps honor the configured timezone, while many inventory timestamps are stored as UTC and some existing endpoints serialize them without a suffix. The token-management dates include `Z`. Do not infer completion solely from a scan-start HTTP response.

Common errors are `401` invalid/expired/revoked credentials, `403` feature/scope disabled, `404` missing resource, `409` a conflicting operation, and `422` invalid input. Errors normally use `{"detail": "message"}`; validation errors use a `detail` array. Existing feature checks still apply.

## Operation index

| Method | Path | Managed-token permission | Success response |
|---|---|---|---|
| GET | `/api/agents/overview` | `inventory:read` | `AgentOverview` |
| GET | `/api/auto-scan-rules` | `inventory:read` | `List[AutoScanRuleResponse]` |
| GET | `/api/auto-scan-rules/{rule_id}` | `inventory:read` | `AutoScanRuleResponse` |
| GET | `/api/cmdb/devices` | `inventory:read` | `CmdbDeviceExport` |
| GET | `/api/cmdb/logs` | `inventory:read` | `list[CmdbLog]` |
| GET | `/api/dashboards` | `inventory:read` | `list[CustomDashboardResponse]` |
| GET | `/api/dashboards/fields` | `inventory:read` | `DashboardFieldCatalog` |
| GET | `/api/dashboards/queries` | `inventory:read` | `list[SavedDeviceQueryResponse]` |
| GET | `/api/dashboards/{dashboard_id}` | `inventory:read` | `CustomDashboardResponse` |
| GET | `/api/dashboards/{dashboard_id}/preview` | `inventory:read` | `DashboardPreviewResponse` |
| GET | `/api/devices` | `inventory:read` | `DeviceListResponse` |
| POST | `/api/devices/bulk-port-scan` | `scans:trigger` | `BulkPortScanStatus` |
| POST | `/api/devices/bulk-port-scan/cancel` | `scans:trigger` | `BulkPortScanStatus` |
| GET | `/api/devices/bulk-port-scan/status` | `inventory:read` | `BulkPortScanStatus` |
| GET | `/api/devices/new` | `inventory:read` | `DeviceListResponse` |
| GET | `/api/devices/{device_id}` | `inventory:read` | `DeviceResponse` |
| GET | `/api/devices/{device_id}/deep-scan/agent-status` | `inventory:read` | `AgentStatus \| null` |
| GET | `/api/devices/{device_id}/deep-scan/config` | `inventory:read` | `DeepScanConfigResponse` |
| GET | `/api/devices/{device_id}/deep-scan/findings` | `inventory:read` | `List[DeepScanFindingResponse]` |
| GET | `/api/devices/{device_id}/deep-scan/relationships` | `inventory:read` | `List[DeviceHostRelationshipResponse]` |
| POST | `/api/devices/{device_id}/deep-scan/run` | `scans:trigger` | `MessageResponse` |
| GET | `/api/devices/{device_id}/deep-scan/runs` | `inventory:read` | `List[DeepScanRunResponse]` |
| GET | `/api/devices/{device_id}/deep-scan/runs/{run_id}` | `inventory:read` | `DeepScanRunResponse` |
| GET | `/api/devices/{device_id}/ip-history` | `inventory:read` | `List[DeviceIpHistoryResponse]` |
| GET | `/api/devices/{device_id}/manual-connect` | `inventory:read` | `List[ManualConnectEntryResponse]` |
| GET | `/api/devices/{device_id}/passive-discovery` | `inventory:read` | `List[PassiveDiscoveryObservationResponse]` |
| GET | `/api/devices/{device_id}/ping-history` | `inventory:read` | `List[DevicePingSampleResponse]` |
| GET | `/api/devices/{device_id}/ports` | `inventory:read` | `List[PortScanResponse]` |
| POST | `/api/devices/{device_id}/refresh-status` | `scans:trigger` | `DeviceResponse` |
| POST | `/api/devices/{device_id}/scan-port-range` | `scans:trigger` | `MessageResponse` |
| POST | `/api/devices/{device_id}/scan-ports` | `scans:trigger` | `MessageResponse` |
| POST | `/api/devices/{device_id}/scan-single-port` | `scans:trigger` | `MessageResponse` |
| GET | `/api/devices/{device_id}/services` | `inventory:read` | `List[ServiceResponse]` |
| GET | `/api/devices/{device_id}/services/{service_id}` | `inventory:read` | `ServiceResponse` |
| POST | `/api/devices/{device_id}/services/{service_id}/check-tls` | `scans:trigger` | `ServiceResponse` |
| GET | `/api/devices/{device_id}/timeline` | `inventory:read` | `List[DeviceChangeEventResponse]` |
| GET | `/api/dhcp-monitor/authorized-servers` | `inventory:read` | `list[DhcpAuthorizedServerResponse]` |
| POST | `/api/dhcp-monitor/capture` | `scans:trigger` | `MessageResponse` |
| GET | `/api/dhcp-monitor/observations` | `inventory:read` | `list[DhcpObservationResponse]` |
| POST | `/api/dhcp-monitor/sniff-requests` | `scans:trigger` | `MessageResponse` |
| GET | `/api/dhcp-monitor/status` | `inventory:read` | `DhcpMonitorStatusResponse` |
| GET | `/api/dns-names/devices/{device_id}` | `inventory:read` | `list[DeviceDnsNameResponse]` |
| POST | `/api/dns-names/sync` | `scans:trigger` | `DnsSyncResult` |
| GET | `/api/health` | `Public` | `Health` |
| GET | `/api/idoit/export/preview` | `inventory:read` | `IdoitExportPreview` |
| GET | `/api/idoit/logs` | `inventory:read` | `list[IdoitLog]` |
| GET | `/api/ignore-rules` | `inventory:read` | `list[DeviceIgnoreRuleResponse]` |
| GET | `/api/integrations/capabilities` | `Authenticated token` | `IntegrationCapabilities` |
| GET | `/api/inventory/applications` | `inventory:read` | `ApplicationsResult` |
| GET | `/api/inventory/changes` | `inventory:read` | `list[NetworkChangeEventResponse]` |
| GET | `/api/inventory/changes/export` | `inventory:read` | `NetworkChangeExport` |
| GET | `/api/inventory/export` | `inventory:read` | `InventoryExport` |
| GET | `/api/inventory/patches` | `inventory:read` | `PatchesResult` |
| GET | `/api/inventory/report` | `inventory:read` | `InventoryReport \| Markdown \| CSV` |
| GET | `/api/inventory/topology` | `inventory:read` | `TopologyResponse` |
| GET | `/api/notifications` | `inventory:read` | `list[NotificationResponse]` |
| GET | `/api/notifications/unread-count` | `inventory:read` | `UnreadCount` |
| POST | `/api/passive-discovery/capture` | `scans:trigger` | `MessageResponse` |
| GET | `/api/passive-discovery/ha-groups` | `inventory:read` | `list[PassiveDiscoveryHaGroupResponse]` |
| GET | `/api/passive-discovery/observations` | `inventory:read` | `list[PassiveDiscoveryObservationResponse]` |
| GET | `/api/passive-discovery/status` | `inventory:read` | `PassiveDiscoveryStatusResponse` |
| GET | `/api/plugins` | `inventory:read` | `list[PluginManifestResponse]` |
| GET | `/api/scan-nodes` | `inventory:read` | `list[ScanNode]` |
| GET | `/api/scan/history` | `inventory:read` | `list[ScanRunResponse]` |
| POST | `/api/scan/start` | `scans:trigger` | `MessageResponse` |
| GET | `/api/scan/status` | `inventory:read` | `ScanStatusResponse` |
| GET | `/api/segments` | `inventory:read` | `List[SegmentResponse]` |
| GET | `/api/services` | `inventory:read` | `list[GlobalService]` |
| GET | `/api/services/groups` | `inventory:read` | `List[ServiceGroupResponse]` |
| GET | `/api/snmp/custom-queries` | `inventory:read` | `list[SnmpCustomQuery]` |
| GET | `/api/snmp/custom-results` | `inventory:read` | `list[SnmpCustomResult]` |
| GET | `/api/snmp/devices/{device_id}/identity` | `inventory:read` | `SnmpIdentity` |
| GET | `/api/snmp/devices/{device_id}/ports` | `inventory:read` | `SnmpPortVisualization` |
| GET | `/api/snmp/switches` | `inventory:read` | `list[SnmpSwitch]` |
| POST | `/api/snmp/switches/{switch_id}/custom-queries/poll` | `scans:trigger` | `SnmpCustomPollResult` |
| GET | `/api/snmp/switches/{switch_id}/interfaces` | `inventory:read` | `list[SnmpInterface]` |
| POST | `/api/snmp/switches/{switch_id}/poll` | `scans:trigger` | `SnmpPollResult` |
| GET | `/api/snmp/topology/endpoints` | `inventory:read` | `list[SnmpEndpoint]` |
| POST | `/api/vsphere/discover` | `scans:trigger` | `VsphereDiscoveryResult` |
| POST | `/api/vsphere/discover/start` | `scans:trigger` | `VsphereDiscoveryStatus` |
| GET | `/api/vsphere/discover/status` | `inventory:read` | `VsphereDiscoveryStatus` |
| GET | `/api/vsphere/inventory` | `inventory:read` | `VsphereInventory` |
| GET | `/api/deep-scan/overview` | `inventory:read` | `DeepScanOverview` |
| GET | `/api/ai-analysis` | `inventory:read` | `AiAnalysisList` |
| GET | `/api/ai-analysis/{analysis_id}` | `inventory:read` | `AiAnalysis` |
| GET | `/api/certificates` | `inventory:read` | `CertificateList` |
| GET | `/api/certificates/cbom` | `inventory:read` | `CryptoInventory` |
| GET | `/api/certificates/cbom/coverage` | `inventory:read` | `CryptoCoverage` |
| GET | `/api/certificates/cbom/export` | `inventory:read` | `CycloneDX 1.6 JSON` |
| GET | `/api/device-types` | `inventory:read` | `DeviceTypeEstimateList` |
| GET | `/api/device-types/reviews` | `inventory:read` | `DeviceTypeReviewList` |
| GET | `/api/device-types/{device_id}` | `inventory:read` | `DeviceTypeEstimate` |
| GET | `/api/traffic/map` | `inventory:read` | `DependencyMap` |
| GET | `/api/traffic/relations` | `inventory:read` | `TrafficRelationList` |
| GET | `/api/traffic/status` | `inventory:read` | `TrafficStatus` |
| GET | `/api/traffic/timeline` | `inventory:read` | `TrafficTimeline` |

## Parameters and requests

Every `{...}` placeholder is a required path parameter. Query parameters below are optional unless marked required. Omit an optional value to use its default; `None` means no filter. `ge`/`le` are inclusive bounds and `max_length` bounds strings. No endpoint in this catalog accepts credentials in query parameters.

### Sorting

`/api/agents/overview`, `/api/inventory/applications`, `/api/inventory/patches` and `/api/vsphere/inventory` accept `sort` and `direction` (`asc` or `desc`). The whole list is sorted before `offset` and `limit` apply, and entries without a value come last. An unknown column is rejected with HTTP 422; a column that the chosen `group_by` does not have keeps the default order.

| Call | Columns for `sort` |
|---|---|
| `/api/agents/overview` | `name`, `segment_name`, `schedule`, `last_report_at`, `version`, `state` |
| `/api/inventory/applications` | `name`, `publisher`, `versions`, `installation_count`, `product_count`, `ip_address`, `device_class`, `device_name`, `version`, `architecture`, `observed_at`, `catalog_status`, `sync_status` |
| `/api/inventory/patches` | `name`, `platform`, `category`, `installed_on`, `last_installed_at`, `state`, `segment_name`, `patch_count` |
| `/api/vsphere/inventory` | `name`, `match_status`, `host_id`, `cluster_id`, `datacenter_id`, `power_state`, `ips`, `equipment`, `guest_os`, `macs`, `tags`, `disks`, `instance_uuid`, `bios_uuid`, `hardware`, `attribute:<key>` |

### Added in 1.9.0

Each group needs its switch under **Settings → Features**; otherwise the calls answer HTTP 403. All lists return `total` and `items` and accept `limit` and `offset`.

| Call | Parameters | Content |
|---|---|---|
| `/api/certificates` | `search`, `status` (`attention` for everything that expires within 30 days or has expired), `source` (`device`, `endpoint`), `device_id`, `include_ca`, `sort`, `direction` | One row per certificate and device with validity, issuer, names, key, thumbprints, stores and TLS ports. No private keys. |
| `/api/certificates/cbom` | `search`, `kind`, `only_issues`, `sort`, `direction` | Keys, signatures, protocols, ciphers and crypto libraries with the devices using them. |
| `/api/certificates/cbom/coverage` | `missing`, `search` | Devices that still lack certificate, TLS or software data. |
| `/api/certificates/cbom/export` | – | The whole inventory as CycloneDX 1.6. |
| `/api/device-types` | `status` (default `pending`, empty for all), `search`, `sort`, `direction` | Estimated next to the documented device type, with probability, alternatives and reasons. |
| `/api/device-types/{device_id}`, `/api/device-types/reviews` | `device_id` for the log | One estimate; the log of all decisions. |
| `/api/traffic/relations`, `/api/traffic/map`, `/api/traffic/timeline` | `hours`, `search`, `device_id`, `segment_id`, `protocol`, `port`, `scope` (`internal`, `internet`), `only_new` | Client, server and service with their traffic; the same as nodes and edges; traffic per hour or day. |
| `/api/traffic/status` | – | Collector state and flow exporters. |
| `/api/ai-analysis`, `/api/ai-analysis/{analysis_id}` | – | Stored analyses with findings, evidence and the data that was sent. |

`/api/devices/{device_id}` and the inventory report also contain `device_type_estimate`, and `/api/inventory/export` has the section `certificates`.

### Added in 1.8.0

Parameters and response schemas of these calls are part of `GET /api/integrations/capabilities`.

| Call | Parameters | Content |
|---|---|---|
| `/api/inventory/export` | `include`, `device_id`, `changed_since`, `limit` (1–50), `offset` | `items` with all sections per device, `total`, `next_offset`, `disabled_sections`. See [Complete data export](rest-api.md#complete-data-export). |
| `/api/deep-scan/overview` | – | Figures for agents, scan rules, credentials (IDs only) and VMware, as shown on the Deep Scan start page. |
| `/api/agents/overview` | `view`, `search`, `platform`, `segment_id`, `token_id`, `limit` (1–500), `offset` | Installed agents with schedule, last report, version and update state, plus queue and limits. |
| `/api/devices/{device_id}/deep-scan/config`, `/api/auto-scan-rules`, `/api/auto-scan-rules/{rule_id}` | – | Scan configuration. Credentials appear only as an ID. |
| `/api/scan-nodes`, `/api/plugins`, `/api/snmp/custom-queries` | – | Scan nodes without token, plugins, SNMP queries. |
| `/api/idoit/export/preview` | `registered_only`, `include_offline`, `limit`, `offset` | Values LanLens would transfer to i-doit. |
| `/api/inventory/patches` | unchanged | Also `summary` for the whole fleet, and per patch or device how many installations are still missing (`succeeded_device_count`, `unresolved_count`). |
| `/api/vsphere/inventory` | additionally `search`, `match_status`, `cluster_id` | Also counts per object type (`kinds`) and match state (`statuses`). |
| `/api/idoit/logs`, `/api/cmdb/logs` | `limit` (1–200), `offset` | Synchronization results. |

Lists returned as an array accept `limit` and `offset` and state the number of matching rows in the `X-Total-Count` header.

### GET `/api/cmdb/devices`

**Success:** HTTP 200; `CmdbDeviceExport`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `changed_since` | query | `Optional[datetime]` | `None` |
| `segment_id` | query | `Optional[int]` | `None` |
| `online` | query | `Optional[bool]` | `None` |
| `registered` | query | `Optional[bool]` | `None` |
| `device_class` | query | `Optional[str]` | `None` |
| `limit` | query | `int` | `Query(100, ge=1, le=500)` |
| `offset` | query | `int` | `Query(0, ge=0)` |

**Implementation:** `backend/routers/cmdb.py` → `export_devices`.

### GET `/api/dashboards`

**Success:** HTTP 200; `list[CustomDashboardResponse]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/dashboards.py` → `list_dashboards`.

### GET `/api/dashboards/fields`

**Success:** HTTP 200; `DashboardFieldCatalog`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/dashboards.py` → `list_filter_fields`.

### GET `/api/dashboards/queries`

**Success:** HTTP 200; `list[SavedDeviceQueryResponse]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/dashboards.py` → `list_queries`.

### GET `/api/dashboards/{dashboard_id}`

**Success:** HTTP 200; `CustomDashboardResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `dashboard_id` | path | `int` | `required` |

**Implementation:** `backend/routers/dashboards.py` → `get_dashboard`.

### GET `/api/dashboards/{dashboard_id}/preview`

**Success:** HTTP 200; `DashboardPreviewResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `dashboard_id` | path | `int` | `required` |
| `limit` | query | `int` | `Query(1000, ge=1, le=5000)` |

Reads a saved dashboard with server-side filters and chosen columns. It does not create/change dashboards or allow arbitrary query expressions.

**Implementation:** `backend/routers/dashboards.py` → `preview_saved_dashboard`.

### GET `/api/devices`

**Success:** HTTP 200; `DeviceListResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `online_only` | query | `Optional[bool]` | `None` |
| `unregistered_only` | query | `Optional[bool]` | `None` |
| `device_class` | query | `Optional[str]` | `None` |
| `search` | query | `Optional[str]` | `None` |
| `archived_only` | query | `Optional[bool]` | `None` |

This route has no offset/limit query parameters; it returns its matching device list. Do not copy pagination parameters from the Applications endpoint.

**Implementation:** `backend/routers/devices.py` → `list_devices`.

### POST `/api/devices/bulk-port-scan`

**Success:** HTTP 202; `BulkPortScanStatus`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `data` | JSON body | `BulkPortScanRequest` | `required` |

JSON body: `{}` or `{"device_ids": [7, 8]}`. Omitted/null device_ids selects eligible active devices; an empty supplied list is invalid. Success is HTTP 202 and the job continues in the background.

**Implementation:** `backend/routers/devices.py` → `start_bulk_port_scan`.

### POST `/api/devices/bulk-port-scan/cancel`

**Success:** HTTP 200; `BulkPortScanStatus`.

No path/query parameters or JSON body.

Requests cancellation; inspect returned status and poll the status endpoint. The call does not promise that already running port probes stopped immediately.

**Implementation:** `backend/routers/devices.py` → `cancel_bulk_port_scan`.

### GET `/api/devices/bulk-port-scan/status`

**Success:** HTTP 200; `BulkPortScanStatus`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/devices.py` → `get_bulk_port_scan_status`.

### GET `/api/devices/new`

**Success:** HTTP 200; `DeviceListResponse`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/devices.py` → `get_new_devices`.

### GET `/api/devices/{device_id}`

**Success:** HTTP 200; `DeviceResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/devices.py` → `get_device`.

### GET `/api/devices/{device_id}/deep-scan/agent-status`

**Success:** HTTP 200; `AgentStatus | null`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/deep_scan.py` → `get_agent_status`.

### GET `/api/devices/{device_id}/deep-scan/findings`

**Success:** HTTP 200; `List[DeepScanFindingResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `finding_type` | query | `Optional[str]` | `Query(default=None)` |

**Implementation:** `backend/routers/deep_scan.py` → `get_findings`.

### GET `/api/devices/{device_id}/deep-scan/relationships`

**Success:** HTTP 200; `List[DeviceHostRelationshipResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/deep_scan.py` → `get_relationships`.

### POST `/api/devices/{device_id}/deep-scan/run`

**Success:** HTTP 200; `MessageResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

Requires an existing device IP, enabled Deep Scan configuration and an assigned credential. The integration token cannot configure or retrieve credentials. A running scan returns HTTP 409.

**Implementation:** `backend/routers/deep_scan.py` → `trigger_deep_scan`.

### GET `/api/devices/{device_id}/deep-scan/runs`

**Success:** HTTP 200; `List[DeepScanRunResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `limit` | query | `int` | `Query(default=10, ge=1, le=100)` |

**Implementation:** `backend/routers/deep_scan.py` → `list_runs`.

### GET `/api/devices/{device_id}/deep-scan/runs/{run_id}`

**Success:** HTTP 200; `DeepScanRunResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `run_id` | path | `int` | `required` |

**Implementation:** `backend/routers/deep_scan.py` → `get_run`.

### GET `/api/devices/{device_id}/ip-history`

**Success:** HTTP 200; `List[DeviceIpHistoryResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/devices.py` → `get_device_ip_history`.

### GET `/api/devices/{device_id}/manual-connect`

**Success:** HTTP 200; `List[ManualConnectEntryResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/devices.py` → `list_manual_connect_entries`.

### GET `/api/devices/{device_id}/passive-discovery`

**Success:** HTTP 200; `List[PassiveDiscoveryObservationResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `limit` | query | `int` | `50` |

The implementation clamps limit to 1–200 and returns deduplicated observations.

**Implementation:** `backend/routers/devices.py` → `get_device_passive_discovery`.

### GET `/api/devices/{device_id}/ping-history`

**Success:** HTTP 200; `List[DevicePingSampleResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `limit` | query | `int` | `120` |

The implementation clamps limit to 1–500.

**Implementation:** `backend/routers/devices.py` → `get_device_ping_history`.

### GET `/api/devices/{device_id}/ports`

**Success:** HTTP 200; `List[PortScanResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/devices.py` → `get_device_ports`.

### POST `/api/devices/{device_id}/refresh-status`

**Success:** HTTP 200; `DeviceResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/devices.py` → `refresh_device_status`.

### POST `/api/devices/{device_id}/scan-port-range`

**Success:** HTTP 200; `MessageResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `body` | JSON body | `PortRangeScanRequest` | `required` |

JSON body example: `{"port_range": "22,80,443"}`. Existing port-range validation applies.

**Implementation:** `backend/routers/devices.py` → `trigger_port_range_scan`.

### POST `/api/devices/{device_id}/scan-ports`

**Success:** HTTP 200; `MessageResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/devices.py` → `trigger_port_scan`.

### POST `/api/devices/{device_id}/scan-single-port`

**Success:** HTTP 200; `MessageResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `body` | JSON body | `SinglePortScanRequest` | `required` |

JSON body example: `{"port": 443}`. Valid port range is 1–65535.

**Implementation:** `backend/routers/devices.py` → `trigger_single_port_scan`.

### GET `/api/devices/{device_id}/services`

**Success:** HTTP 200; `List[ServiceResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/services.py` → `list_services`.

### GET `/api/devices/{device_id}/services/{service_id}`

**Success:** HTTP 200; `ServiceResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `service_id` | path | `int` | `required` |

**Implementation:** `backend/routers/services.py` → `get_service`.

### POST `/api/devices/{device_id}/services/{service_id}/check-tls`

**Success:** HTTP 200; `ServiceResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `service_id` | path | `int` | `required` |

**Implementation:** `backend/routers/services.py` → `check_service_tls`.

### GET `/api/devices/{device_id}/timeline`

**Success:** HTTP 200; `List[DeviceChangeEventResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `limit` | query | `int` | `100` |

The implementation clamps limit to 1–500.

**Implementation:** `backend/routers/devices.py` → `get_device_timeline`.

### GET `/api/dhcp-monitor/authorized-servers`

**Success:** HTTP 200; `list[DhcpAuthorizedServerResponse]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/dhcp_monitor.py` → `list_authorized_servers`.

### POST `/api/dhcp-monitor/capture`

**Success:** HTTP 200; `MessageResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `seconds` | query | `int` | `Query(20, ge=3, le=120)` |

Starts a DHCP probe. HTTP 200 success=false means a capture was already running. Poll /api/dhcp-monitor/status and then /observations.

**Implementation:** `backend/routers/dhcp_monitor.py` → `start_capture`.

### GET `/api/dhcp-monitor/observations`

**Success:** HTTP 200; `list[DhcpObservationResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `limit` | query | `int` | `Query(100, ge=1, le=500)` |

**Implementation:** `backend/routers/dhcp_monitor.py` → `list_observations`.

### POST `/api/dhcp-monitor/sniff-requests`

**Success:** HTTP 200; `MessageResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `seconds` | query | `int` | `Query(30, ge=3, le=120)` |

Starts bounded passive DHCP request observation. Poll /api/dhcp-monitor/status and then /observations.

**Implementation:** `backend/routers/dhcp_monitor.py` → `start_request_sniffing`.

### GET `/api/dhcp-monitor/status`

**Success:** HTTP 200; `DhcpMonitorStatusResponse`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/dhcp_monitor.py` → `get_status`.

### GET `/api/dns-names/devices/{device_id}`

**Success:** HTTP 200; `list[DeviceDnsNameResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |
| `refresh` | query | `bool` | `False` |

Stored-name reads use inventory:read. refresh=true performs live DNS lookup and additionally requires scans:trigger; its accepted true aliases (1,on,yes) have the same scope requirement.

**Implementation:** `backend/routers/dns_names.py` → `list_device_names`.

### POST `/api/dns-names/sync`

**Success:** HTTP 200; `DnsSyncResult`.

No path/query parameters or JSON body.

Uses the configured source and requires scans:trigger. DNS/TSIG configuration endpoints remain unavailable to managed tokens.

**Implementation:** `backend/routers/dns_names.py` → `synchronize`.

### GET `/api/health`

**Success:** HTTP 200; `Health`.

No path/query parameters or JSON body.

**Implementation:** `backend/main.py` → `health`.

### GET `/api/ignore-rules`

**Success:** HTTP 200; `list[DeviceIgnoreRuleResponse]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/inventory.py` → `list_ignore_rules`.

### GET `/api/integrations/capabilities`

**Success:** HTTP 200; `IntegrationCapabilities`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/api_tokens.py` → `get_capabilities`.

### GET `/api/inventory/applications`

**Success:** HTTP 200; `ApplicationsResult`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `search` | query | `str` | `Query('', max_length=200)` |
| `offset` | query | `int` | `Query(0, ge=0)` |
| `limit` | query | `int` | `Query(25, ge=1, le=100)` |
| `application_id` | query | `Optional[str]` | `Query(None, pattern='^[a-f0-9]{64}$')` |
| `device` | query | `str` | `Query('', max_length=200)` |
| `application` | query | `str` | `Query('', max_length=200)` |
| `publisher` | query | `str` | `Query('', max_length=200)` |
| `version` | query | `str` | `Query('', max_length=200)` |
| `architecture` | query | `str` | `Query('', max_length=200)` |
| `device_class` | query | `str` | `Query('', max_length=200)` |
| `source` | query | `str` | `Query('', max_length=200)` |
| `catalog_status` | query | `str` | `Query('', pattern='^(\|present\|missing\|ambiguous\|unknown)$')` |
| `sync_status` | query | `str` | `Query('', pattern='^(\|synced\|partial\|not_synced\|error\|unknown)$')` |
| `group_by` | query | `str` | `Query('application', pattern='^(application\|device)$')` |
| `selected_device_id` | query | `Optional[int]` | `Query(None, ge=1)` |

Text filters are combined on the same installation. `catalog_status`: present/missing/ambiguous/unknown. `sync_status`: synced/partial/not_synced/error/unknown. See the three application response variants below. No remote i-doit call or assignment occurs on this GET.

**Implementation:** `backend/routers/inventory.py` → `get_applications`.

### GET `/api/inventory/changes`

**Success:** HTTP 200; `list[NetworkChangeEventResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `event_type` | query | `Optional[str]` | `Query(None, max_length=64)` |
| `device_id` | query | `Optional[int]` | `None` |
| `source` | query | `Optional[str]` | `Query(None, max_length=64)` |
| `since_hours` | query | `Optional[int]` | `Query(None, ge=1, le=24 * 90)` |
| `search` | query | `Optional[str]` | `Query(None, max_length=120)` |
| `limit` | query | `int` | `Query(100, ge=1, le=500)` |

**Implementation:** `backend/routers/inventory.py` → `list_network_changes`.

### GET `/api/inventory/changes/export`

**Success:** HTTP 200; `NetworkChangeExport`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `format` | query | `str` | `Query('csv', pattern='^(csv\|json)$')` |
| `event_type` | query | `Optional[str]` | `Query(None, max_length=64)` |
| `device_id` | query | `Optional[int]` | `None` |
| `source` | query | `Optional[str]` | `Query(None, max_length=64)` |
| `since_hours` | query | `Optional[int]` | `Query(None, ge=1, le=24 * 90)` |
| `search` | query | `Optional[str]` | `Query(None, max_length=120)` |
| `limit` | query | `int` | `Query(1000, ge=1, le=5000)` |

Set format=json for JSON; the default response is CSV. This is inventory change history, not configuration/credential backup.

**Implementation:** `backend/routers/inventory.py` → `export_network_changes`.

### GET `/api/inventory/patches`

**Success:** HTTP 200; `PatchesResult`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `search` | query | `str` | `Query('', max_length=200)` |
| `offset` | query | `int` | `Query(0, ge=0)` |
| `limit` | query | `int` | `Query(25, ge=1, le=100)` |
| `patch_id` | query | `Optional[str]` | `Query(None, pattern='^[a-f0-9]{64}$')` |
| `device` | query | `str` | `Query('', max_length=200)` |
| `patch` | query | `str` | `Query('', max_length=200)` |
| `version` | query | `str` | `Query('', max_length=200)` |
| `device_class` | query | `str` | `Query('', max_length=200)` |
| `source` | query | `str` | `Query('', max_length=200)` |
| `category` | query | `str` | `Query('', pattern='^[a-z_]{0,40}$')` |
| `result` | query | `str` | `Query('', pattern='^[a-z_]{0,40}$')` |
| `platform` | query | `str` | `Query('', pattern='^(\|windows\|linux)$')` |
| `days` | query | `int` | `Query(0, ge=0, le=3650)` |
| `group_by` | query | `str` | `Query('patch', pattern='^(patch\|device)$')` |
| `selected_device_id` | query | `Optional[int]` | `Query(None, ge=1)` |

Filters are combined on the same installation. `days=0` covers the entire stored history. Requires the Patches feature (HTTP 403 otherwise).

**Implementation:** `backend/routers/inventory.py` → `get_patches`.

### GET `/api/inventory/report`

**Success:** HTTP 200; `InventoryReport | Markdown | CSV`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `format` | query | `str` | `Query('markdown', pattern='^(markdown\|csv\|json)$')` |
| `segment_id` | query | `Optional[int]` | `None` |

Set format=json for JSON; the default response is Markdown. format=csv returns CSV. The optional segment_id filters devices.

**Implementation:** `backend/routers/inventory.py` → `export_report`.

### GET `/api/inventory/topology`

**Success:** HTTP 200; `TopologyResponse`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/inventory.py` → `get_topology`.

### GET `/api/notifications`

**Success:** HTTP 200; `list[NotificationResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `unread_only` | query | `bool` | `False` |

**Implementation:** `backend/routers/notifications.py` → `list_notifications`.

### GET `/api/notifications/unread-count`

**Success:** HTTP 200; `UnreadCount`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/notifications.py` → `get_unread_count`.

### POST `/api/passive-discovery/capture`

**Success:** HTTP 200; `MessageResponse`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `seconds` | query | `int` | `Query(30, ge=3, le=120)` |

Starts a bounded capture using the configured enabled protocols. A running capture can return success=false; poll /api/passive-discovery/status.

**Implementation:** `backend/routers/plugins.py` → `start_passive_capture`.

### GET `/api/passive-discovery/ha-groups`

**Success:** HTTP 200; `list[PassiveDiscoveryHaGroupResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `limit` | query | `int` | `Query(50, ge=1, le=200)` |

**Implementation:** `backend/routers/plugins.py` → `list_passive_ha_groups`.

### GET `/api/passive-discovery/observations`

**Success:** HTTP 200; `list[PassiveDiscoveryObservationResponse]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `protocol` | query | `str \| None` | `Query(None)` |
| `limit` | query | `int` | `Query(100, ge=1, le=500)` |

**Implementation:** `backend/routers/plugins.py` → `list_passive_observations`.

### GET `/api/passive-discovery/status`

**Success:** HTTP 200; `PassiveDiscoveryStatusResponse`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/plugins.py` → `get_passive_status`.

### GET `/api/scan/history`

**Success:** HTTP 200; `list[ScanRunResponse]`.

No path/query parameters or JSON body.

Returns the 20 most recent scan runs; no paging query parameters.

**Implementation:** `backend/routers/scan.py` → `get_scan_history`.

### POST `/api/scan/start`

**Success:** HTTP 200; `MessageResponse`.

No path/query parameters or JSON body.

Returns MessageResponse. A request while scanning can return HTTP 200 with success=false; inspect both fields and poll /api/scan/status.

**Implementation:** `backend/routers/scan.py` → `start_scan`.

### GET `/api/scan/status`

**Success:** HTTP 200; `ScanStatusResponse`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/scan.py` → `get_scan_status`.

### GET `/api/segments`

**Success:** HTTP 200; `List[SegmentResponse]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/segments.py` → `list_segments`.

### GET `/api/services`

**Success:** HTTP 200; `list[GlobalService]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/services.py` → `list_all_services`.

### GET `/api/services/groups`

**Success:** HTTP 200; `List[ServiceGroupResponse]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/services.py` → `list_service_groups`.

### GET `/api/snmp/custom-results`

**Success:** HTTP 200; `list[SnmpCustomResult]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `switch_id` | query | `Optional[int]` | `None` |
| `device_id` | query | `Optional[int]` | `None` |
| `limit` | query | `int` | `200` |

The implementation clamps limit to 1–1000.

**Implementation:** `backend/routers/snmp.py` → `list_custom_results`.

### GET `/api/snmp/devices/{device_id}/identity`

**Success:** HTTP 200; `SnmpIdentity`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/snmp.py` → `get_device_snmp_identity`.

### GET `/api/snmp/devices/{device_id}/ports`

**Success:** HTTP 200; `SnmpPortVisualization`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `device_id` | path | `int` | `required` |

**Implementation:** `backend/routers/snmp.py` → `get_device_switch_ports`.

### GET `/api/snmp/switches`

**Success:** HTTP 200; `list[SnmpSwitch]`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/snmp.py` → `list_switches`.

### POST `/api/snmp/switches/{switch_id}/custom-queries/poll`

**Success:** HTTP 200; `SnmpCustomPollResult`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `switch_id` | path | `int` | `required` |

**Implementation:** `backend/routers/snmp.py` → `poll_snmp_custom_queries_for_switch`.

### GET `/api/snmp/switches/{switch_id}/interfaces`

**Success:** HTTP 200; `list[SnmpInterface]`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `switch_id` | path | `int` | `required` |

**Implementation:** `backend/routers/snmp.py` → `list_switch_interfaces`.

### POST `/api/snmp/switches/{switch_id}/poll`

**Success:** HTTP 200; `SnmpPollResult`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `switch_id` | path | `int` | `required` |

**Implementation:** `backend/routers/snmp.py` → `poll_snmp_switch`.

### GET `/api/snmp/topology/endpoints`

**Success:** HTTP 200; `list[SnmpEndpoint]`.

No path/query parameters or JSON body.

Returns up to 1,000 most recently observed endpoint rows.

**Implementation:** `backend/routers/snmp.py` → `list_snmp_endpoints`.

### POST `/api/vsphere/discover`

**Success:** HTTP 200; `VsphereDiscoveryResult`.

No path/query parameters or JSON body.

Runs synchronously and may take minutes. For n8n prefer /api/vsphere/discover/start plus /api/vsphere/discover/status.

**Implementation:** `backend/routers/vsphere.py` → `discover`.

### POST `/api/vsphere/discover/start`

**Success:** HTTP 200; `VsphereDiscoveryStatus`.

No path/query parameters or JSON body.

Returns HTTP 200 with running status; poll /api/vsphere/discover/status to learn the result.

**Implementation:** `backend/routers/vsphere.py` → `start_discovery`.

### GET `/api/vsphere/discover/status`

**Success:** HTTP 200; `VsphereDiscoveryStatus`.

No path/query parameters or JSON body.

**Implementation:** `backend/routers/vsphere.py` → `discovery_status`.

### GET `/api/vsphere/inventory`

**Success:** HTTP 200; `VsphereInventory`.

| Parameter | Location | Type | Default / validation |
|---|---|---|---|
| `kind` | query | `str` | `Query('vm', pattern='^(host\|vm\|cluster\|datacenter\|network)$')` |
| `offset` | query | `int` | `Query(0, ge=0)` |
| `limit` | query | `int` | `Query(25, ge=1, le=100)` |

**Implementation:** `backend/routers/vsphere.py` → `inventory`.

## Responses assembled as objects

These routes assemble dictionaries instead of declaring a dedicated Pydantic response model. Their fields below come from the response-building code; use these examples together with the live capability catalog. Variable observations and counters remain data-dependent.

### Health

Public health endpoint; build metadata is illustrative.

```json
{
  "status": "ok",
  "service": "LanLens",
  "version": "1.7.0",
  "build_code": "example-build",
  "build_commit": "example-commit",
  "build_branch": "example-branch",
  "build_created": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/main.py`.

### ApplicationsResult

Default application grouping. `total` is the group or installation total before pagination; the three counters summarize the filtered inventory. Product IDs are opaque SHA-256 identities, not i-doit object IDs.

```json
{
  "device_count": 1,
  "product_count": 1,
  "installation_count": 1,
  "idoit_configured": true,
  "catalog_refreshed_at": "2026-12-01T08:00:00Z",
  "products": [
    {
      "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "name": "Example Application",
      "publisher": "Example Publisher",
      "versions": [
        "1.0"
      ],
      "device_count": 1,
      "installation_count": 1,
      "catalog_status": "present",
      "catalog_counts": {
        "present": 1,
        "missing": 0,
        "ambiguous": 0,
        "unknown": 0
      },
      "catalog_object_id": "42",
      "catalog_checked_at": "2026-12-01T08:00:00Z",
      "sync_status": "synced",
      "sync_counts": {
        "synced": 1,
        "not_synced": 0,
        "error": 0,
        "unknown": 0
      }
    }
  ],
  "devices": [],
  "installations": [],
  "total": 1
}
```

**Source:** `backend/services/software_inventory.py`.

### ApplicationsDevicesResult

Returned for `group_by=device` without an application ID or selected device. Selecting `selected_device_id` returns that device's product groups.

```json
{
  "device_count": 1,
  "product_count": 1,
  "installation_count": 1,
  "idoit_configured": true,
  "catalog_refreshed_at": "2026-12-01T08:00:00Z",
  "products": [],
  "devices": [
    {
      "id": 7,
      "name": "Example host",
      "ip_address": "192.0.2.7",
      "device_class": "Server",
      "product_count": 1,
      "installation_count": 1,
      "catalog_status": "present",
      "catalog_counts": {
        "present": 1,
        "missing": 0,
        "ambiguous": 0,
        "unknown": 0
      },
      "catalog_object_id": "42",
      "catalog_checked_at": "2026-12-01T08:00:00Z",
      "sync_status": "synced",
      "sync_counts": {
        "synced": 1,
        "not_synced": 0,
        "error": 0,
        "unknown": 0
      }
    }
  ],
  "installations": [],
  "total": 1
}
```

**Source:** `backend/services/software_inventory.py`.

### ApplicationsInstallationsResult

Returned when `application_id` is supplied. Catalog existence and verified device assignment are separate evidence. `partial` is a product rollup, not an individual installation outcome.

```json
{
  "device_count": 1,
  "product_count": 1,
  "installation_count": 1,
  "idoit_configured": true,
  "catalog_refreshed_at": "2026-12-01T08:00:00Z",
  "products": [],
  "devices": [],
  "installations": [
    {
      "device_id": 7,
      "device_name": "Example host",
      "ip_address": "192.0.2.7",
      "version": "1.0",
      "architecture": "x64",
      "observed_at": "2026-12-01T08:00:00Z",
      "source": "agent",
      "catalog_status": "present",
      "catalog_object_id": "42",
      "catalog_checked_at": "2026-12-01T08:00:00Z",
      "sync_status": "synced",
      "sync_checked_at": "2026-12-01T08:00:00Z"
    }
  ],
  "total": 1
}
```

**Source:** `backend/services/software_inventory.py`.

### PatchesResult

Default patch grouping. `devices` is filled with `group_by=device`, `installations` with `patch_id` or `selected_device_id`. `omitted_packages` counts packages of very large update runs that are not stored by name.

```json
{
  "patch_count": 1,
  "device_count": 1,
  "installation_count": 1,
  "omitted_packages": 0,
  "patches": [
    {
      "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "name": "openssl",
      "kb": "",
      "platform": "linux",
      "category": "upgrade",
      "versions": ["3.0.2"],
      "device_count": 1,
      "installation_count": 1,
      "failed_count": 0,
      "last_installed_at": "2026-12-10T06:00:00"
    }
  ],
  "devices": [],
  "installations": [],
  "total": 1
}
```

### NetworkChangeExport

Use `format=json` for this object. Default `format=csv` returns a downloadable CSV document, not JSON. JSON changes use the audit-export columns, which are enumerated below.

```json
{
  "format": "lanlens-network-change-audit-v1",
  "generated_at": "2026-12-01T08:00:00",
  "filters": {
    "event_type": null,
    "device_id": null,
    "source": null,
    "since_hours": null,
    "search": null,
    "limit": 1000
  },
  "changes": []
}
```

**Source:** `backend/routers/inventory.py`.

### GlobalService

`GET /api/services` returns an array of these projections. Per-device service endpoints return the larger `ServiceResponse` contract.

```json
{
  "id": 7,
  "device_id": 7,
  "name": "Example HTTPS service",
  "service_type": "web",
  "icon_key": null,
  "icon_url": null,
  "service_group_id": null,
  "service_group_name": null,
  "service_group_color": null,
  "url": "https://host.example.test",
  "port": 443,
  "protocol": "https",
  "description": "Example service",
  "version": "1.0",
  "device_label": "Example host",
  "device_ip": "192.0.2.7",
  "device_class": "Server"
}
```

**Source:** `backend/routers/services.py`.

### DashboardFieldCatalog

Illustrative subset of the fields/operator list. Read the actual catalog rather than assuming these are the only fields/operators.

```json
{
  "fields": [
    {
      "key": "device_class",
      "type": "text",
      "operators": [
        "contains",
        "is",
        "is_not"
      ]
    },
    {
      "key": "application_idoit_catalog",
      "type": "enum",
      "operators": [
        "is",
        "is_not"
      ],
      "values": [
        "present",
        "missing",
        "ambiguous",
        "unknown"
      ]
    }
  ]
}
```

**Source:** `backend/routers/dashboards.py`.

### VsphereDiscoveryResult

Synchronous discovery result; `counts` contains reconciliation outcome counters actually encountered, and may have additional or fewer keys. Warnings are strings.

```json
{
  "hosts": 1,
  "vms": 1,
  "clusters": 0,
  "datacenters": 1,
  "networks": 1,
  "counts": {
    "existing": 1,
    "created": 1
  },
  "warnings": []
}
```

**Source:** `backend/routers/vsphere.py`.

### VsphereDiscoveryStatus

The initial idle object omits `trigger`; running status has `result=null`. Status is `idle`, `running`, `completed` or `failed`. Starting an existing running job returns its status; `POST .../start` returning HTTP 200 does not mean discovery completed.

```json
{
  "status": "completed",
  "result": {
    "hosts": 1,
    "vms": 1,
    "clusters": 0,
    "datacenters": 1,
    "networks": 1,
    "counts": {
      "existing": 1,
      "created": 1
    },
    "warnings": []
  },
  "error": null,
  "trigger": "manual"
}
```

**Source:** `backend/routers/vsphere.py`.

### VsphereInventory

Metadata is an object containing the available VMware observations, not a fixed vendor-independent schema. Unresolved/conflicting objects have `device_id=null`; disabled inventory returns empty items.

```json
{
  "total": 1,
  "items": [
    {
      "id": 7,
      "external_id": "vm-7",
      "name": "Example VM",
      "device_id": 7,
      "match_status": "existing",
      "metadata": {}
    }
  ]
}
```

**Source:** `backend/routers/vsphere.py`.

### AgentStatus

Returns `null` when the device has no inventory agent. Update status is descriptive; the scoped REST API does not permit requesting agent code updates.

```json
{
  "device_id": 7,
  "platform": "linux",
  "revoked": false,
  "last_seen_at": "2026-12-01T08:00:00",
  "last_sequence": 4,
  "report_interval_minutes": 60,
  "schedule_mode": "interval",
  "schedule_days": [],
  "schedule_time": null,
  "schedule_owner": "server",
  "effective_report_interval_minutes": 60,
  "effective_schedule_mode": "interval",
  "effective_schedule_days": [],
  "effective_schedule_time": null,
  "schedule_timezone": "Europe/Berlin",
  "update": {
    "capable": true,
    "installed_version": "1.7.0",
    "installed_build": "example-build",
    "installed_release_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "available_version": "1.7.0",
    "available_build": "example-build",
    "available_release_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "available": false,
    "request_id": null,
    "target_version": null,
    "target_build": null,
    "status": null,
    "error_code": null,
    "requested_at": null,
    "updated_at": null
  },
  "last_run_id": 12,
  "summary": null
}
```

**Source:** `backend/routers/deep_scan.py`.

### IntegrationCapabilities

Illustrative shortened catalog entry. Real `parameters`, `request_body`, `responses` and referenced `schemas` are generated from the installed FastAPI OpenAPI document. Every allowlisted installed operation is listed, including operations the current token lacks scope for. Public health and authenticated discovery have no required scope.

```json
{
  "enabled": true,
  "authentication": "managed_api_token",
  "scopes": [
    "inventory:read"
  ],
  "openapi_url": "/api/openapi.json",
  "docs_url": "/api/docs",
  "endpoints": [
    {
      "method": "GET",
      "path": "/api/devices",
      "required_scope": "inventory:read",
      "authentication_required": true,
      "permitted": true,
      "features": [],
      "summary": "List Devices",
      "parameters": [],
      "request_body": null,
      "responses": {}
    }
  ],
  "schemas": {}
}
```

**Source:** `backend/services/api_tokens.py`.

### SnmpSwitch

Switch identity, counts and diagnostic text. `profile_id` is only an identifier; community strings and SNMPv3 credentials are not included. The profile-management route is outside the token allowlist.

```json
{
  "id": 7,
  "name": "Example switch",
  "host": "192.0.2.7",
  "device_id": 7,
  "profile_id": 2,
  "enabled": true,
  "sys_name": "switch.example.test",
  "sys_descr": "Example switch firmware 1.0",
  "sys_object_id": "1.3.6.1.4.1.99999",
  "vendor": "Generic",
  "vendor_key": "generic",
  "vendor_notes": "",
  "last_poll_at": "2026-12-01T08:00:00",
  "last_error": null,
  "last_diagnostics": "SNMP poll completed",
  "interface_count": 1,
  "mac_count": 1
}
```

**Source:** `backend/routers/snmp.py`.

### SnmpInterface

One interface in the returned array; unknown measurements may be null.

```json
{
  "if_index": 1,
  "name": "port1",
  "description": "Example interface",
  "alias": "Uplink",
  "admin_status": "up",
  "oper_status": "up",
  "speed_bps": 1000000000,
  "last_seen_at": "2026-12-01T08:00:00"
}
```

**Source:** `backend/routers/snmp.py`.

### SnmpEndpoint

One observed MAC-to-switch-port endpoint. Unmatched endpoints have `device_id=null`.

```json
{
  "mac_address": "02:00:00:00:00:07",
  "device_id": 7,
  "device_label": "Example host",
  "switch_name": "Example switch",
  "switch_host": "192.0.2.7",
  "if_index": 1,
  "interface_name": "port1",
  "interface_alias": "Uplink",
  "vlan": "10",
  "last_seen_at": "2026-12-01T08:00:00"
}
```

**Source:** `backend/routers/snmp.py`.

### SnmpIdentity

Returns `{}` with no identity. A linked-target fallback has `confidence="target"`, no interface and no interface-statistics fields. Learned MAC identities may add the statistics fields shown here.

```json
{
  "switch_id": 7,
  "switch_device_id": 7,
  "switch_name": "Example switch",
  "switch_host": "192.0.2.7",
  "if_index": 1,
  "interface_name": "port1",
  "interface_alias": "Uplink",
  "vlan": "10",
  "last_seen_at": "2026-12-01T08:00:00",
  "confidence": "high",
  "interface_speed_bps": null,
  "interface_admin_status": null,
  "interface_oper_status": null,
  "interface_in_unicast_packets": null,
  "interface_in_non_unicast_packets": null,
  "interface_out_unicast_packets": null,
  "interface_out_non_unicast_packets": null,
  "interface_in_discards": null,
  "interface_out_discards": null,
  "interface_in_errors": null,
  "interface_out_errors": null,
  "interface_unknown_protocols": null,
  "interface_crc_errors": null,
  "interface_collision_errors": null,
  "interface_fragment_errors": null,
  "interface_in_packets_per_second": null,
  "interface_out_packets_per_second": null,
  "interface_errors_per_minute": null,
  "interface_discards_per_minute": null,
  "interface_layer1_errors_per_minute": null
}
```

**Source:** `backend/services/snmp.py`.

### SnmpPortVisualization

Without a matching switch, returns `switch=null`, `has_visualization=false`, `ports=[]`. Endpoint arrays are per interface.

```json
{
  "switch": {
    "id": 7,
    "name": "Example switch",
    "host": "192.0.2.7",
    "device_id": 7,
    "profile_id": 2,
    "enabled": true,
    "sys_name": "switch.example.test",
    "sys_descr": "Example switch firmware 1.0",
    "sys_object_id": "1.3.6.1.4.1.99999",
    "vendor": "Generic",
    "vendor_key": "generic",
    "vendor_notes": "",
    "last_poll_at": "2026-12-01T08:00:00",
    "last_error": null,
    "last_diagnostics": "SNMP poll completed",
    "interface_count": 1,
    "mac_count": 1
  },
  "has_visualization": true,
  "ports": [
    {
      "if_index": 1,
      "name": "port1",
      "description": "Example interface",
      "alias": "Uplink",
      "admin_status": "up",
      "oper_status": "up",
      "speed_bps": 1000000000,
      "last_seen_at": "2026-12-01T08:00:00",
      "if_type": 6,
      "is_active": true,
      "endpoints": [
        {
          "mac_address": "02:00:00:00:00:07",
          "vlan": "10",
          "device_id": 7,
          "device_label": "Example host",
          "last_seen_at": "2026-12-01T08:00:00"
        }
      ],
      "in_unicast_packets": null,
      "in_non_unicast_packets": null,
      "out_unicast_packets": null,
      "out_non_unicast_packets": null,
      "in_discards": null,
      "out_discards": null,
      "in_errors": null,
      "out_errors": null,
      "unknown_protocols": null,
      "crc_errors": null,
      "collision_errors": null,
      "fragment_errors": null,
      "in_packets_per_second": null,
      "out_packets_per_second": null,
      "errors_per_minute": null,
      "discards_per_minute": null,
      "layer1_errors_per_minute": null
    }
  ]
}
```

**Source:** `backend/routers/snmp.py`.

### SnmpCustomResult

Read results of already configured custom SNMP queries. The integration token cannot create or change those queries.

```json
{
  "id": 7,
  "query_id": 2,
  "query_name": "Example counter",
  "target_tag": "*",
  "switch_id": 7,
  "switch_name": "Example switch",
  "switch_host": "192.0.2.7",
  "device_id": 7,
  "device_label": "Example host",
  "oid": "1.3.6.1.2.1.1.3.0",
  "oid_suffix": "",
  "value": "123",
  "numeric_value": 123.0,
  "status": "ok",
  "error": null,
  "polled_at": "2026-12-01T08:00:00"
}
```

**Source:** `backend/routers/snmp.py`.

### SnmpPollResult

Synchronous poll response. Upstream polling failures return HTTP 502; diagnostics are operational data.

```json
{
  "message": "SNMP poll completed",
  "interfaces": 1,
  "mac_entries": 1,
  "diagnostics": "SNMP poll completed",
  "switch": {
    "id": 7,
    "name": "Example switch",
    "host": "192.0.2.7",
    "device_id": 7,
    "profile_id": 2,
    "enabled": true,
    "sys_name": "switch.example.test",
    "sys_descr": "Example switch firmware 1.0",
    "sys_object_id": "1.3.6.1.4.1.99999",
    "vendor": "Generic",
    "vendor_key": "generic",
    "vendor_notes": "",
    "last_poll_at": "2026-12-01T08:00:00",
    "last_error": null,
    "last_diagnostics": "SNMP poll completed",
    "interface_count": 1,
    "mac_count": 1
  }
}
```

**Source:** `backend/routers/snmp.py`.

### SnmpCustomPollResult

Synchronous saved-query polling result. Inspect the failed counter as well as HTTP status.

```json
{
  "message": "SNMP custom queries completed",
  "matched": 1,
  "stored": 1,
  "failed": 0
}
```

**Source:** `backend/routers/snmp.py`.

### UnreadCount

Unread notification count.

```json
{
  "count": 1
}
```

**Source:** `backend/routers/notifications.py`.

### InventoryReport

Use format=json for this object. Default format=markdown returns a Markdown document; format=csv returns CSV. Services in each device use name,service_type,url,port,protocol,description,version,username_hint,notes. This is inventory export, not settings/credential backup.

```json
{
  "generated_at": "2026-12-01T08:00:00",
  "devices": [
    {
      "id": 7,
      "cmdb_id": "DEV-0007",
      "label": "Example host",
      "hostname": "host.example.test",
      "ip_address": "192.0.2.7",
      "mac_address": "02:00:00:00:00:07",
      "device_class": "Server",
      "vendor": "Example vendor",
      "purpose": "Example inventory",
      "description": "Example host",
      "location": "Example site",
      "responsible": "IT",
      "os_info": "Example Linux",
      "kernel_version": "6.0",
      "asset_tag": null,
      "notes": null,
      "is_registered": true,
      "is_online": false,
      "ignored": false,
      "notifications_muted": false,
      "maintenance_until": null,
      "maintenance_note": null,
      "services": []
    }
  ]
}
```

**Source:** `backend/routers/inventory.py`.

### CmdbDeviceExport

Paginated inventory-only projection. Incremental changed_since includes device changes as well as sightings. No CMDB authentication configuration or mappings are included.

```json
{
  "items": [
    {
      "id": 7,
      "cmdb_id": "DEV-0007",
      "label": "Example host",
      "hostname": "host.example.test",
      "ip_address": "192.0.2.7",
      "mac_address": "02:00:00:00:00:07",
      "device_class": "Server",
      "vendor": "Example vendor",
      "purpose": "Example inventory",
      "description": "Example host",
      "location": "Example site",
      "responsible": "IT",
      "os_info": "Example Linux",
      "kernel_version": "6.0",
      "asset_tag": null,
      "notes": null,
      "is_registered": true,
      "is_online": false,
      "first_seen": "2026-12-01T08:00:00",
      "last_seen": "2026-12-01T08:00:00",
      "segment": null
    }
  ],
  "total": 1,
  "limit": 100,
  "offset": 0,
  "next_offset": null
}
```

**Source:** `backend/services/cmdb.py`.

### DnsSyncResult

Synchronizes the already configured AXFR source. A disabled source returns zero counters; this endpoint cannot supply a new DNS server or TSIG secret.

```json
{
  "ok": true,
  "records": 1,
  "names": 1,
  "devices": 1
}
```

**Source:** `backend/routers/dns_names.py`.

**NetworkChangeExport.changes row keys:** `event_id`, `timestamp`, `device_id`, `device`, `ip_address`, `mac_address`, `device_class`, `event_type`, `field`, `old_value`, `new_value`, `source`, `message`.

## Typed JSON contracts

Field tables mirror the declared request/response models, including nested contracts. Values may be null only where the declared type permits it. A model example is illustrative: names, states, counters and optional observations depend on the specific endpoint and stored data. Lists can be empty. Additional dynamic inventory dictionaries are described above.

### BulkPortScanRequest

| JSON field | Type | Declared default |
|---|---|---|
| `device_ids` | `Optional[List[int]]` | `Field(default=None, min_length=1)` |

Example object:

```json
{
  "device_ids": null
}
```

**Source:** `backend/schemas.py`.

### BulkPortScanStatus

| JSON field | Type | Declared default |
|---|---|---|
| `job_id` | `Optional[str]` | `None` |
| `status` | `str` | `'idle'` |
| `total` | `int` | `0` |
| `completed` | `int` | `0` |
| `succeeded` | `int` | `0` |
| `failed` | `int` | `0` |
| `skipped` | `int` | `0` |
| `cancel_requested` | `bool` | `False` |
| `started_at` | `Optional[datetime]` | `None` |
| `finished_at` | `Optional[datetime]` | `None` |

Example object:

```json
{
  "job_id": null,
  "status": "idle",
  "total": 0,
  "completed": 0,
  "succeeded": 0,
  "failed": 0,
  "skipped": 0,
  "cancel_requested": false,
  "started_at": null,
  "finished_at": null
}
```

**Source:** `backend/schemas.py`.

### CustomDashboardResponse

| JSON field | Type | Declared default |
|---|---|---|
| `name` | `str` | `Field(min_length=1, max_length=128)` |
| `description` | `str \| None` | `Field(default=None, max_length=2000)` |
| `filters` | `List[DeviceFilterRule]` | `Field(default_factory=list, max_length=30)` |
| `columns` | `List[str]` | `Field(default_factory=list, max_length=20)` |
| `id` | `int` | `required` |
| `created_at` | `datetime` | `required` |
| `updated_at` | `datetime` | `required` |

Example object:

```json
{
  "name": "Example",
  "description": null,
  "filters": [],
  "columns": [],
  "id": 7,
  "created_at": "2026-12-01T08:00:00Z",
  "updated_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### DashboardDeviceResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `name` | `str` | `required` |
| `ip_address` | `str \| None` | `None` |
| `mac_address` | `str` | `required` |
| `device_class` | `str` | `required` |
| `vendor` | `str \| None` | `None` |
| `location` | `str \| None` | `None` |
| `responsible` | `str \| None` | `None` |
| `segment_id` | `int \| None` | `None` |
| `is_online` | `bool` | `required` |
| `is_registered` | `bool` | `required` |
| `is_archived` | `bool` | `required` |
| `last_seen` | `datetime \| None` | `None` |
| `values` | `dict[str, Any]` | `Field(default_factory=dict)` |

Example object:

```json
{
  "id": 7,
  "name": "Example",
  "ip_address": null,
  "mac_address": "02:00:00:00:00:07",
  "device_class": "Server",
  "vendor": null,
  "location": null,
  "responsible": null,
  "segment_id": null,
  "is_online": false,
  "is_registered": false,
  "is_archived": false,
  "last_seen": null,
  "values": {}
}
```

**Source:** `backend/schemas.py`.

### DashboardPreviewResponse

| JSON field | Type | Declared default |
|---|---|---|
| `total` | `int` | `required` |
| `online` | `int` | `required` |
| `offline` | `int` | `required` |
| `registered` | `int` | `required` |
| `devices` | `List[DashboardDeviceResponse]` | `required` |
| `columns` | `List[str]` | `Field(default_factory=list)` |

Example object:

```json
{
  "total": 1,
  "online": 0,
  "offline": 1,
  "registered": 0,
  "devices": [
    {
      "id": 7,
      "name": "Example",
      "ip_address": null,
      "mac_address": "02:00:00:00:00:07",
      "device_class": "Server",
      "vendor": null,
      "location": null,
      "responsible": null,
      "segment_id": null,
      "is_online": false,
      "is_registered": false,
      "is_archived": false,
      "last_seen": null,
      "values": {}
    }
  ],
  "columns": []
}
```

**Source:** `backend/schemas.py`.

### DeepScanFindingResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `run_id` | `int` | `required` |
| `finding_type` | `str` | `required` |
| `key` | `str` | `required` |
| `value` | `Optional[Any]` | `None` |
| `source` | `Optional[str]` | `required` |
| `collection_source` | `Optional[str]` | `None` |
| `observed_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "run_id": 7,
  "finding_type": "example",
  "key": "example",
  "value": null,
  "source": null,
  "collection_source": null,
  "observed_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### DeepScanRunResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `credential_id` | `Optional[int]` | `required` |
| `profile` | `str` | `required` |
| `status` | `str` | `required` |
| `started_at` | `datetime` | `required` |
| `finished_at` | `Optional[datetime]` | `required` |
| `summary` | `Optional[Any]` | `None` |
| `error_message` | `Optional[str]` | `required` |
| `triggered_by` | `str` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "credential_id": null,
  "profile": "example",
  "status": "done",
  "started_at": "2026-12-01T08:00:00Z",
  "finished_at": null,
  "summary": null,
  "error_message": null,
  "triggered_by": "example"
}
```

**Source:** `backend/schemas.py`.

### DeviceChangeEventResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `event_type` | `str` | `required` |
| `field_name` | `Optional[str]` | `required` |
| `old_value` | `Optional[str]` | `required` |
| `new_value` | `Optional[str]` | `required` |
| `source` | `str` | `required` |
| `message` | `Optional[str]` | `required` |
| `created_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "event_type": "example",
  "field_name": null,
  "old_value": null,
  "new_value": null,
  "source": "agent",
  "message": null,
  "created_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### DeviceDnsNameResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `name` | `str` | `required` |
| `record_type` | `str` | `required` |
| `source` | `str` | `required` |
| `canonical_name` | `Optional[str]` | `None` |
| `address` | `Optional[str]` | `None` |
| `status` | `str` | `required` |
| `first_seen` | `datetime` | `required` |
| `last_seen` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "name": "Example",
  "record_type": "example",
  "source": "agent",
  "canonical_name": null,
  "address": null,
  "status": "done",
  "first_seen": "2026-12-01T08:00:00Z",
  "last_seen": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### DeviceFilterRule

| JSON field | Type | Declared default |
|---|---|---|
| `field` | `str` | `Field(min_length=1, max_length=64)` |
| `operator` | `str` | `Field(default='contains', min_length=1, max_length=32)` |
| `value` | `Any` | `None` |

Example object:

```json
{
  "field": "example",
  "operator": "contains",
  "value": null
}
```

**Source:** `backend/schemas.py`.

### DeviceHostRelationshipResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `child_device_id` | `int` | `required` |
| `host_device_id` | `int` | `required` |
| `relationship_type` | `str` | `required` |
| `match_source` | `Optional[str]` | `required` |
| `vm_identifier` | `Optional[str]` | `required` |
| `observed_at` | `datetime` | `required` |
| `last_confirmed_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "child_device_id": 7,
  "host_device_id": 1,
  "relationship_type": "example",
  "match_source": null,
  "vm_identifier": null,
  "observed_at": "2026-12-01T08:00:00Z",
  "last_confirmed_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### DeviceIgnoreRuleResponse

| JSON field | Type | Declared default |
|---|---|---|
| `name` | `str` | `required` |
| `rule_type` | `str` | `required` |
| `pattern` | `str` | `required` |
| `enabled` | `bool` | `True` |
| `mute_notifications` | `bool` | `True` |
| `ignore_discovery` | `bool` | `False` |
| `note` | `Optional[str]` | `None` |
| `id` | `int` | `required` |
| `created_at` | `datetime` | `required` |
| `updated_at` | `Optional[datetime]` | `required` |

Example object:

```json
{
  "name": "Example",
  "rule_type": "example",
  "pattern": "example",
  "enabled": true,
  "mute_notifications": true,
  "ignore_discovery": false,
  "note": null,
  "id": 7,
  "created_at": "2026-12-01T08:00:00Z",
  "updated_at": null
}
```

**Source:** `backend/schemas.py`.

### DeviceIpHistoryResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `ip_address` | `str` | `required` |
| `first_seen` | `datetime` | `required` |
| `last_seen` | `datetime` | `required` |
| `seen_count` | `int` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "ip_address": "192.0.2.7",
  "first_seen": "2026-12-01T08:00:00Z",
  "last_seen": "2026-12-01T08:00:00Z",
  "seen_count": 0
}
```

**Source:** `backend/schemas.py`.

### DeviceListResponse

| JSON field | Type | Declared default |
|---|---|---|
| `items` | `List[DeviceResponse]` | `required` |
| `total` | `int` | `required` |
| `online` | `int` | `required` |
| `offline` | `int` | `required` |
| `unregistered` | `int` | `required` |
| `archived` | `int` | `0` |

Example object:

```json
{
  "items": [
    {
      "discovery_sources": [],
      "vsphere_inventory": [],
      "id": 7,
      "mac_address": "02:00:00:00:00:07",
      "ip_address": null,
      "hostname": null,
      "preferred_name": null,
      "preferred_name_mode": "automatic",
      "display_name": null,
      "label": null,
      "device_class": "Server",
      "vendor": null,
      "vendor_detected": null,
      "vendor_override": null,
      "segment_id": null,
      "segment_name": null,
      "segment_color": null,
      "is_dhcp": false,
      "purpose": null,
      "description": null,
      "location": null,
      "responsible": null,
      "password_location": null,
      "os_info": null,
      "kernel_version": null,
      "inferred_os_family": null,
      "os_inference_confidence": null,
      "os_inference_reasons": [],
      "asset_tag": null,
      "notes": null,
      "is_registered": false,
      "is_new": false,
      "is_online": false,
      "first_seen": "2026-12-01T08:00:00Z",
      "last_seen": "2026-12-01T08:00:00Z",
      "hardware_summary": null,
      "host_label": null,
      "cmdb_id": null,
      "ignored": false,
      "notifications_muted": false,
      "maintenance_until": null,
      "maintenance_note": null,
      "is_archived": false,
      "archived_at": null,
      "idoit_enabled": false,
      "idoit_sync_enabled": false,
      "idoit_sync_status": null,
      "idoit_object_id": null,
      "idoit_sysid": null,
      "idoit_object_url": null,
      "idoit_last_sync_at": null,
      "idoit_last_validation_at": null,
      "idoit_last_error": null,
      "latest_scan": null,
      "services": [],
      "manual_connect_entries": [],
      "ip_history": [],
      "snmp_monitoring_enabled": false,
      "snmp_switch": null,
      "snmp_switch_host": null,
      "snmp_interface": null,
      "snmp_interface_alias": null,
      "snmp_vlan": null,
      "snmp_last_seen_at": null,
      "snmp_interface_speed_bps": null,
      "snmp_interface_admin_status": null,
      "snmp_interface_oper_status": null,
      "snmp_interface_in_unicast_packets": null,
      "snmp_interface_in_non_unicast_packets": null,
      "snmp_interface_out_unicast_packets": null,
      "snmp_interface_out_non_unicast_packets": null,
      "snmp_interface_in_discards": null,
      "snmp_interface_out_discards": null,
      "snmp_interface_in_errors": null,
      "snmp_interface_out_errors": null,
      "snmp_interface_unknown_protocols": null,
      "snmp_interface_crc_errors": null,
      "snmp_interface_collision_errors": null,
      "snmp_interface_fragment_errors": null,
      "snmp_interface_in_packets_per_second": null,
      "snmp_interface_out_packets_per_second": null,
      "snmp_interface_errors_per_minute": null,
      "snmp_interface_discards_per_minute": null,
      "snmp_interface_layer1_errors_per_minute": null
    }
  ],
  "total": 1,
  "online": 0,
  "offline": 1,
  "unregistered": 1,
  "archived": 0
}
```

**Source:** `backend/schemas.py`.

### DevicePingSampleResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `checked_at` | `datetime` | `required` |
| `success` | `bool` | `required` |
| `latency_ms` | `Optional[float]` | `None` |
| `source` | `str` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "checked_at": "2026-12-01T08:00:00Z",
  "success": false,
  "latency_ms": null,
  "source": "agent"
}
```

**Source:** `backend/schemas.py`.

### DeviceResponse

| JSON field | Type | Declared default |
|---|---|---|
| `discovery_sources` | `List[str]` | `Field(default_factory=list)` |
| `vsphere_inventory` | `List[dict]` | `Field(default_factory=list)` |
| `id` | `int` | `required` |
| `mac_address` | `str` | `required` |
| `ip_address` | `Optional[str]` | `required` |
| `hostname` | `Optional[str]` | `required` |
| `preferred_name` | `Optional[str]` | `None` |
| `preferred_name_mode` | `str` | `'automatic'` |
| `display_name` | `Optional[str]` | `None` |
| `label` | `Optional[str]` | `required` |
| `device_class` | `str` | `required` |
| `vendor` | `Optional[str]` | `required` |
| `vendor_detected` | `Optional[str]` | `None` |
| `vendor_override` | `Optional[str]` | `None` |
| `segment_id` | `Optional[int]` | `None` |
| `segment_name` | `Optional[str]` | `None` |
| `segment_color` | `Optional[str]` | `None` |
| `is_dhcp` | `bool` | `False` |
| `purpose` | `Optional[str]` | `required` |
| `description` | `Optional[str]` | `required` |
| `location` | `Optional[str]` | `required` |
| `responsible` | `Optional[str]` | `required` |
| `password_location` | `Optional[str]` | `required` |
| `os_info` | `Optional[str]` | `required` |
| `kernel_version` | `Optional[str]` | `None` |
| `inferred_os_family` | `Optional[str]` | `None` |
| `os_inference_confidence` | `Optional[str]` | `None` |
| `os_inference_reasons` | `List[str]` | `Field(default_factory=list)` |
| `asset_tag` | `Optional[str]` | `required` |
| `notes` | `Optional[str]` | `required` |
| `is_registered` | `bool` | `required` |
| `is_new` | `bool` | `False` |
| `is_online` | `bool` | `required` |
| `first_seen` | `datetime` | `required` |
| `last_seen` | `datetime` | `required` |
| `hardware_summary` | `Optional[str]` | `None` |
| `host_label` | `Optional[str]` | `None` |
| `cmdb_id` | `Optional[str]` | `None` |
| `ignored` | `bool` | `False` |
| `notifications_muted` | `bool` | `False` |
| `maintenance_until` | `Optional[datetime]` | `None` |
| `maintenance_note` | `Optional[str]` | `None` |
| `is_archived` | `bool` | `False` |
| `archived_at` | `Optional[datetime]` | `None` |
| `idoit_enabled` | `bool` | `False` |
| `idoit_sync_enabled` | `bool` | `False` |
| `idoit_sync_status` | `Optional[str]` | `None` |
| `idoit_object_id` | `Optional[str]` | `None` |
| `idoit_sysid` | `Optional[str]` | `None` |
| `idoit_object_url` | `Optional[str]` | `None` |
| `idoit_last_sync_at` | `Optional[datetime]` | `None` |
| `idoit_last_validation_at` | `Optional[datetime]` | `None` |
| `idoit_last_error` | `Optional[str]` | `None` |
| `latest_scan` | `Optional[PortScanResponse]` | `None` |
| `services` | `List[ServiceResponse]` | `[]` |
| `manual_connect_entries` | `List[ManualConnectEntryResponse]` | `[]` |
| `ip_history` | `List[DeviceIpHistoryResponse]` | `[]` |
| `snmp_monitoring_enabled` | `bool` | `False` |
| `snmp_switch` | `Optional[str]` | `None` |
| `snmp_switch_host` | `Optional[str]` | `None` |
| `snmp_interface` | `Optional[str]` | `None` |
| `snmp_interface_alias` | `Optional[str]` | `None` |
| `snmp_vlan` | `Optional[str]` | `None` |
| `snmp_last_seen_at` | `Optional[str]` | `None` |
| `snmp_interface_speed_bps` | `Optional[int]` | `None` |
| `snmp_interface_admin_status` | `Optional[str]` | `None` |
| `snmp_interface_oper_status` | `Optional[str]` | `None` |
| `snmp_interface_in_unicast_packets` | `Optional[int]` | `None` |
| `snmp_interface_in_non_unicast_packets` | `Optional[int]` | `None` |
| `snmp_interface_out_unicast_packets` | `Optional[int]` | `None` |
| `snmp_interface_out_non_unicast_packets` | `Optional[int]` | `None` |
| `snmp_interface_in_discards` | `Optional[int]` | `None` |
| `snmp_interface_out_discards` | `Optional[int]` | `None` |
| `snmp_interface_in_errors` | `Optional[int]` | `None` |
| `snmp_interface_out_errors` | `Optional[int]` | `None` |
| `snmp_interface_unknown_protocols` | `Optional[int]` | `None` |
| `snmp_interface_crc_errors` | `Optional[int]` | `None` |
| `snmp_interface_collision_errors` | `Optional[int]` | `None` |
| `snmp_interface_fragment_errors` | `Optional[int]` | `None` |
| `snmp_interface_in_packets_per_second` | `Optional[float]` | `None` |
| `snmp_interface_out_packets_per_second` | `Optional[float]` | `None` |
| `snmp_interface_errors_per_minute` | `Optional[float]` | `None` |
| `snmp_interface_discards_per_minute` | `Optional[float]` | `None` |
| `snmp_interface_layer1_errors_per_minute` | `Optional[float]` | `None` |

Example object:

```json
{
  "discovery_sources": [],
  "vsphere_inventory": [],
  "id": 7,
  "mac_address": "02:00:00:00:00:07",
  "ip_address": null,
  "hostname": null,
  "preferred_name": null,
  "preferred_name_mode": "automatic",
  "display_name": null,
  "label": null,
  "device_class": "Server",
  "vendor": null,
  "vendor_detected": null,
  "vendor_override": null,
  "segment_id": null,
  "segment_name": null,
  "segment_color": null,
  "is_dhcp": false,
  "purpose": null,
  "description": null,
  "location": null,
  "responsible": null,
  "password_location": null,
  "os_info": null,
  "kernel_version": null,
  "inferred_os_family": null,
  "os_inference_confidence": null,
  "os_inference_reasons": [],
  "asset_tag": null,
  "notes": null,
  "is_registered": false,
  "is_new": false,
  "is_online": false,
  "first_seen": "2026-12-01T08:00:00Z",
  "last_seen": "2026-12-01T08:00:00Z",
  "hardware_summary": null,
  "host_label": null,
  "cmdb_id": null,
  "ignored": false,
  "notifications_muted": false,
  "maintenance_until": null,
  "maintenance_note": null,
  "is_archived": false,
  "archived_at": null,
  "idoit_enabled": false,
  "idoit_sync_enabled": false,
  "idoit_sync_status": null,
  "idoit_object_id": null,
  "idoit_sysid": null,
  "idoit_object_url": null,
  "idoit_last_sync_at": null,
  "idoit_last_validation_at": null,
  "idoit_last_error": null,
  "latest_scan": null,
  "services": [],
  "manual_connect_entries": [],
  "ip_history": [],
  "snmp_monitoring_enabled": false,
  "snmp_switch": null,
  "snmp_switch_host": null,
  "snmp_interface": null,
  "snmp_interface_alias": null,
  "snmp_vlan": null,
  "snmp_last_seen_at": null,
  "snmp_interface_speed_bps": null,
  "snmp_interface_admin_status": null,
  "snmp_interface_oper_status": null,
  "snmp_interface_in_unicast_packets": null,
  "snmp_interface_in_non_unicast_packets": null,
  "snmp_interface_out_unicast_packets": null,
  "snmp_interface_out_non_unicast_packets": null,
  "snmp_interface_in_discards": null,
  "snmp_interface_out_discards": null,
  "snmp_interface_in_errors": null,
  "snmp_interface_out_errors": null,
  "snmp_interface_unknown_protocols": null,
  "snmp_interface_crc_errors": null,
  "snmp_interface_collision_errors": null,
  "snmp_interface_fragment_errors": null,
  "snmp_interface_in_packets_per_second": null,
  "snmp_interface_out_packets_per_second": null,
  "snmp_interface_errors_per_minute": null,
  "snmp_interface_discards_per_minute": null,
  "snmp_interface_layer1_errors_per_minute": null
}
```

**Source:** `backend/schemas.py`.

### DhcpAuthorizedServerResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `name` | `str` | `required` |
| `server_ip` | `Optional[str]` | `required` |
| `server_mac` | `Optional[str]` | `required` |
| `enabled` | `bool` | `required` |
| `note` | `Optional[str]` | `required` |
| `created_at` | `datetime` | `required` |
| `updated_at` | `Optional[datetime]` | `required` |

Example object:

```json
{
  "id": 7,
  "name": "Example",
  "server_ip": null,
  "server_mac": null,
  "enabled": false,
  "note": null,
  "created_at": "2026-12-01T08:00:00Z",
  "updated_at": null
}
```

**Source:** `backend/schemas.py`.

### DhcpMonitorStatusResponse

| JSON field | Type | Declared default |
|---|---|---|
| `is_capturing` | `bool` | `required` |

Example object:

```json
{
  "is_capturing": false
}
```

**Source:** `backend/schemas.py`.

### DhcpObservationResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `message_type` | `Optional[str]` | `required` |
| `server_ip` | `Optional[str]` | `required` |
| `server_mac` | `Optional[str]` | `required` |
| `client_mac` | `Optional[str]` | `required` |
| `client_hostname` | `Optional[str]` | `required` |
| `offered_ip` | `Optional[str]` | `required` |
| `requested_ip` | `Optional[str]` | `required` |
| `lease_time` | `Optional[int]` | `required` |
| `options` | `dict[str, Any]` | `required` |
| `is_authorized` | `bool` | `True` |
| `authorized_server_id` | `Optional[int]` | `None` |
| `authorized_server_name` | `Optional[str]` | `None` |
| `observed_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "message_type": null,
  "server_ip": null,
  "server_mac": null,
  "client_mac": null,
  "client_hostname": null,
  "offered_ip": null,
  "requested_ip": null,
  "lease_time": null,
  "options": {},
  "is_authorized": true,
  "authorized_server_id": null,
  "authorized_server_name": null,
  "observed_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### ManualConnectEntryResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `label` | `str` | `required` |
| `url` | `str` | `required` |
| `protocol` | `str` | `required` |
| `sort_order` | `int` | `required` |
| `created_at` | `datetime` | `required` |
| `updated_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "label": "Example host",
  "url": "example",
  "protocol": "tcp",
  "sort_order": 0,
  "created_at": "2026-12-01T08:00:00Z",
  "updated_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### MessageResponse

| JSON field | Type | Declared default |
|---|---|---|
| `message` | `str` | `required` |
| `success` | `bool` | `True` |

Example object:

```json
{
  "message": "Operation completed",
  "success": true
}
```

**Source:** `backend/schemas.py`.

### NetworkChangeEventResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `event_type` | `str` | `required` |
| `field_name` | `Optional[str]` | `required` |
| `old_value` | `Optional[str]` | `required` |
| `new_value` | `Optional[str]` | `required` |
| `source` | `str` | `required` |
| `message` | `Optional[str]` | `required` |
| `created_at` | `datetime` | `required` |
| `device_label` | `str` | `required` |
| `device_ip` | `Optional[str]` | `None` |
| `device_mac` | `Optional[str]` | `None` |
| `device_class` | `Optional[str]` | `None` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "event_type": "example",
  "field_name": null,
  "old_value": null,
  "new_value": null,
  "source": "agent",
  "message": null,
  "created_at": "2026-12-01T08:00:00Z",
  "device_label": "example",
  "device_ip": null,
  "device_mac": null,
  "device_class": null
}
```

**Source:** `backend/schemas.py`.

### NotificationResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `Optional[int]` | `required` |
| `device_path` | `Optional[str]` | `None` |
| `device_url` | `Optional[str]` | `None` |
| `event_type` | `str` | `required` |
| `event_subtype` | `Optional[str]` | `None` |
| `message` | `str` | `required` |
| `is_read` | `bool` | `required` |
| `telegram_sent` | `bool` | `required` |
| `webhook_sent` | `bool` | `False` |
| `smtp_sent` | `bool` | `False` |
| `created_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": null,
  "device_path": null,
  "device_url": null,
  "event_type": "example",
  "event_subtype": null,
  "message": "Operation completed",
  "is_read": false,
  "telegram_sent": false,
  "webhook_sent": false,
  "smtp_sent": false,
  "created_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### PassiveDiscoveryHaGroupResponse

| JSON field | Type | Declared default |
|---|---|---|
| `protocol` | `str` | `required` |
| `group_key` | `str` | `required` |
| `destination_ip` | `Optional[str]` | `None` |
| `virtual_ip` | `Optional[str]` | `None` |
| `active_device_id` | `Optional[int]` | `None` |
| `active_device_label` | `Optional[str]` | `None` |
| `member_count` | `int` | `required` |
| `observed_at` | `datetime` | `required` |
| `members` | `List[PassiveDiscoveryHaMemberResponse]` | `[]` |

Example object:

```json
{
  "protocol": "tcp",
  "group_key": "example",
  "destination_ip": null,
  "virtual_ip": null,
  "active_device_id": null,
  "active_device_label": null,
  "member_count": 0,
  "observed_at": "2026-12-01T08:00:00Z",
  "members": []
}
```

**Source:** `backend/schemas.py`.

### PassiveDiscoveryHaMemberResponse

| JSON field | Type | Declared default |
|---|---|---|
| `source_ip` | `Optional[str]` | `None` |
| `source_mac` | `Optional[str]` | `None` |
| `device_id` | `Optional[int]` | `None` |
| `device_label` | `Optional[str]` | `None` |
| `observed_at` | `datetime` | `required` |

Example object:

```json
{
  "source_ip": null,
  "source_mac": null,
  "device_id": null,
  "device_label": null,
  "observed_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### PassiveDiscoveryObservationResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `protocol` | `str` | `required` |
| `source_ip` | `Optional[str]` | `required` |
| `source_mac` | `Optional[str]` | `required` |
| `destination_ip` | `Optional[str]` | `required` |
| `service_name` | `Optional[str]` | `required` |
| `service_type` | `Optional[str]` | `required` |
| `summary` | `Optional[str]` | `required` |
| `metadata` | `dict[str, Any]` | `required` |
| `observed_at` | `datetime` | `required` |
| `linked_device_id` | `Optional[int]` | `None` |
| `linked_device_label` | `Optional[str]` | `None` |
| `inferred_device_class` | `Optional[str]` | `None` |
| `inference_confidence` | `Optional[str]` | `None` |
| `inference_reasons` | `List[str]` | `[]` |

Example object:

```json
{
  "id": 7,
  "protocol": "tcp",
  "source_ip": null,
  "source_mac": null,
  "destination_ip": null,
  "service_name": null,
  "service_type": null,
  "summary": null,
  "metadata": {},
  "observed_at": "2026-12-01T08:00:00Z",
  "linked_device_id": null,
  "linked_device_label": null,
  "inferred_device_class": null,
  "inference_confidence": null,
  "inference_reasons": []
}
```

**Source:** `backend/schemas.py`.

### PassiveDiscoveryStatusResponse

| JSON field | Type | Declared default |
|---|---|---|
| `is_capturing` | `bool` | `required` |

Example object:

```json
{
  "is_capturing": false
}
```

**Source:** `backend/schemas.py`.

### PortInfo

| JSON field | Type | Declared default |
|---|---|---|
| `port` | `int` | `required` |
| `protocol` | `str` | `required` |
| `service` | `str` | `required` |
| `state` | `str` | `required` |

Example object:

```json
{
  "port": 443,
  "protocol": "tcp",
  "service": "example",
  "state": "open"
}
```

**Source:** `backend/schemas.py`.

### PortRangeScanRequest

| JSON field | Type | Declared default |
|---|---|---|
| `port_range` | `str` | `required` |

Example object:

```json
{
  "port_range": "example"
}
```

**Source:** `backend/schemas.py`.

### PortScanResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `scanned_at` | `datetime` | `required` |
| `open_ports` | `List[PortInfo]` | `required` |
| `ssh_available` | `bool` | `required` |
| `rdp_available` | `bool` | `required` |
| `http_available` | `bool` | `required` |
| `https_available` | `bool` | `required` |

Example object:

```json
{
  "id": 7,
  "scanned_at": "2026-12-01T08:00:00Z",
  "open_ports": [
    {
      "port": 443,
      "protocol": "tcp",
      "service": "example",
      "state": "open"
    }
  ],
  "ssh_available": false,
  "rdp_available": false,
  "http_available": false,
  "https_available": false
}
```

**Source:** `backend/schemas.py`.

### SavedDeviceQueryResponse

| JSON field | Type | Declared default |
|---|---|---|
| `name` | `str` | `Field(min_length=1, max_length=128)` |
| `description` | `str \| None` | `Field(default=None, max_length=2000)` |
| `filters` | `List[DeviceFilterRule]` | `Field(default_factory=list, max_length=30)` |
| `id` | `int` | `required` |
| `created_at` | `datetime` | `required` |
| `updated_at` | `datetime` | `required` |

Example object:

```json
{
  "name": "Example",
  "description": null,
  "filters": [],
  "id": 7,
  "created_at": "2026-12-01T08:00:00Z",
  "updated_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### ScanInventoryStats

| JSON field | Type | Declared default |
|---|---|---|
| `total` | `int` | `required` |
| `online` | `int` | `required` |
| `offline` | `int` | `required` |
| `new` | `int` | `required` |
| `archived` | `int` | `required` |
| `unread_notifications` | `int` | `required` |

Example object:

```json
{
  "total": 0,
  "online": 0,
  "offline": 0,
  "new": 0,
  "archived": 0,
  "unread_notifications": 0
}
```

**Source:** `backend/schemas.py`.

### ScanRunResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `started_at` | `datetime` | `required` |
| `finished_at` | `Optional[datetime]` | `required` |
| `scan_type` | `str` | `required` |
| `devices_found` | `int` | `required` |
| `devices_new` | `int` | `required` |
| `devices_offline` | `int` | `required` |
| `status` | `str` | `required` |
| `error_message` | `Optional[str]` | `required` |

Example object:

```json
{
  "id": 7,
  "started_at": "2026-12-01T08:00:00Z",
  "finished_at": null,
  "scan_type": "manual",
  "devices_found": 0,
  "devices_new": 0,
  "devices_offline": 0,
  "status": "done",
  "error_message": null
}
```

**Source:** `backend/schemas.py`.

### ScanStatusResponse

| JSON field | Type | Declared default |
|---|---|---|
| `is_running` | `bool` | `required` |
| `last_scan` | `Optional[ScanRunResponse]` | `required` |
| `current_stats` | `ScanInventoryStats` | `required` |

Example object:

```json
{
  "is_running": false,
  "last_scan": null,
  "current_stats": {
    "total": 0,
    "online": 0,
    "offline": 0,
    "new": 0,
    "archived": 0,
    "unread_notifications": 0
  }
}
```

**Source:** `backend/schemas.py`.

### SegmentResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `name` | `str` | `required` |
| `color` | `str` | `required` |
| `ip_start` | `str` | `required` |
| `ip_end` | `str` | `required` |
| `description` | `Optional[str]` | `required` |
| `created_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "name": "Example",
  "color": "example",
  "ip_start": "example",
  "ip_end": "example",
  "description": null,
  "created_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### ServiceGroupResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `name` | `str` | `required` |
| `color` | `str` | `required` |
| `sort_order` | `int` | `required` |
| `created_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "name": "Example",
  "color": "example",
  "sort_order": 0,
  "created_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### ServiceResponse

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `device_id` | `int` | `required` |
| `name` | `str` | `required` |
| `service_type` | `str` | `required` |
| `icon_key` | `Optional[str]` | `required` |
| `icon_url` | `Optional[str]` | `None` |
| `service_group_id` | `Optional[int]` | `None` |
| `url` | `Optional[str]` | `required` |
| `port` | `Optional[int]` | `required` |
| `protocol` | `str` | `required` |
| `description` | `Optional[str]` | `required` |
| `version` | `Optional[str]` | `required` |
| `username_hint` | `Optional[str]` | `required` |
| `password_location` | `Optional[str]` | `required` |
| `notes` | `Optional[str]` | `required` |
| `tls_checked_at` | `Optional[datetime]` | `None` |
| `tls_status` | `Optional[str]` | `None` |
| `tls_expires_at` | `Optional[datetime]` | `None` |
| `tls_issuer` | `Optional[str]` | `None` |
| `tls_subject` | `Optional[str]` | `None` |
| `tls_sans` | `Optional[str]` | `None` |
| `tls_self_signed` | `Optional[bool]` | `None` |
| `tls_error` | `Optional[str]` | `None` |
| `sort_order` | `int` | `required` |
| `created_at` | `datetime` | `required` |
| `updated_at` | `datetime` | `required` |

Example object:

```json
{
  "id": 7,
  "device_id": 7,
  "name": "Example",
  "service_type": "example",
  "icon_key": null,
  "icon_url": null,
  "service_group_id": null,
  "url": null,
  "port": null,
  "protocol": "tcp",
  "description": null,
  "version": null,
  "username_hint": null,
  "password_location": null,
  "notes": null,
  "tls_checked_at": null,
  "tls_status": null,
  "tls_expires_at": null,
  "tls_issuer": null,
  "tls_subject": null,
  "tls_sans": null,
  "tls_self_signed": null,
  "tls_error": null,
  "sort_order": 0,
  "created_at": "2026-12-01T08:00:00Z",
  "updated_at": "2026-12-01T08:00:00Z"
}
```

**Source:** `backend/schemas.py`.

### SinglePortScanRequest

| JSON field | Type | Declared default |
|---|---|---|
| `port` | `int` | `required` |

Example object:

```json
{
  "port": 443
}
```

**Source:** `backend/schemas.py`.

### TopologyEdge

| JSON field | Type | Declared default |
|---|---|---|
| `source` | `int` | `required` |
| `target` | `int` | `required` |
| `relationship_type` | `str` | `required` |
| `label` | `Optional[str]` | `None` |
| `metadata` | `Optional[dict]` | `None` |

Example object:

```json
{
  "source": 0,
  "target": 0,
  "relationship_type": "example",
  "label": null,
  "metadata": null
}
```

**Source:** `backend/schemas.py`.

### TopologyNode

| JSON field | Type | Declared default |
|---|---|---|
| `id` | `int` | `required` |
| `label` | `str` | `required` |
| `ip_address` | `Optional[str]` | `required` |
| `device_class` | `str` | `required` |
| `is_online` | `bool` | `required` |
| `segment_id` | `Optional[int]` | `required` |
| `segment_name` | `Optional[str]` | `required` |
| `service_count` | `int` | `required` |
| `snmp_switch` | `Optional[str]` | `None` |
| `snmp_interface` | `Optional[str]` | `None` |
| `snmp_vlan` | `Optional[str]` | `None` |

Example object:

```json
{
  "id": 7,
  "label": "Example host",
  "ip_address": null,
  "device_class": "Server",
  "is_online": false,
  "segment_id": null,
  "segment_name": null,
  "service_count": 0,
  "snmp_switch": null,
  "snmp_interface": null,
  "snmp_vlan": null
}
```

**Source:** `backend/schemas.py`.

### TopologyResponse

| JSON field | Type | Declared default |
|---|---|---|
| `nodes` | `List[TopologyNode]` | `required` |
| `edges` | `List[TopologyEdge]` | `required` |

Example object:

```json
{
  "nodes": [
    {
      "id": 7,
      "label": "Example host",
      "ip_address": null,
      "device_class": "Server",
      "is_online": false,
      "segment_id": null,
      "segment_name": null,
      "service_count": 0,
      "snmp_switch": null,
      "snmp_interface": null,
      "snmp_vlan": null
    }
  ],
  "edges": [
    {
      "source": 0,
      "target": 0,
      "relationship_type": "example",
      "label": null,
      "metadata": null
    }
  ]
}
```

**Source:** `backend/schemas.py`.

## Choosing a scan workflow

| Goal | Start | Read result |
|---|---|---|
| Network discovery | `POST /api/scan/start` | `GET /api/scan/status`, then `/api/scan/history` |
| One host's open ports | `POST /api/devices/{device_id}/scan-ports` | `GET /api/devices/{device_id}/ports` |
| Chosen port range | `POST /api/devices/{device_id}/scan-port-range` | Same port history |
| One port | `POST /api/devices/{device_id}/scan-single-port` | Same port history |
| Multiple devices | `POST /api/devices/bulk-port-scan` | `GET /api/devices/bulk-port-scan/status` |
| Configured Deep Scan | `POST /api/devices/{device_id}/deep-scan/run` | `GET .../deep-scan/runs`, then `.../findings` |
| VMware inventory | `POST /api/vsphere/discover/start` | `GET /api/vsphere/discover/status`, then `/inventory` |
| SNMP switch | `POST /api/snmp/switches/{switch_id}/poll` | Returned result, then `/interfaces` or `/api/snmp/topology/endpoints` |
| Saved custom SNMP queries | `POST /api/snmp/switches/{switch_id}/custom-queries/poll` | Returned counters and `GET /api/snmp/custom-results` |
| Passive discovery | `POST /api/passive-discovery/capture` | `GET /api/passive-discovery/status`, then `/observations` |
| DHCP server probe | `POST /api/dhcp-monitor/capture` | `GET /api/dhcp-monitor/status`, then `/observations` |
| DHCP requests | `POST /api/dhcp-monitor/sniff-requests` | Same DHCP status and observations |
| DNS AXFR inventory | `POST /api/dns-names/sync` | Returned counters and `GET /api/dns-names/devices/{device_id}` |
| TLS certificate | `POST /api/devices/{device_id}/services/{service_id}/check-tls` | Returned `ServiceResponse` |

Scan configuration, target selection outside the explicit request parameters and credentials are configured in LanLens by an operator. There is no separate firmware-scanning route in this contract. Firmware/version information already collected by supported inventory sources can be read through their inventory endpoints.
