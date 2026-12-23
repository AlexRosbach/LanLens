type JsonObject = Record<string, unknown>;

function object(value: unknown): JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as JsonObject
    : {};
}

function pick(source: JsonObject, keys: readonly string[]): JsonObject {
  const result: JsonObject = {};
  for (const key of keys) {
    if (source[key] !== undefined) result[key] = source[key];
  }
  return result;
}

const DEVICE_FIELDS = [
  'id', 'mac_address', 'ip_address', 'hostname', 'preferred_name', 'display_name',
  'label', 'device_class', 'vendor', 'vendor_detected', 'vendor_override',
  'segment_id', 'segment_name', 'is_dhcp', 'os_info', 'kernel_version', 'inferred_os_family',
  'os_inference_confidence', 'asset_tag', 'is_registered',
  'is_new', 'is_online', 'first_seen', 'last_seen', 'host_label',
  'cmdb_id', 'ignored', 'notifications_muted', 'maintenance_until',
  'is_archived', 'archived_at', 'snmp_switch',
  'snmp_interface', 'snmp_vlan', 'snmp_last_seen_at',
] as const;

const SERVICE_FIELDS = [
  'id', 'device_id', 'name', 'service_type', 'service_group_name', 'url', 'port',
  'protocol', 'version', 'device_label', 'device_ip', 'device_class',
] as const;

export function sanitizeDevice(value: unknown): JsonObject {
  const source = object(value);
  const result = pick(source, DEVICE_FIELDS);
  if (source.latest_scan) result.latest_scan = sanitizePortScan(source.latest_scan);
  if (Array.isArray(source.services)) result.services = source.services.map(sanitizeService);
  return result;
}

export function sanitizeService(value: unknown): JsonObject {
  const source = object(value);
  const result = pick(source, SERVICE_FIELDS.filter((field) => field !== 'url'));
  const rawUrl = source.url;
  if (typeof rawUrl === 'string') {
    try {
      const url = new URL(rawUrl);
      if (!['http:', 'https:', 'ssh:', 'rdp:', 'vnc:'].includes(url.protocol)) return result;
      url.username = '';
      url.password = '';
      url.search = '';
      url.hash = '';
      result.url = url.toString();
    } catch {
      // An unparseable URL is not useful to the MCP client and could contain a secret.
    }
  }
  return result;
}

export function sanitizePortScan(value: unknown): JsonObject {
  const source = object(value);
  const result = pick(source, [
    'id', 'scanned_at', 'ssh_available', 'rdp_available', 'http_available', 'https_available',
  ]);
  if (Array.isArray(source.open_ports)) {
    result.open_ports = source.open_ports.map((entry) => pick(object(entry), ['port', 'protocol', 'service', 'state']));
  }
  return result;
}

export function sanitizeTopology(value: unknown): JsonObject {
  const source = object(value);
  return {
    nodes: Array.isArray(source.nodes)
      ? source.nodes.map((entry) => pick(object(entry), [
        'id', 'label', 'ip_address', 'device_class', 'is_online', 'segment_id',
        'segment_name', 'service_count', 'snmp_switch', 'snmp_interface', 'snmp_vlan',
      ]))
      : [],
    edges: Array.isArray(source.edges)
      ? source.edges.map((entry) => pick(object(entry), ['source', 'target', 'relationship_type', 'label']))
      : [],
  };
}

export function sanitizeDeviceList(value: unknown, offset: number, limit: number): JsonObject {
  const source = object(value);
  const items = Array.isArray(source.items) ? source.items.map(sanitizeDevice) : [];
  return {
    items: items.slice(offset, offset + limit),
    returned: Math.min(limit, Math.max(0, items.length - offset)),
    offset,
    available_after_filter: items.length,
    totals: pick(source, ['total', 'online', 'offline', 'unregistered', 'archived']),
  };
}

export function sanitizeNotification(value: unknown): JsonObject {
  return pick(object(value), [
    'id', 'device_id', 'event_type', 'event_subtype', 'is_read', 'created_at',
  ]);
}

export function sanitizeNetworkChange(value: unknown): JsonObject {
  const source = object(value);
  const field = String(source.field_name ?? source.field ?? '');
  // Only known structural changes can expose values; arbitrary text and
  // unknown/new field types are excluded by default.
  const safeFields = new Set(['ip_address', 'mac_address', 'device_class', 'segment_id', 'is_online', 'is_registered', 'is_archived', 'ignored', 'notifications_muted']);
  const result = pick(source, [
    'id', 'event_id', 'device_id', 'device_label', 'device', 'ip_address',
    'mac_address', 'device_class', 'event_type',
    'source', 'created_at', 'timestamp',
  ]);
  if (field) result.field = field;
  if (safeFields.has(field)) {
    if (source.old_value !== undefined) result.old_value = source.old_value;
    if (source.new_value !== undefined) result.new_value = source.new_value;
  }
  return result;
}

export function sanitizeSegment(value: unknown): JsonObject {
  return pick(object(value), ['id', 'name', 'color', 'ip_start', 'ip_end', 'created_at']);
}

/** Keep the total and the allow-listed fields of each row. */
function page(value: unknown, row: (item: JsonObject) => JsonObject): JsonObject {
  const source = object(value);
  return {total: source.total, items: (Array.isArray(source.items) ? source.items : []).map((item) => row(object(item)))};
}

export function sanitizeCertificates(value: unknown): JsonObject {
  return page(value, (item) => pick(item, [
    'common_name', 'issuer', 'serial', 'thumbprint', 'sha256', 'sans', 'purposes', 'not_before', 'not_after', 'days_left', 'status',
    'is_ca', 'self_signed', 'key_algorithm', 'key_size', 'curve', 'signature_algorithm', 'device_id', 'device_name', 'ip_address',
    'segment_name', 'sources', 'stores', 'endpoints', 'observed_at',
  ]));
}

export function sanitizeCryptoInventory(value: unknown): JsonObject {
  const result = page(value, (item) => ({
    ...pick(item, ['kind', 'name', 'issues', 'quantum_safe', 'device_count', 'occurrences']),
    devices: (Array.isArray(item.devices) ? item.devices : []).map((device) => pick(object(device), ['id', 'name'])),
  }));
  return {...result, summary: object(value).summary};
}

export function sanitizeDeviceTypes(value: unknown): JsonObject {
  return page(value, (item) => pick(item, [
    'device_id', 'name', 'ip_address', 'vendor', 'device_class', 'predicted_class', 'confidence', 'review_status',
    'alternatives', 'evidence', 'provider', 'model_version', 'evaluated_at',
  ]));
}

export function sanitizeTraffic(value: unknown): JsonObject {
  const host = (side: unknown) => pick(object(side), ['name', 'address', 'device_id', 'device_class', 'segment_name', 'internet']);
  const result = page(value, (item) => ({
    ...pick(item, ['protocol', 'port', 'service', 'bytes', 'packets', 'first_seen', 'last_seen', 'is_new']),
    client: host(item.client), server: host(item.server),
  }));
  return {...result, summary: object(value).summary};
}
