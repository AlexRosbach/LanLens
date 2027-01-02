import apiClient from './client'

export interface VsphereConfig {
  enabled: boolean
  endpoint: string
  username: string
  has_password: boolean
  verify_tls: boolean
  custom_attribute_read_method: 'vi_json' | 'soap'
  writeback_sysid: boolean
  sysid_field_key: number | null
  read_sysid: boolean
  attribute_mappings: Record<string, string>
  device_field_mappings: Record<string, { target: string; overwrite: boolean }>
  visible_fields: string[]
  auto_scan_enabled: boolean
  scan_interval_minutes: number
  scan_schedule_mode: 'interval' | 'weekly'
  scan_schedule_days: number[]
  scan_schedule_time: string | null
  scan_schedule_timezone: string
  last_scan_attempt_at: string | null
  next_scan_at: string | null
  last_discovery_at: string | null
}

export type VsphereKind = 'vm' | 'host' | 'cluster' | 'datacenter' | 'network'
export interface VsphereItem { id: number; external_id: string; name: string; device_id: number | null; match_status: string; metadata: Record<string, unknown> }
export interface VsphereInventory { total: number; items: VsphereItem[]; kinds?: Partial<Record<VsphereKind, number>>; statuses?: Record<string, number> }
export interface VsphereQuery { kind: VsphereKind; offset?: number; limit?: number; search?: string; match_status?: string; cluster_id?: string; sort?: string; direction?: 'asc' | 'desc' }
export interface VsphereResult { hosts?: number; vms?: number; host_count?: number; warnings?: string[] }
export interface VsphereAttribute { key: string; name: string; kind: 'attribute' | 'tag' }

export const vsphereApi = {
  config: () => apiClient.get<VsphereConfig>('/vsphere/config').then((r) => r.data),
  save: (config: VsphereConfig, password: string) => {
    const { has_password, scan_schedule_timezone, last_scan_attempt_at, next_scan_at, last_discovery_at, ...data } = config
    return apiClient.put<VsphereConfig>('/vsphere/config', {
      ...data, scan_schedule_time: data.scan_schedule_mode === 'weekly' ? data.scan_schedule_time : null, ...(password ? { password } : {}),
    }).then((r) => r.data)
  },
  inventory: (params: VsphereQuery) => apiClient.get<VsphereInventory>('/vsphere/inventory', { params }).then((r) => r.data),
  attributes: () => apiClient.get<{ key: number; name: string }[]>('/vsphere/custom-fields').then((r) => r.data.map((item): VsphereAttribute => ({ key: String(item.key), name: item.name, kind: 'attribute' }))),
  tagCategories: () => apiClient.get<{ key: string; name: string }[]>('/vsphere/tag-categories').then((r) => r.data.map((item): VsphereAttribute => ({ ...item, kind: 'tag' }))),
  test: () => apiClient.post<VsphereResult>('/vsphere/test').then((r) => r.data),
  discover: () => apiClient.post('/vsphere/discover/start'),
  discoveryStatus: () => apiClient.get<{ status: string; result: VsphereResult | null; error: string | null }>('/vsphere/discover/status').then((r) => r.data),
}
