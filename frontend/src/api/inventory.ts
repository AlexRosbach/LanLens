import apiClient from './client'
import { withBasePath } from '../utils/basePath'

export interface TopologyNode {
  id: number
  label: string
  ip_address: string | null
  device_class: string
  is_online: boolean
  segment_id: number | null
  segment_name: string | null
  service_count: number
  snmp_switch?: string | null
  snmp_interface?: string | null
  snmp_vlan?: string | null
}

export interface TopologyEdge {
  source: number
  target: number
  relationship_type: string
  label?: string | null
  metadata?: Record<string, unknown> | null
}

export interface TopologyResponse {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
}

export interface IgnoreRule {
  id: number
  name: string
  rule_type: string
  pattern: string
  enabled: boolean
  mute_notifications: boolean
  ignore_discovery: boolean
  note?: string | null
  created_at: string
  updated_at?: string | null
}

export interface ChangeEvent {
  id: number
  device_id: number
  event_type: string
  field_name?: string | null
  old_value?: string | null
  new_value?: string | null
  source: string
  message?: string | null
  created_at: string
}

export interface NetworkChangeEvent extends ChangeEvent {
  device_label: string
  device_ip?: string | null
  device_mac?: string | null
  device_class?: string | null
}

export interface MergePreview {
  source_device_id: number
  target_device_id: number
  source_label: string
  target_label: string
  conflicts: Record<string, { source?: string | null; target?: string | null }>
  move_counts: Record<string, number>
  write_performed: boolean
}

export interface ApplicationInstallation {
  device_id: number
  device_name: string
  ip_address: string | null
  version: string
  architecture: string
  observed_at: string | null
  source: string | null
  catalog_status?: ApplicationCatalogState
  catalog_object_id?: string | null
  catalog_checked_at?: string | null
  sync_status?: ApplicationSyncState
  sync_counts?: ApplicationSyncCounts
}
export type ApplicationCatalogState = 'present' | 'missing' | 'ambiguous' | 'unknown'
export type ApplicationSyncState = 'synced' | 'partial' | 'not_synced' | 'error' | 'unknown'
export type ApplicationCatalogCounts = Record<ApplicationCatalogState, number>
export type ApplicationSyncCounts = Record<Exclude<ApplicationSyncState, 'partial'>, number>
export interface ApplicationProduct {
  id: string
  name: string
  publisher: string
  versions: string[]
  device_count: number
  installation_count: number
  catalog_status?: ApplicationCatalogState
  catalog_counts?: ApplicationCatalogCounts
  catalog_object_id?: string | null
  catalog_checked_at?: string | null
  sync_status?: ApplicationSyncState
  sync_counts?: ApplicationSyncCounts
}
export interface ApplicationFilters {
  search: string
  device: string
  application: string
  publisher: string
  version: string
  architecture: string
  device_class: string
  source: string
  catalog_status: ApplicationCatalogState | ''
  sync_status: ApplicationSyncState | ''
}
export interface ApplicationDevice {
  id: number
  name: string
  ip_address: string | null
  device_class: string | null
  product_count: number
  installation_count: number
  catalog_counts?: ApplicationCatalogCounts
  sync_status?: ApplicationSyncState
  sync_counts?: ApplicationSyncCounts
}
export interface ApplicationInventory {
  devices: ApplicationDevice[]
  installation_count: number
  products: ApplicationProduct[]
  installations: ApplicationInstallation[]
  total: number
  device_count: number
  product_count: number
  idoit_configured?: boolean
  catalog_refreshed_at?: string | null
}
export interface PatchFilters {
  search: string
  device: string
  patch: string
  version: string
  device_class: string
  source: string
  category: string
  result: string
  platform: string
  days: string
}
export interface PatchProduct {
  id: string
  name: string
  kb: string
  platform: 'windows' | 'linux'
  category: string
  versions: string[]
  device_count: number
  installation_count: number
  failed_count: number
  succeeded_device_count: number
  last_installed_at: string
}
export interface PatchDevice {
  id: number
  name: string
  ip_address: string | null
  device_class: string | null
  patch_count: number
  installation_count: number
  failed_count: number
  segment_name: string | null
  /** Patches that failed and were never installed afterwards. */
  unresolved_count: number
  last_installed_at: string
  reboot_required: boolean | null
}
export interface PatchInstallation {
  device_id: number
  device_name: string
  ip_address: string | null
  source: string | null
  patch_id: string
  patch_name: string
  kb: string
  platform: 'windows' | 'linux'
  version: string
  previous_version: string
  installed_at: string
  category: string
  result: string
  operation: string
}
export interface PatchInventory {
  patches: PatchProduct[]
  devices: PatchDevice[]
  installations: PatchInstallation[]
  total: number
  patch_count: number
  device_count: number
  installation_count: number
  omitted_packages: number
  /** The whole fleet in the chosen period, independent of the other filters. */
  summary?: { devices: number; patched: number; failed: number; reboot_required: number }
}
export interface ApplicationCatalogRefresh {
  job_id: string
  status: 'queued' | 'running' | 'completed' | 'partial' | 'failed'
  checked: number
  counts: ApplicationCatalogCounts
  checked_at: string | null
}

async function pollCatalogRefresh(signal?: AbortSignal): Promise<ApplicationCatalogRefresh> {
  let result = (await apiClient.post<ApplicationCatalogRefresh>('/inventory/applications/refresh-catalog', undefined, { signal })).data
  while (result.status === 'queued' || result.status === 'running') {
    await new Promise<void>((resolve, reject) => {
      const onAbort = () => { window.clearTimeout(timer); reject(new DOMException('Aborted', 'AbortError')) }
      const timer = window.setTimeout(() => { signal?.removeEventListener('abort', onAbort); resolve() }, 1000)
      if (signal?.aborted) onAbort()
      else signal?.addEventListener('abort', onAbort, { once: true })
    })
    result = (await apiClient.get<ApplicationCatalogRefresh>(`/inventory/applications/catalog-refresh/${encodeURIComponent(result.job_id)}`, { signal })).data
  }
  return result
}
export const inventoryApi = {
  applications: (params: Partial<ApplicationFilters> & { offset?: number; limit?: number; application_id?: string; group_by?: 'application' | 'device'; selected_device_id?: number; sort?: string; direction?: 'asc' | 'desc' }) =>
    apiClient.get<ApplicationInventory>('/inventory/applications', { params }).then((r) => r.data),
  refreshApplicationCatalog: pollCatalogRefresh,
  patches: ({ days, ...params }: Partial<PatchFilters> & { offset?: number; limit?: number; patch_id?: string; group_by?: 'patch' | 'device'; selected_device_id?: number; sort?: string; direction?: 'asc' | 'desc' }) =>
    apiClient.get<PatchInventory>('/inventory/patches', { params: { ...params, days: days || undefined } }).then((r) => r.data),
  topology: () => apiClient.get<TopologyResponse>('/inventory/topology').then((r) => r.data),
  changes: (params?: {
    event_type?: string
    change_category?: 'inventory'
    device_id?: number
    source?: string
    since_hours?: number
    search?: string
    limit?: number
  }) => apiClient.get<NetworkChangeEvent[]>('/inventory/changes', { params }).then((r) => r.data),
  changesAuditExportUrl: (params?: {
    format?: 'csv' | 'json'
    event_type?: string
    change_category?: 'inventory'
    device_id?: number
    source?: string
    since_hours?: number
    search?: string
    limit?: number
  }) => {
    const query = new URLSearchParams()
    query.set('format', params?.format ?? 'csv')
    Object.entries(params ?? {}).forEach(([key, value]) => {
      if (key === 'format' || value === undefined || value === null || value === '') return
      query.set(key, String(value))
    })
    return withBasePath(`/api/inventory/changes/export?${query.toString()}`)
  },
  reportUrl: (format: 'markdown' | 'csv' | 'json' = 'markdown') => withBasePath(`/api/inventory/report?format=${format}`),
  selectiveBackupUrl: () => withBasePath('/api/backups/selective'),
  ignoreRules: () => apiClient.get<IgnoreRule[]>('/ignore-rules').then((r) => r.data),
  createIgnoreRule: (data: Omit<IgnoreRule, 'id' | 'created_at' | 'updated_at'>) =>
    apiClient.post<IgnoreRule>('/ignore-rules', data).then((r) => r.data),
  updateIgnoreRule: (id: number, data: Partial<IgnoreRule>) =>
    apiClient.put<IgnoreRule>(`/ignore-rules/${id}`, data).then((r) => r.data),
  deleteIgnoreRule: (id: number) => apiClient.delete(`/ignore-rules/${id}`).then((r) => r.data),
  previewMerge: (source_device_id: number, target_device_id: number, field_strategy = 'keep_target') =>
    apiClient.post<MergePreview>('/devices/merge/preview', { source_device_id, target_device_id, field_strategy }).then((r) => r.data),
  mergeDevices: (source_device_id: number, target_device_id: number, field_strategy = 'keep_target') =>
    apiClient.post<MergePreview>('/devices/merge', { source_device_id, target_device_id, field_strategy }).then((r) => r.data),
  importPreview: (payload: unknown) => apiClient.post('/backups/selective/import-preview', payload).then((r) => r.data),
}
