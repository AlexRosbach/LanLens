import apiClient from './client'

export type IdoitSyncCondition = 'manual' | 'known_sysid' | 'agent_installed'

export interface IdoitSyncPolicy {
  idoit_sync_scope: 'all' | 'manual' | 'known_sysid' | 'custom'
  idoit_sync_conditions?: IdoitSyncCondition[]
  idoit_sync_match?: 'all' | 'any'
}

export interface IdoitConfig extends IdoitSyncPolicy {
  idoit_enabled: boolean
  idoit_base_url: string
  idoit_jsonrpc_path: string
  idoit_portal_url: string
  idoit_api_key_configured: boolean
  idoit_basic_username: string
  idoit_basic_password_configured: boolean
  idoit_timeout_seconds: number
  idoit_verify_tls: boolean
  idoit_default_object_type: string
  idoit_auto_sync_enabled: boolean
  idoit_create_policy: 'match_only' | 'create_missing'
  idoit_overwrite_existing: boolean
  idoit_sync_interval_minutes: number
  idoit_offline_retire_days: number
  idoit_sync_status_field: string
  idoit_patch_logbook_enabled?: boolean
  idoit_mapping_json: string
  idoit_mapping_raw: string
  idoit_mapping_parsed?: Record<string, unknown>
  idoit_mapping_parse_error?: string | null
  mapping_errors: string[]
  scheduler?: {
    running: boolean
    next_run_at?: string | null
  }
}

export interface IdoitConfigUpdate extends IdoitSyncPolicy {
  idoit_enabled: boolean
  idoit_base_url: string
  idoit_jsonrpc_path: string
  idoit_portal_url: string
  idoit_api_key?: string
  idoit_basic_username?: string
  idoit_basic_password?: string
  idoit_timeout_seconds: number
  idoit_verify_tls: boolean
  idoit_default_object_type: string
  idoit_auto_sync_enabled: boolean
  idoit_create_policy: 'match_only' | 'create_missing'
  idoit_overwrite_existing: boolean
  idoit_sync_interval_minutes: number
  idoit_offline_retire_days: number
  idoit_sync_status_field: string
  idoit_patch_logbook_enabled?: boolean
  idoit_mapping_json: string
}

export interface IdoitTestResult {
  ok?: boolean
  version?: string
  message?: string
  [key: string]: unknown
}

export interface IdoitBulkSyncResult {
  total: number
  success: number
  failure: number
  skipped: number
  warnings?: number
  results: IdoitDeviceSyncResult[]
}

export interface IdoitDeviceSyncResult {
  device_id?: number
  status: string
  action?: string
  upstream_write_performed?: boolean
  skipped?: boolean
  skip_reason?: string
  warnings?: string[]
  errors?: string[]
  error?: {message?: string; stage?: string}
}

export interface IdoitEnableSyncAllResult {
  total: number
  updated: number
}

export interface IdoitSyncLogEntry {
  id: number
  device_id?: number | null
  device_name?: string | null
  mode: string
  result: string
  idoit_object_id?: string | null
  message?: string | null
  details?: Record<string, unknown>
  created_at: string
}

export interface IdoitSysidLookupResult {
  ok: boolean
  sysid: string
  object_id?: string | null
  object_url?: string | null
  message?: string
  debug?: Record<string, unknown>
  object?: Record<string, unknown>
  object_read_error?: Record<string, unknown>
}

export interface IdoitExportRow {
  include: boolean
  device_id?: number | null
  object_type: string
  title: string
  ip_address: string
  mac_address: string
  hostname: string
  manufacturer: string
  model: string
  serial: string
  os_info: string
  inventory_no: string
  cmdb_id: string
  location: string
  responsible: string
  notes: string
  snmp_switch: string
  snmp_port: string
  mdns_discovery: string
  upnp_discovery: string
  passive_discovery: string
  tls_certificates: string
  identity_confidence: string
  lanlens_id: string
}

export interface IdoitExportPreview {
  rows: IdoitExportRow[]
  total: number
  registered_only: boolean
  include_offline: boolean
}

type SyncProgress = { current: number; total: number; success: number; failure: number; skipped: number; warnings?: number }
type SyncJob<T> = {job_id: string; status: 'queued' | 'running' | 'completed' | 'partial' | 'failed'; result: T | null; error?: {message?: string}; progress?: SyncProgress}

async function waitForSync<T>(jobId: string, onProgress?: (progress: SyncProgress) => void): Promise<T> {
  for (;;) {
    const {data} = await apiClient.get<SyncJob<T>>('/idoit/sync-jobs/' + jobId)
    if (data.progress) onProgress?.(data.progress)
    if ((data.status === 'completed' || data.status === 'partial') && data.result) return data.result
    if (data.status === 'failed') throw {response: {data: {detail: data.error ?? {message: 'i-doit sync failed'}}}}
    await new Promise(resolve => window.setTimeout(resolve, 2000))
  }
}

export interface CertificateCopies {
  object_id: number
  device_id: number
  device_name: string
  common_name: string
  expire_date: string
  keep_entry_id: number
  copy_entry_ids: number[]
}

export interface CertificateCleanupResult {
  total: number
  failure: number
  skipped: number
  results: CertificateCopies[]
  copies: number
  unclear: number
  archived: number
  changed: number
  errors: { object_id: number; device_id: number; device_name: string; message?: string }[]
}

export type CleanupProgress = Pick<SyncProgress, 'current' | 'total'>

export const idoitApi = {
  getConfig: () => apiClient.get<IdoitConfig>('/idoit/config').then((r) => r.data),

  updateConfig: (data: IdoitConfigUpdate) =>
    apiClient.put<IdoitConfig>('/idoit/config', data).then((r) => r.data),

  testConnection: (data?: Partial<IdoitConfigUpdate>) => apiClient.post<IdoitTestResult>('/idoit/test-connection', data ?? {}).then((r) => r.data),

  testApplication: (title: string) => apiClient.get<Record<string, unknown>>('/idoit/test-application', { params: { title } }).then((r) => r.data),

  testMapping: () => apiClient.post<IdoitTestResult>('/idoit/test-mapping').then((r) => r.data),

  syncDevice: (id: number) => apiClient.post<{job_id: string}>(`/idoit/devices/${id}/sync`).then(r => waitForSync<IdoitDeviceSyncResult>(r.data.job_id)),

  testDeviceSysid: (id: number, sysid?: string) =>
    apiClient.post<IdoitSysidLookupResult>(`/idoit/devices/${id}/test-sysid`, sysid ? { sysid } : {}).then((r) => r.data),

  syncAll: (onProgress?: (progress: SyncProgress) => void) => apiClient.post<{job_id: string}>('/idoit/sync-all').then(r => waitForSync<IdoitBulkSyncResult>(r.data.job_id, onProgress)),

  searchCertificateCopies: (onProgress?: (progress: CleanupProgress) => void) =>
    apiClient.post<{job_id: string}>('/idoit/certificate-copies/search').then(r => waitForSync<CertificateCleanupResult>(r.data.job_id, onProgress)),

  archiveCertificateCopies: (objects: { object_id: number; entry_ids: number[] }[], onProgress?: (progress: CleanupProgress) => void) =>
    apiClient.post<{job_id: string}>('/idoit/certificate-copies/archive', { objects }).then(r => waitForSync<CertificateCleanupResult>(r.data.job_id, onProgress)),

  enableSyncAll: () => apiClient.post<IdoitEnableSyncAllResult>('/idoit/devices/enable-sync-all').then((r) => r.data),

  getLogs: (limit = 50) => apiClient.get<IdoitSyncLogEntry[]>('/idoit/logs', { params: { limit } }).then((r) => r.data),

  previewExport: (params?: { registered_only?: boolean; include_offline?: boolean; limit?: number }) =>
    apiClient.get<IdoitExportPreview>('/idoit/export/preview', { params }).then((r) => r.data),

  exportCsv: (rows: IdoitExportRow[]) =>
    apiClient.post('/idoit/export/csv', { rows }, { responseType: 'blob' }).then((r) => r.data as Blob),
}
