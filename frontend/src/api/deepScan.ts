import apiClient from './client'

export type ScanProfile =
  | 'hardware_only'
  | 'os_services'
  | 'linux_container_host'
  | 'windows_audit'
  | 'hypervisor_inventory'
  | 'full'

export type DeepScanStatus = 'running' | 'done' | 'error' | 'skipped'

export interface DeepScanConfig {
  device_id: number
  enabled: boolean
  credential_id: number | null
  scan_profile: ScanProfile
  auto_scan_enabled: boolean
  interval_minutes: number
  last_scan_at: string | null
}

export interface DeepScanConfigUpdate {
  enabled?: boolean
  credential_id?: number | null
  scan_profile?: ScanProfile
  auto_scan_enabled?: boolean
  interval_minutes?: number
}

export interface DeepScanRun {
  id: number
  device_id: number
  credential_id: number | null
  profile: ScanProfile | 'windows_agent' | 'linux_agent'
  status: DeepScanStatus
  started_at: string
  finished_at: string | null
  summary: Record<string, unknown> | null
  error_message: string | null
  triggered_by: 'manual' | 'scheduled' | 'agent'
}

export interface DeepScanFinding {
  id: number
  device_id: number
  run_id: number
  finding_type: string
  key: string
  value: unknown
  source: string | null
  collection_source?: string | null
  observed_at: string
}

export interface DeviceHostRelationship {
  id: number
  child_device_id: number
  host_device_id: number
  relationship_type: string
  match_source: string | null
  vm_identifier: string | null
  observed_at: string
  last_confirmed_at: string
}

export interface AgentUpdateState {
  capable: boolean
  installed_version: string | null
  installed_build: string | null
  installed_release_id: string | null
  available_version: string | null
  available_build: string | null
  available_release_id: string | null
  available: boolean
  request_id: string | null
  target_version: string | null
  target_build: string | null
  status: 'queued' | 'downloading' | 'installing' | 'succeeded' | 'failed' | 'rolled_back' | null
  error_code: string | null
  requested_at: string | null
  updated_at: string | null
}

export interface AgentStatus {
  device_id: number
  agent_id: string
  platform: string | null
  revoked: boolean
  last_seen_at: string | null
  last_sequence: number
  report_interval_minutes: number
  schedule_mode: 'interval' | 'weekly'
  schedule_days: number[]
  schedule_time: string | null
  schedule_owner?: 'server' | 'local' | null
  effective_report_interval_minutes?: number | null
  effective_schedule_mode?: 'interval' | 'weekly' | null
  effective_schedule_days?: number[]
  effective_schedule_time?: string | null
  schedule_timezone?: string | null
  update?: AgentUpdateState
  last_run_id: number | null
  summary: { software_count?: number; finding_count?: number } | null
}

export const deepScanApi = {
  revokeAgent: (deviceId: number, agentId: string) => apiClient.post<Pick<AgentStatus, 'device_id' | 'agent_id' | 'revoked'>>(`/devices/${deviceId}/deep-scan/agent-revoke`, { agent_id: agentId }),
  requestAgentUpdate: (deviceId: number) => apiClient.post<AgentUpdateState>(`/devices/${deviceId}/deep-scan/agent-update`),
  getAgentStatus: (deviceId: number) => apiClient.get<AgentStatus | null>(`/devices/${deviceId}/deep-scan/agent-status`),
  updateAgentReportInterval: (deviceId: number, data: { report_interval_minutes: number, schedule_mode: 'interval' | 'weekly', schedule_days: number[], schedule_time: string | null }) =>
    apiClient.put<{ report_interval_minutes: number, schedule_mode: 'interval' | 'weekly', schedule_days: number[], schedule_time: string | null }>(`/devices/${deviceId}/deep-scan/agent-report-interval`, data),
  getConfig: (deviceId: number) =>
    apiClient.get<DeepScanConfig>(`/devices/${deviceId}/deep-scan/config`),

  updateConfig: (deviceId: number, data: DeepScanConfigUpdate) =>
    apiClient.put<DeepScanConfig>(`/devices/${deviceId}/deep-scan/config`, data),

  triggerScan: (deviceId: number) =>
    apiClient.post<{ message: string }>(`/devices/${deviceId}/deep-scan/run`),

  listRuns: (deviceId: number, limit = 10) =>
    apiClient.get<DeepScanRun[]>(`/devices/${deviceId}/deep-scan/runs`, { params: { limit } }),

  getRun: (deviceId: number, runId: number) =>
    apiClient.get<DeepScanRun>(`/devices/${deviceId}/deep-scan/runs/${runId}`),

  getFindings: (deviceId: number, findingType?: string) =>
    apiClient.get<DeepScanFinding[]>(`/devices/${deviceId}/deep-scan/findings`, {
      params: findingType ? { finding_type: findingType } : {},
    }),

  getRelationships: (deviceId: number) =>
    apiClient.get<DeviceHostRelationship[]>(`/devices/${deviceId}/deep-scan/relationships`),

  createRelationship: (guestDeviceId: number, hostDeviceId: number, vmIdentifier?: string) =>
    apiClient.post<DeviceHostRelationship>(`/devices/${guestDeviceId}/deep-scan/relationships`, {
      host_device_id: hostDeviceId,
      vm_identifier: vmIdentifier ?? null,
    }),

  deleteRelationship: (deviceId: number, relId: number) =>
    apiClient.delete(`/devices/${deviceId}/deep-scan/relationships/${relId}`),
}
