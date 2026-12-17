import apiClient from './client'

export interface EnrollmentToken {
  id: number
  name: string
  expires_at: string | null
  reusable: boolean
  usage_count: number
  revoked_at: string | null
  created_at: string
  last_used_at: string | null
}

export interface CreatedEnrollmentToken extends EnrollmentToken { token: string }

export const agentsApi = {
  listTokens: () => apiClient.get<EnrollmentToken[]>('/agents/enrollment-tokens'),
  createToken: (data: { name: string; expires_in_minutes: number | null; reusable: boolean }) =>
    apiClient.post<CreatedEnrollmentToken>('/agents/enrollment-tokens', data),
  revokeToken: (id: number) => apiClient.post<EnrollmentToken>(`/agents/enrollment-tokens/${id}/revoke`),
  deleteRevokedToken: (id: number) => apiClient.delete(`/agents/enrollment-tokens/${id}`),
}

export interface AgentReportingSettings {
  enabled: boolean
  max_overall: number
  max_per_location: number
  start_delay_seconds: number
  lease_minutes: number
  max_retry_minutes: number
  max_parallel_updates: number
}

export interface AgentLocation {
  segment_id: number | null
  name: string | null
  own_limit: number | null
  agents: number
  running: number
  waiting: number
  reports_per_second: number
}

export type AgentReportState = 'idle' | 'running' | 'waiting' | 'failed'

export interface AgentOverviewItem {
  device_id: number
  name: string | null
  platform: string | null
  segment_name: string | null
  state: AgentReportState
  position: number | null
  expected_seconds?: number | null
  last_report_at: string | null
  last_report_seconds: number | null
  slot_capable: boolean
  version: string | null
  build: string | null
  outdated: boolean
  update_capable: boolean
  update_status: string | null
  update_error: string | null
  update_target: string | null
  update_updated_at: string | null
}

export interface AgentOverview {
  agents: number
  expected_end_seconds?: number | null
  average_report_seconds: number
  average_measured: boolean
  counts: { running: number; waiting: number; failed: number; not_capable: number }
  updates: Record<'outdated' | 'manual' | 'queued' | 'downloading' | 'installing' | 'succeeded' | 'failed' | 'rolled_back', number>
  locations: AgentLocation[]
  items: AgentOverviewItem[]
  item_total: number
}

export interface AgentRolloutResult { queued: number; current: number; active: number; manual: number; failed_before: number }

export const agentFleetApi = {
  getSettings: () => apiClient.get<AgentReportingSettings>('/settings/agent-reporting').then((r) => r.data),
  saveSettings: (data: AgentReportingSettings) =>
    apiClient.put<AgentReportingSettings>('/settings/agent-reporting', data).then((r) => r.data),
  overview: (view: string) => apiClient.get<AgentOverview>('/agents/overview', { params: { view } }).then((r) => r.data),
  startUpdates: (data: { limit: number | null; retry_failed: boolean }) =>
    apiClient.post<AgentRolloutResult>('/agents/updates', data).then((r) => r.data),
  cancelUpdates: () => apiClient.post<{ cancelled: number }>('/agents/updates/cancel').then((r) => r.data),
}
