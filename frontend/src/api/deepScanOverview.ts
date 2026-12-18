import apiClient from './client'

/** Outcome of the latest scan per device. */
export interface ScanResults {
  succeeded: number
  failed: number
  last_run_at: string | null
  last_error: string | null
}

export interface DeepScanOverview {
  agents: {
    total: number
    window_hours: number
    reported: number
    failed: number
    outdated: number
    manual_updates: number
    failed_updates: number
    available: Record<'windows' | 'linux', { version: string; build: string }>
    platforms: Record<'windows' | 'linux', { agents: number; reported: number; failed: number; last_report_at: string | null }>
  }
  rules: (ScanResults & { rule_id: number; devices: number })[]
  credentials: (ScanResults & { credential_id: number; rules: number; devices: number })[]
  agentless: ScanResults & { devices: number }
  device_classes: Record<string, number>
  vmware: null | {
    configured: boolean
    vms: number
    ambiguous: number
    last_discovery_at: string | null
    next_scan_at: string | null
    last_attempt_at: string | null
    incomplete: boolean
  }
}

export const deepScanOverviewApi = {
  get: () => apiClient.get<DeepScanOverview>('/deep-scan/overview').then((r) => r.data),
}
