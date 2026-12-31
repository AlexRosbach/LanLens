import apiClient from './client'
import type { SortState } from '../components/ui/sorting'

interface PageQuery { offset?: number; limit?: number; sort?: string; direction?: SortState['direction'] }
const clean = (params: object) => Object.fromEntries(Object.entries(params).filter(([, value]) => value !== '' && value !== undefined && value !== null && value !== false))

// ── Certificates and cryptographic inventory ──────────────────────────────────

export type CertificateStatus = 'expired' | 'critical' | 'expiring' | 'valid' | 'not_yet_valid'

/** Metadata as LanLens stores it; also part of a device's scan findings. */
export interface CertificateFacts {
  sha256: string
  thumbprint: string
  common_name: string
  subject: string
  issuer: string
  serial: string
  not_before: string
  not_after: string
  sans: string[]
  purposes: string[]
  is_ca: boolean
  self_signed: boolean
  key_algorithm: string
  key_size: number | null
  curve: string | null
  signature_algorithm: string
  stores: string[]
  friendly_name: string | null
  has_private_key: boolean | null
  retained_at?: string
  unavailable_endpoints?: string[]
}
export interface CertificateRow extends CertificateFacts {
  id: string
  status: CertificateStatus
  days_left: number | null
  device_id: number
  device_name: string
  ip_address: string | null
  segment_name: string | null
  sources: ('device' | 'endpoint')[]
  endpoints: string[]
}
export interface CertificateList { items: CertificateRow[]; total: number; devices: number; summary: Record<CertificateStatus | 'total', number> }
export interface CertificateConfig { endpoint_scan_enabled: boolean; expiry_notifications_enabled: boolean; idoit_sync_enabled: boolean; last_endpoint_scan_at: string | null }
export interface EndpointJob { status: 'idle' | 'running' | 'completed' | 'failed'; result: { checked: number; found: number; unavailable: number } | null; error: string | null }
export type AssetKind = 'key' | 'signature' | 'protocol' | 'cipher' | 'library'
export interface CryptoAsset {
  kind: AssetKind
  name: string
  issues: ('weak_signature' | 'weak_key' | 'old_protocol' | 'weak_cipher')[]
  quantum_safe: boolean | null
  device_count: number
  occurrences: number
  devices: { id: number; name: string }[]
}
export interface CryptoInventory {
  items: CryptoAsset[]
  total: number
  summary: Record<'assets' | 'devices' | 'complete' | 'not_scanned' | 'weak' | 'weak_devices' | 'quantum_vulnerable' | 'quantum_vulnerable_devices', number>
}
export interface CoverageRow { id: number; name: string; ip_address: string | null; device_class: string | null; missing: ('certificates' | 'endpoints' | 'software')[] }

export const certificatesApi = {
  list: (params: PageQuery & { search?: string; status?: string; source?: string; include_ca?: boolean }) =>
    apiClient.get<CertificateList>('/certificates', { params: { ...clean(params), include_ca: params.include_ca } }).then((r) => r.data),
  config: () => apiClient.get<CertificateConfig>('/certificates/config').then((r) => r.data),
  save: (config: Partial<CertificateConfig>) => apiClient.put<CertificateConfig>('/certificates/config', config).then((r) => r.data),
  scan: () => apiClient.post<EndpointJob>('/certificates/scan-endpoints').then((r) => r.data),
  scanStatus: () => apiClient.get<EndpointJob>('/certificates/scan-endpoints/status').then((r) => r.data),
  crypto: (params: PageQuery & { search?: string; kind?: string; only_issues?: boolean }) => apiClient.get<CryptoInventory>('/certificates/cbom', { params: clean(params) }).then((r) => r.data),
  coverage: (params: PageQuery & { search?: string }) => apiClient.get<{ items: CoverageRow[]; total: number }>('/certificates/cbom/coverage', { params: clean(params) }).then((r) => r.data),
  cbom: () => apiClient.get<Blob>('/certificates/cbom/export', { responseType: 'blob' }).then((r) => r.data),
}

// ── Device type estimates ─────────────────────────────────────────────────────

export type EstimateState = 'pending' | 'unknown' | 'documented' | 'accepted' | 'rejected' | 'applied'
export interface DeviceTypeEstimate {
  predicted_class: string
  confidence: number
  review_status: EstimateState
  alternatives: { device_class: string; probability: number }[]
  evidence: { code: string; value: string; text: string; supports: boolean }[]
  provider: string
  model_version: string
  evaluated_at: string
  reviewed_by: string | null
}
export interface EstimateRow extends DeviceTypeEstimate { device_id: number; name: string; ip_address: string | null; vendor: string | null; device_class: string }
export interface EstimateConfig {
  high_threshold: number
  medium_threshold: number
  auto_apply: boolean
  quality: { examples: number; undecided: number; accuracy: number | null; accuracy_decided: number | null; calibration_error: number | null; reviews: Record<string, number> }
}
export const deviceTypesApi = {
  list: (params: PageQuery & { status?: string; search?: string }) =>
    apiClient.get<{ items: EstimateRow[]; total: number; counts: Record<string, number> }>('/device-types', { params: { ...clean(params), status: params.status ?? '' } }).then((r) => r.data),
  config: () => apiClient.get<EstimateConfig>('/device-types/config').then((r) => r.data),
  save: (config: Pick<EstimateConfig, 'high_threshold' | 'medium_threshold' | 'auto_apply'>) => apiClient.put<EstimateConfig>('/device-types/config', config).then((r) => r.data),
  recalculate: (device_ids?: number[]) => apiClient.post<{ evaluated: number; pending: number; applied: number }>('/device-types/recalculate', { device_ids }).then((r) => r.data),
  review: (device_ids: number[], decision: 'accept' | 'reject' | 'clear', device_class?: string) =>
    apiClient.post<{ changed: number }>('/device-types/review', { device_ids, decision, device_class }).then((r) => r.data),
}

// ── Traffic ───────────────────────────────────────────────────────────────────

export interface TrafficHost { address: string | null; name: string; device_id: number | null; device_class: string | null; segment_name: string | null; internet: boolean }
export interface TrafficRelation {
  id: number
  client: TrafficHost
  server: TrafficHost
  protocol: string
  port: number
  service: string
  bytes: number
  flows: number
  first_seen: string
  last_seen: string
  is_new: boolean
}
export interface TrafficFilters { hours: number; search?: string; scope?: string; only_new?: boolean; device_id?: number }
export interface TrafficList { items: TrafficRelation[]; total: number; summary: { relations: number; hosts: number; bytes: number; new: number } }
export interface TrafficNode extends TrafficHost { id: string; bytes: number; serves: string[] }
export interface TrafficEdge { source: string; target: string; bytes: number; services: string[]; is_new: boolean }
export interface TrafficMap { nodes: TrafficNode[]; edges: TrafficEdge[]; omitted: number }
export interface TrafficConfig { enabled: boolean; netflow_port: number; sflow_port: number; retention_days: number; keep_external: boolean; notify_new_relations: boolean; error?: string | null }
export interface ExporterInput { address: string; name: string | null; enabled: boolean; sampling_rate: number | null }
export interface TrafficExporter extends ExporterInput { id: number; protocol: string | null; last_seen_at: string | null; packets: number; flows: number; errors: number }
export interface TrafficStatus {
  running: boolean
  enabled: boolean
  ports: number[]
  error: string | null
  overflow: number
  missing_templates: number
  rejected: { address: string; packets: number }[]
  exporters: TrafficExporter[]
}
export const trafficApi = {
  relations: (params: TrafficFilters & PageQuery) => apiClient.get<TrafficList>('/traffic/relations', { params: clean(params) }).then((r) => r.data),
  map: (params: TrafficFilters) => apiClient.get<TrafficMap>('/traffic/map', { params: clean(params) }).then((r) => r.data),
  timeline: (params: TrafficFilters) => apiClient.get<{ points: { time: string; bytes: number; flows: number }[] }>('/traffic/timeline', { params: clean(params) }).then((r) => r.data.points),
  status: () => apiClient.get<TrafficStatus>('/traffic/status').then((r) => r.data),
  config: () => apiClient.get<TrafficConfig>('/traffic/config').then((r) => r.data),
  save: (config: TrafficConfig) => apiClient.put<TrafficConfig>('/traffic/config', config).then((r) => r.data),
  saveExporter: (data: ExporterInput, id?: number) => (id ? apiClient.put(`/traffic/exporters/${id}`, data) : apiClient.post('/traffic/exporters', data)).then((r) => r.data),
  removeExporter: (id: number) => apiClient.delete(`/traffic/exporters/${id}`).then((r) => r.data),
}

// ── AI analysis ───────────────────────────────────────────────────────────────

export type AiProvider = 'ollama' | 'openai_compatible' | 'openai'
export type AiKind = 'anomalies' | 'topology' | 'incidents'
export interface AiConfig { provider: AiProvider; base_url: string; model: string; timeout_seconds: number; allow_external: boolean; pseudonymize: boolean; has_api_key: boolean }
export interface AiFinding { title: string; explanation: string; recommendation: string; severity: 'info' | 'low' | 'medium' | 'high'; confidence: number | null; evidence: string[] }
export interface AiAnalysisSummary { id: number; kind: AiKind; provider: AiProvider; model: string; status: 'running' | 'done' | 'error'; error: string | null; created_by: string | null; created_at: string; finding_count: number }
export interface AiAnalysis extends AiAnalysisSummary {
  result?: { summary: string; findings: AiFinding[]; dropped: number }
  evidence?: Record<string, { label: string; device_id: number | null; time?: string }>
  sent: { system: string; data: unknown }
}
export interface AiRequest { kind: AiKind; hours: number; language: string }
export const aiApi = {
  config: () => apiClient.get<AiConfig>('/ai-analysis/config').then((r) => r.data),
  save: (config: Omit<AiConfig, 'has_api_key'> & { api_key?: string }) => apiClient.put<AiConfig>('/ai-analysis/config', config).then((r) => r.data),
  test: () => apiClient.post<{ ok: boolean; external: boolean }>('/ai-analysis/config/test', undefined, { timeout: 0 }).then((r) => r.data),
  preview: (data: AiRequest) => apiClient.post<{ system: string; data: unknown; omitted: number; characters: number }>('/ai-analysis/preview', data).then((r) => r.data),
  start: (data: AiRequest) => apiClient.post<AiAnalysisSummary>('/ai-analysis', data).then((r) => r.data),
  list: () => apiClient.get<{ items: AiAnalysisSummary[]; total: number }>('/ai-analysis').then((r) => r.data),
  get: (id: number) => apiClient.get<AiAnalysis>(`/ai-analysis/${id}`).then((r) => r.data),
  remove: (id: number) => apiClient.delete(`/ai-analysis/${id}`).then((r) => r.data),
}
