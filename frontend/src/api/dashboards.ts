import apiClient from './client'

export type FilterOperator = 'is' | 'is_not' | 'contains' | 'not_contains' | 'starts_with' | 'ends_with' | 'is_empty' | 'is_not_empty' | 'gt' | 'gte' | 'lt' | 'lte' | 'in'

export interface DeviceFilterRule {
  field: string
  operator: FilterOperator
  value?: string | number | boolean | Array<string | number>
}

export interface SavedDeviceQuery {
  id: number
  name: string
  description?: string | null
  filters: DeviceFilterRule[]
  created_at: string
  updated_at: string
}

export interface CustomDashboard extends SavedDeviceQuery { columns: string[] }

export interface DashboardDevice {
  id: number
  name: string
  ip_address?: string | null
  mac_address: string
  device_class: string
  vendor?: string | null
  location?: string | null
  responsible?: string | null
  segment_id?: number | null
  is_online: boolean
  is_registered: boolean
  is_archived: boolean
  last_seen?: string | null
  values: Record<string, unknown>
}

export interface DashboardPreview {
  total: number
  online: number
  offline: number
  registered: number
  devices: DashboardDevice[]
  columns: string[]
}

export const dashboardsApi = {
  list: () => apiClient.get<CustomDashboard[]>('/dashboards').then(r => r.data),
  get: (id: number) => apiClient.get<CustomDashboard>(`/dashboards/${id}`).then(r => r.data),
  create: (data: Pick<CustomDashboard, 'name' | 'description' | 'filters' | 'columns'>) => apiClient.post<CustomDashboard>('/dashboards', data).then(r => r.data),
  update: (id: number, data: Partial<Pick<CustomDashboard, 'name' | 'description' | 'filters' | 'columns'>>) => apiClient.put<CustomDashboard>(`/dashboards/${id}`, data).then(r => r.data),
  remove: (id: number) => apiClient.delete(`/dashboards/${id}`),
  preview: (filters: DeviceFilterRule[], limit = 1000, columns: string[] = []) => apiClient.post<DashboardPreview>('/dashboards/preview', filters, { params: { limit, columns: columns.join(',') } }).then(r => r.data),
  previewSaved: (id: number, limit = 1000) => apiClient.get<DashboardPreview>(`/dashboards/${id}/preview`, { params: { limit } }).then(r => r.data),
  listQueries: () => apiClient.get<SavedDeviceQuery[]>('/dashboards/queries').then(r => r.data),
  createQuery: (data: Pick<SavedDeviceQuery, 'name' | 'description' | 'filters'>) => apiClient.post<SavedDeviceQuery>('/dashboards/queries', data).then(r => r.data),
  removeQuery: (id: number) => apiClient.delete(`/dashboards/queries/${id}`),
}
