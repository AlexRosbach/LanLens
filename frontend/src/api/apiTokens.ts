import apiClient from './client'

export type ApiTokenScope = 'inventory:read' | 'scans:trigger'
export interface ApiToken {
  id: number
  name: string
  token_prefix: string
  scopes: ApiTokenScope[]
  created_at: string
  expires_at: string | null
  last_used_at: string | null
  revoked_at: string | null
}
export interface ApiTokenInventory {
  enabled: boolean
  legacy_configured: boolean
  legacy_read_only: boolean
  tokens: ApiToken[]
}

export const apiTokensApi = {
  list: () => apiClient.get<ApiTokenInventory>('/api-tokens').then(response => response.data),
  create: (data: { name: string; scopes: ApiTokenScope[]; expires_in_days: number | null }) =>
    apiClient.post<ApiToken & { token: string }>('/api-tokens', data).then(response => response.data),
  revoke: (id: number) => apiClient.delete<ApiToken>(`/api-tokens/${id}`).then(response => response.data),
}
