import apiClient from './client'
import type { AuthSource, Role } from './auth'

export interface ManagedUser {
  id: number
  username: string
  display_name: string | null
  email: string | null
  role: Role
  is_active: boolean
  auth_source: AuthSource
  force_password_change: boolean
  created_at: string | null
  updated_at: string | null
  last_login: string | null
  deactivated_at: string | null
}

export interface ManagedUserCreate {
  username: string
  password: string
  role: Role
  display_name?: string
  email?: string
  force_password_change: boolean
}

export interface RoleMapping { group: string; role: Role }

export interface ProviderTestState {
  ok: boolean | null
  message: string | null
  tested_user: string | null
  mapped_role: string | null
  tested_at: string | null
  current: boolean
}

export interface LdapConfig {
  enabled: boolean
  server_url: string
  start_tls: boolean
  verify_tls: boolean
  ca_certificate: string
  bind_dn: string
  user_base_dn: string
  user_filter: string
  display_name_attribute: string
  email_attribute: string
  group_attribute: string
  nested_groups: boolean
  role_mappings: RoleMapping[]
  default_role: '' | Role
  timeout_seconds: number
}

export interface LdapConfigResponse extends LdapConfig {
  bind_password_configured: boolean
  active: boolean
  last_test: ProviderTestState
}

/** bind_password: undefined keeps the stored secret, '' clears it. */
export type LdapConfigUpdate = LdapConfig & { bind_password?: string }

export interface LdapTestResult {
  ok: boolean
  message: string | null
  steps: Array<{ step: string; ok: boolean; detail?: string }>
  tested_user: string | null
  mapped_role: string | null
  group_count: number | null
}

export interface EntraConfig {
  enabled: boolean
  tenant_id: string
  client_id: string
  redirect_uri: string
  role_mappings: RoleMapping[]
  default_role: '' | Role
}

export interface EntraTestDraft extends EntraConfig {
  draft_id: string
  client_secret_configured: boolean
  last_test: ProviderTestState
}

export interface EntraConfigResponse extends EntraConfig {
  draft?: EntraTestDraft | null
  client_secret_configured: boolean
  active: boolean
  callback_path: string
  last_test: ProviderTestState
}

export type EntraConfigUpdate = EntraConfig & { client_secret?: string; draft_id?: string }

export interface AuthAuditEvent {
  id: number
  created_at: string
  actor_username: string | null
  action: string
  target_type: string | null
  target: string | null
  details: Record<string, unknown> | null
  ip_address: string | null
}

export const usersApi = {
  list: () => apiClient.get<ManagedUser[]>('/users').then((r) => r.data),
  create: (data: ManagedUserCreate) => apiClient.post<ManagedUser>('/users', data).then((r) => r.data),
  update: (id: number, data: { role?: Role; display_name?: string; email?: string }) =>
    apiClient.patch<ManagedUser>(`/users/${id}`, data).then((r) => r.data),
  deactivate: (id: number) => apiClient.post<ManagedUser>(`/users/${id}/deactivate`).then((r) => r.data),
  reactivate: (id: number) => apiClient.post<ManagedUser>(`/users/${id}/reactivate`).then((r) => r.data),
  resetPassword: (id: number, newPassword: string, forcePasswordChange: boolean) =>
    apiClient.post(`/users/${id}/reset-password`, {
      new_password: newPassword,
      force_password_change: forcePasswordChange,
    }).then((r) => r.data),
}

export const authProvidersApi = {
  getLdap: () => apiClient.get<LdapConfigResponse>('/auth-providers/ldap').then((r) => r.data),
  updateLdap: (data: LdapConfigUpdate) =>
    apiClient.put<LdapConfigResponse>('/auth-providers/ldap', data).then((r) => r.data),
  testLdap: (data: LdapConfigUpdate & { test_username?: string; test_password?: string }) =>
    apiClient.post<LdapTestResult>('/auth-providers/ldap/test', data).then((r) => r.data),
  getEntra: () => apiClient.get<EntraConfigResponse>('/auth-providers/entra').then((r) => r.data),
  stageEntraTest: (data: EntraConfigUpdate) =>
    apiClient.post<{ draft_id: string }>('/auth-providers/entra/draft', data).then((r) => r.data),
  discardEntraTest: (draftId: string) =>
    apiClient.delete<EntraConfigResponse>(`/auth-providers/entra/draft/${encodeURIComponent(draftId)}`).then((r) => r.data),
  updateEntra: (data: EntraConfigUpdate) =>
    apiClient.put<EntraConfigResponse>('/auth-providers/entra', data).then((r) => r.data),
  audit: (limit = 200) =>
    apiClient.get<AuthAuditEvent[]>('/auth-providers/audit', { params: { limit } }).then((r) => r.data),
}

export function apiErrorMessage(error: unknown, fallback: string): string {
  const detail = (error as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : fallback
}
