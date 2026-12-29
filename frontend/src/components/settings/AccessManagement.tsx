import { FormEvent, useEffect, useMemo, useState } from 'react'
import toast from 'react-hot-toast'
import type { AuthSource, Role } from '../../api/auth'
import {
  apiErrorMessage,
  authProvidersApi,
  usersApi,
  type AuthAuditEvent,
  type EntraConfig,
  type EntraConfigResponse,
  type LdapConfig,
  type LdapConfigResponse,
  type LdapTestResult,
  type ManagedUser,
  type ProviderTestState,
  type RoleMapping,
} from '../../api/access'
import { SortTh, useSort } from '../ui/sorting'
import { useI18n } from '../../i18n'
import { useAuthStore } from '../../store/authStore'
import { withBasePath } from '../../utils/basePath'
import { formatDateTime } from '../../utils/formatters'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import Card from '../ui/Card'
import Input from '../ui/Input'
import Modal from '../ui/Modal'
import Spinner from '../ui/Spinner'
import ToggleSwitch from '../ui/ToggleSwitch'

const ROLES: Role[] = ['admin', 'operator', 'viewer']
const ROLE_KEYS = { admin: 'role_admin', operator: 'role_operator', viewer: 'role_viewer' } as const
const ROLE_HINT_KEYS = { admin: 'role_admin_hint', operator: 'role_operator_hint', viewer: 'role_viewer_hint' } as const
const SOURCE_KEYS = { local: 'auth_source_local', ldap: 'auth_source_ldap', entra: 'auth_source_entra' } as const

function RoleSelect({ value, onChange, disabled, allowNone, noneLabel }: {
  value: '' | Role
  onChange: (role: '' | Role) => void
  disabled?: boolean
  allowNone?: boolean
  noneLabel?: string
}) {
  const { t } = useI18n()
  return (
    <select
      className="input-field"
      value={value}
      disabled={disabled}
      onChange={(event) => onChange(event.target.value as '' | Role)}
    >
      {allowNone && <option value="">{noneLabel}</option>}
      {ROLES.map((role) => <option key={role} value={role}>{t(ROLE_KEYS[role])}</option>)}
    </select>
  )
}

function SectionTitle({ title, hint, badge }: { title: string; hint?: string; badge?: React.ReactNode }) {
  return (
    <div className="mb-4 flex flex-col gap-1 sm:flex-row sm:items-start sm:justify-between">
      <div>
        <h3 className="text-sm font-semibold text-text-base">{title}</h3>
        {hint && <p className="mt-1 max-w-3xl text-xs text-text-subtle">{hint}</p>}
      </div>
      {badge}
    </div>
  )
}

// ── Users ───────────────────────────────────────────────────────────────────

function UsersCard() {
  const { t } = useI18n()
  const currentUser = useAuthStore((state) => state.user)
  const [users, setUsers] = useState<ManagedUser[] | null>(null)
  const sort = useSort()
  const [busy, setBusy] = useState<number | null>(null)
  const [creating, setCreating] = useState(false)
  const [showCreate, setShowCreate] = useState(false)
  const [resetTarget, setResetTarget] = useState<ManagedUser | null>(null)
  const [form, setForm] = useState({ username: '', display_name: '', email: '', password: '', role: 'viewer' as Role, force_password_change: true })
  const [reset, setReset] = useState({ password: '', force: true })

  async function load() {
    try { setUsers(await usersApi.list()) }
    catch (error) { toast.error(apiErrorMessage(error, t('user_action_failed'))) }
  }
  useEffect(() => { void load() }, [])

  function replace(updated: ManagedUser) {
    setUsers((current) => current?.map((item) => item.id === updated.id ? updated : item) ?? current)
  }

  async function run(user: ManagedUser, action: () => Promise<ManagedUser>) {
    setBusy(user.id)
    try { replace(await action()); toast.success(t('user_saved')) }
    catch (error) { toast.error(apiErrorMessage(error, t('user_action_failed'))) }
    finally { setBusy(null) }
  }

  async function createUser(event: FormEvent) {
    event.preventDefault()
    setCreating(true)
    try {
      const created = await usersApi.create({
        username: form.username.trim(), password: form.password, role: form.role,
        display_name: form.display_name.trim() || undefined, email: form.email.trim() || undefined,
        force_password_change: form.force_password_change,
      })
      setUsers((current) => [...(current ?? []), created].sort((a, b) => a.username.localeCompare(b.username)))
      setShowCreate(false)
      setForm({ username: '', display_name: '', email: '', password: '', role: 'viewer', force_password_change: true })
      toast.success(t('user_created'))
    } catch (error) { toast.error(apiErrorMessage(error, t('user_action_failed'))) }
    finally { setCreating(false) }
  }

  async function resetPassword(event: FormEvent) {
    event.preventDefault()
    if (!resetTarget) return
    setBusy(resetTarget.id)
    try {
      await usersApi.resetPassword(resetTarget.id, reset.password, reset.force)
      toast.success(t('user_saved'))
      setResetTarget(null)
      setReset({ password: '', force: true })
    } catch (error) { toast.error(apiErrorMessage(error, t('user_action_failed'))) }
    finally { setBusy(null) }
  }

  return (
    <Card>
      <SectionTitle
        title={t('users_title')}
        hint={t('users_hint')}
        badge={<Button size="sm" onClick={() => setShowCreate(true)}>{t('user_add')}</Button>}
      />
      {users === null ? <div className="flex justify-center py-6"><Spinner /></div> : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-border text-left text-xs text-text-subtle">
                <SortTh sort={sort} sortKey="username" className="py-2 pr-3 font-medium">{t('user_username')}</SortTh>
                <SortTh sort={sort} sortKey="source" className="py-2 pr-3 font-medium">{t('user_source')}</SortTh>
                <SortTh sort={sort} sortKey="role" className="py-2 pr-3 font-medium">{t('user_role')}</SortTh>
                <SortTh sort={sort} sortKey="is_active" className="py-2 pr-3 font-medium">{t('user_status')}</SortTh>
                <SortTh sort={sort} sortKey="last_login" className="py-2 pr-3 font-medium">{t('user_last_login')}</SortTh>
                <th className="py-2 font-medium text-right">{t('actions')}</th>
              </tr>
            </thead>
            <tbody>
              {sort.apply(users, { source: (user) => t(SOURCE_KEYS[user.auth_source as AuthSource] ?? 'auth_source_local') }).map((user) => {
                const isSelf = user.id === currentUser?.id
                const directory = user.auth_source !== 'local'
                return (
                  <tr key={user.id} className="border-b border-border/60 align-top">
                    <td className="py-2 pr-3">
                      <div className="font-medium text-text-base">
                        {user.username}{isSelf && <span className="ml-1 text-xs text-text-subtle">({t('user_you')})</span>}
                      </div>
                      {(user.display_name || user.email) && (
                        <div className="text-xs text-text-subtle">{[user.display_name, user.email].filter(Boolean).join(' · ')}</div>
                      )}
                    </td>
                    <td className="py-2 pr-3"><Badge variant={directory ? 'primary' : 'muted'}>{t(SOURCE_KEYS[user.auth_source as AuthSource] ?? 'auth_source_local')}</Badge></td>
                    <td className="py-2 pr-3">
                      <div className="min-w-[9rem]">
                        <RoleSelect
                          value={user.role}
                          disabled={directory || busy === user.id}
                          onChange={(role) => role && role !== user.role && run(user, () => usersApi.update(user.id, { role }))}
                        />
                      </div>
                      {directory && <p className="mt-1 text-xs text-text-subtle">{t('user_role_managed_by_directory')}</p>}
                    </td>
                    <td className="py-2 pr-3">
                      <Badge variant={user.is_active ? 'success' : 'danger'} dot>{user.is_active ? t('user_active') : t('user_inactive')}</Badge>
                    </td>
                    <td className="py-2 pr-3 text-xs text-text-muted">{user.last_login ? formatDateTime(user.last_login) : t('user_never')}</td>
                    <td className="py-2 text-right">
                      <div className="flex flex-wrap justify-end gap-2">
                        {!directory && (
                          <Button size="sm" variant="ghost" disabled={busy === user.id} onClick={() => setResetTarget(user)}>
                            {t('user_reset_password')}
                          </Button>
                        )}
                        {user.is_active ? (
                          <Button size="sm" variant="danger" disabled={isSelf || busy === user.id} onClick={() => {
                            if (window.confirm(t('user_deactivate_confirm', { name: user.username }))) {
                              void run(user, () => usersApi.deactivate(user.id))
                            }
                          }}>{t('user_deactivate')}</Button>
                        ) : (
                          <Button size="sm" variant="outline" disabled={busy === user.id} onClick={() => run(user, () => usersApi.reactivate(user.id))}>
                            {t('user_reactivate')}
                          </Button>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          <ul className="mt-3 space-y-1 text-xs text-text-subtle">
            {ROLES.map((role) => <li key={role}><span className="font-medium text-text-muted">{t(ROLE_KEYS[role])}:</span> {t(ROLE_HINT_KEYS[role])}</li>)}
          </ul>
        </div>
      )}

      <Modal open={showCreate} onClose={() => setShowCreate(false)} title={t('user_add')}>
        <form onSubmit={createUser} className="flex flex-col gap-3">
          <Input label={t('user_username')} value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required minLength={3} maxLength={64} autoComplete="off" />
          <Input label={t('user_display_name')} value={form.display_name} onChange={(e) => setForm({ ...form, display_name: e.target.value })} maxLength={255} />
          <Input label={t('user_email')} type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} maxLength={255} />
          <Input label={t('user_password_initial')} type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required minLength={8} autoComplete="new-password" />
          <label className="flex flex-col gap-1 text-sm font-medium text-text-muted">{t('user_role')}
            <RoleSelect value={form.role} onChange={(role) => role && setForm({ ...form, role })} />
          </label>
          <label className="flex items-center gap-2 text-sm text-text-muted">
            <input type="checkbox" checked={form.force_password_change} onChange={(e) => setForm({ ...form, force_password_change: e.target.checked })} />
            {t('user_force_change')}
          </label>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setShowCreate(false)}>{t('cancel')}</Button>
            <Button type="submit" loading={creating}>{t('user_add')}</Button>
          </div>
        </form>
      </Modal>

      <Modal open={resetTarget !== null} onClose={() => setResetTarget(null)} title={`${t('user_reset_password')}: ${resetTarget?.username ?? ''}`}>
        <form onSubmit={resetPassword} className="flex flex-col gap-3">
          <Input label={t('user_new_password')} type="password" value={reset.password} onChange={(e) => setReset({ ...reset, password: e.target.value })} required minLength={8} autoComplete="new-password" />
          <label className="flex items-center gap-2 text-sm text-text-muted">
            <input type="checkbox" checked={reset.force} onChange={(e) => setReset({ ...reset, force: e.target.checked })} />
            {t('user_force_change')}
          </label>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" onClick={() => setResetTarget(null)}>{t('cancel')}</Button>
            <Button type="submit" loading={busy === resetTarget?.id}>{t('save')}</Button>
          </div>
        </form>
      </Modal>
    </Card>
  )
}

// ── Shared provider widgets ─────────────────────────────────────────────────

function RoleMappingsEditor({ mappings, onChange, groupLabel, defaultRole, onDefaultRoleChange }: {
  mappings: RoleMapping[]
  onChange: (mappings: RoleMapping[]) => void
  groupLabel: string
  defaultRole: '' | Role
  onDefaultRoleChange: (role: '' | Role) => void
}) {
  const { t } = useI18n()
  return (
    <div className="flex flex-col gap-2">
      <span className="text-sm font-medium text-text-muted">{t('role_mappings')}</span>
      {mappings.map((mapping, index) => (
        <div key={index} className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <input
            className="input-field flex-1"
            placeholder={groupLabel}
            aria-label={groupLabel}
            value={mapping.group}
            onChange={(e) => onChange(mappings.map((item, i) => i === index ? { ...item, group: e.target.value } : item))}
          />
          <div className="sm:w-44">
            <RoleSelect value={mapping.role} onChange={(role) => role && onChange(mappings.map((item, i) => i === index ? { ...item, role } : item))} />
          </div>
          <Button type="button" size="sm" variant="ghost" onClick={() => onChange(mappings.filter((_, i) => i !== index))}>✕</Button>
        </div>
      ))}
      <div>
        <Button type="button" size="sm" variant="outline" onClick={() => onChange([...mappings, { group: '', role: 'viewer' }])}>
          {t('role_mapping_add')}
        </Button>
      </div>
      <label className="mt-2 flex flex-col gap-1 text-sm font-medium text-text-muted sm:max-w-xs">{t('default_role')}
        <RoleSelect value={defaultRole} onChange={onDefaultRoleChange} allowNone noneLabel={t('default_role_none')} />
      </label>
    </div>
  )
}

function TestStatus({ state }: { state: ProviderTestState }) {
  const { t } = useI18n()
  if (state.ok === null || state.ok === undefined) return <p className="text-xs text-text-subtle">{t('provider_test_never')}</p>
  return (
    <div className="text-xs">
      <Badge variant={!state.current ? 'warning' : state.ok ? 'success' : 'danger'}>
        {state.ok ? t('provider_test_ok') : t('provider_test_failed')}
      </Badge>
      <span className="ml-2 text-text-subtle">
        {state.tested_at ? formatDateTime(state.tested_at) : ''}
        {state.mapped_role ? ` · ${t('user_role')}: ${state.mapped_role}` : ''}
      </span>
      {!state.current && <p className="mt-1 text-warning">{t('provider_test_stale')}</p>}
      {state.message && <p className="mt-1 text-text-subtle">{state.message}</p>}
    </div>
  )
}

function ActiveBadge({ active }: { active: boolean }) {
  const { t } = useI18n()
  return <Badge variant={active ? 'success' : 'muted'} dot>{active ? t('provider_active') : t('provider_inactive')}</Badge>
}

// ── LDAP ────────────────────────────────────────────────────────────────────

const LDAP_FIELDS: (keyof LdapConfig)[] = [
  'enabled', 'server_url', 'start_tls', 'verify_tls', 'ca_certificate', 'bind_dn', 'user_base_dn', 'user_filter',
  'display_name_attribute', 'email_attribute', 'group_attribute', 'nested_groups', 'role_mappings', 'default_role',
  'timeout_seconds',
]

function pickLdap(response: LdapConfigResponse): LdapConfig {
  return Object.fromEntries(LDAP_FIELDS.map((key) => [key, response[key]])) as unknown as LdapConfig
}

function LdapCard() {
  const { t } = useI18n()
  const [loaded, setLoaded] = useState<LdapConfigResponse | null>(null)
  const [form, setForm] = useState<LdapConfig | null>(null)
  const [bindPassword, setBindPassword] = useState('')
  const [testUser, setTestUser] = useState({ username: '', password: '' })
  const [testResult, setTestResult] = useState<LdapTestResult | null>(null)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)

  function apply(response: LdapConfigResponse) {
    setLoaded(response)
    setForm(pickLdap(response))
    setBindPassword('')
  }
  useEffect(() => {
    authProvidersApi.getLdap().then(apply).catch((error) => toast.error(apiErrorMessage(error, t('user_action_failed'))))
  }, [])

  if (!form || !loaded) return <Card><div className="flex justify-center py-6"><Spinner /></div></Card>

  const payload = () => ({ ...form, bind_password: bindPassword ? bindPassword : undefined })
  const set = <K extends keyof LdapConfig>(key: K, value: LdapConfig[K]) => setForm({ ...form, [key]: value })

  async function save(enabled = form!.enabled) {
    setSaving(true)
    try {
      apply(await authProvidersApi.updateLdap({ ...payload(), enabled }))
      toast.success(t('user_saved'))
    } catch (error) { toast.error(apiErrorMessage(error, t('user_action_failed'))) }
    finally { setSaving(false) }
  }

  async function test() {
    setTesting(true)
    try {
      const result = await authProvidersApi.testLdap({
        ...payload(), test_username: testUser.username || undefined, test_password: testUser.password || undefined,
      })
      setTestResult(result)
      // Reload so last-test state matches the server; keep unsaved edits.
      const fresh = await authProvidersApi.getLdap()
      setLoaded(fresh)
      if (result.ok) toast.success(t('provider_test_ok')); else toast.error(result.message || t('provider_test_failed'))
    } catch (error) { toast.error(apiErrorMessage(error, t('provider_test_failed'))) }
    finally { setTesting(false) }
  }

  return (
    <Card>
      <SectionTitle title={t('ldap_title')} hint={t('ldap_hint')} badge={<ActiveBadge active={loaded.active} />} />
      <div className="grid gap-3 lg:grid-cols-2">
        <Input label={t('ldap_server_url')} hint={t('ldap_server_url_hint')} value={form.server_url} onChange={(e) => set('server_url', e.target.value)} placeholder="ldaps://dc.example.com" />
        <Input label={t('ldap_timeout')} type="number" min={1} max={60} value={form.timeout_seconds} onChange={(e) => set('timeout_seconds', Number(e.target.value) || 10)} />
        <Input label={t('ldap_bind_dn')} value={form.bind_dn} onChange={(e) => set('bind_dn', e.target.value)} placeholder="CN=lanlens-svc,OU=Service,DC=example,DC=com" />
        <Input label={t('ldap_bind_password')} type="password" value={bindPassword} onChange={(e) => setBindPassword(e.target.value)}
          placeholder={loaded.bind_password_configured ? t('secret_configured_placeholder') : ''} autoComplete="new-password" />
        <Input label={t('ldap_user_base_dn')} value={form.user_base_dn} onChange={(e) => set('user_base_dn', e.target.value)} placeholder="DC=example,DC=com" />
        <Input label={t('ldap_user_filter')} hint={t('ldap_user_filter_hint')} value={form.user_filter} onChange={(e) => set('user_filter', e.target.value)} />
        <Input label={t('ldap_display_name_attribute')} value={form.display_name_attribute} onChange={(e) => set('display_name_attribute', e.target.value)} />
        <Input label={t('ldap_email_attribute')} value={form.email_attribute} onChange={(e) => set('email_attribute', e.target.value)} />
        <Input label={t('ldap_group_attribute')} value={form.group_attribute} onChange={(e) => set('group_attribute', e.target.value)} />
      </div>
      <div className="mt-3 grid gap-3 lg:grid-cols-3">
        <ToggleSwitch checked={form.start_tls} label={t('ldap_start_tls')} description="" onChange={(value) => set('start_tls', value)} />
        <ToggleSwitch checked={form.verify_tls} label={t('ldap_verify_tls')} description="" onChange={(value) => set('verify_tls', value)} />
        <ToggleSwitch checked={form.nested_groups} label={t('ldap_nested_groups')} description="" onChange={(value) => set('nested_groups', value)} />
      </div>
      <label className="mt-3 flex flex-col gap-1 text-sm font-medium text-text-muted">{t('ldap_ca_certificate')}
        <textarea className="input-field min-h-[5rem] font-mono text-xs" value={form.ca_certificate} onChange={(e) => set('ca_certificate', e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
      </label>
      <div className="mt-4">
        <RoleMappingsEditor
          mappings={form.role_mappings}
          onChange={(mappings) => set('role_mappings', mappings)}
          groupLabel={t('role_mapping_group_ldap')}
          defaultRole={form.default_role}
          onDefaultRoleChange={(role) => set('default_role', role)}
        />
      </div>

      <div className="mt-4 rounded-lg border border-border p-3">
        <p className="mb-2 text-sm font-medium text-text-muted">{t('provider_test')}</p>
        <div className="grid gap-3 lg:grid-cols-3">
          <Input label={t('ldap_test_user')} value={testUser.username} onChange={(e) => setTestUser({ ...testUser, username: e.target.value })} autoComplete="off" />
          <Input label={t('ldap_test_password')} type="password" value={testUser.password} onChange={(e) => setTestUser({ ...testUser, password: e.target.value })} autoComplete="new-password" />
          <div className="flex items-end"><Button variant="outline" loading={testing} onClick={test}>{t('provider_test')}</Button></div>
        </div>
        {testResult && (
          <ul className="mt-3 space-y-1 text-xs">
            {testResult.steps.map((step, index) => (
              <li key={index} className={step.ok ? 'text-success' : 'text-danger'}>
                {step.ok ? '✓' : '✗'} {step.step}{step.detail ? ` – ${step.detail}` : ''}
              </li>
            ))}
          </ul>
        )}
        <div className="mt-2"><TestStatus state={loaded.last_test} /></div>
      </div>

      <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="sm:max-w-md">
          <ToggleSwitch checked={form.enabled} label={t('provider_sign_in_enabled')} description={t('provider_test_required')} onChange={(value) => set('enabled', value)} />
        </div>
        <Button loading={saving} onClick={() => save()}>{t('save_changes')}</Button>
      </div>
    </Card>
  )
}

// ── Entra ID ────────────────────────────────────────────────────────────────

function pickEntra(response: EntraConfig): EntraConfig {
  const { enabled, tenant_id, client_id, redirect_uri, role_mappings, default_role } = response
  return { enabled, tenant_id, client_id, redirect_uri, role_mappings, default_role }
}

function EntraCard() {
  const { t } = useI18n()
  const [loaded, setLoaded] = useState<EntraConfigResponse | null>(null)
  const [form, setForm] = useState<EntraConfig | null>(null)
  const [clientSecret, setClientSecret] = useState('')
  const [busy, setBusy] = useState<'test' | 'save' | 'discard' | null>(null)

  function apply(response: EntraConfigResponse) {
    setLoaded(response)
    setForm(pickEntra(response.draft ?? response))
    setClientSecret('')
  }
  useEffect(() => {
    authProvidersApi.getEntra().then(apply).catch((error) => toast.error(apiErrorMessage(error, t('user_action_failed'))))
  }, [])

  const suggestedRedirect = useMemo(
    () => `${window.location.origin}${withBasePath(loaded?.callback_path ?? '/api/auth/entra/callback')}`,
    [loaded?.callback_path],
  )

  if (!form || !loaded) return <Card><div className="flex justify-center py-6"><Spinner /></div></Card>

  const set = <K extends keyof EntraConfig>(key: K, value: EntraConfig[K]) => setForm({ ...form, [key]: value })
  const draft = loaded.draft
  const proposal = draft ?? loaded
  // The backend binds test results to every field except the activation switch.
  const baseline = pickEntra(proposal)
  const dirty = clientSecret !== '' || JSON.stringify({ ...form, enabled: baseline.enabled }) !== JSON.stringify(baseline)
  const ready = !!(form.tenant_id.trim() && form.client_id.trim() && form.redirect_uri.trim()
    && (clientSecret || proposal.client_secret_configured)
    && (form.default_role || form.role_mappings.length) && form.role_mappings.every(({ group }) => group.trim()))
  const tested = !dirty && proposal.last_test.current && proposal.last_test.ok
  const payload = { ...form, client_secret: clientSecret || undefined, draft_id: draft?.draft_id }

  async function testSignIn() {
    setBusy('test')
    try {
      let path = '/api/auth/entra/start?mode=test'
      if (dirty || payload.draft_id || payload.enabled !== baseline.enabled) {
        const { draft_id } = await authProvidersApi.stageEntraTest(payload)
        path += `&draft_id=${encodeURIComponent(draft_id)}`
      }
      window.location.assign(withBasePath(path))
    } catch (error) {
      toast.error(apiErrorMessage(error, t('user_action_failed')))
      setBusy(null)
    }
  }

  async function save() {
    setBusy('save')
    try {
      apply(await authProvidersApi.updateEntra(payload))
      toast.success(t('user_saved'))
    } catch (error) { toast.error(apiErrorMessage(error, t('user_action_failed'))) }
    finally { setBusy(null) }
  }

  async function discard(draftId: string) {
    setBusy('discard')
    try {
      apply(await authProvidersApi.discardEntraTest(draftId))
    } catch (error) { toast.error(apiErrorMessage(error, t('user_action_failed'))) }
    finally { setBusy(null) }
  }

  return (
    <Card>
      <SectionTitle title={t('entra_title')} hint={t('entra_hint')} badge={<ActiveBadge active={loaded.active} />} />
      <div className="grid gap-3 lg:grid-cols-2">
        <Input label={t('entra_tenant_id')} value={form.tenant_id} onChange={(e) => set('tenant_id', e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" />
        <Input label={t('entra_client_id')} value={form.client_id} onChange={(e) => set('client_id', e.target.value)} placeholder="00000000-0000-0000-0000-000000000000" />
        <Input label={t('entra_client_secret')} type="password" value={clientSecret} onChange={(e) => setClientSecret(e.target.value)}
          placeholder={proposal.client_secret_configured ? t('secret_configured_placeholder') : ''} autoComplete="new-password" />
        <div className="flex flex-col gap-1">
          <Input label={t('entra_redirect_uri')} hint={t('entra_redirect_uri_hint', { path: loaded.callback_path })} value={form.redirect_uri}
            onChange={(e) => set('redirect_uri', e.target.value)} placeholder={suggestedRedirect} />
          {!form.redirect_uri && (
            <button type="button" className="self-start text-xs text-primary hover:underline" onClick={() => set('redirect_uri', suggestedRedirect)}>
              {t('entra_use_suggested_redirect')}
            </button>
          )}
        </div>
      </div>
      <div className="mt-4">
        <RoleMappingsEditor
          mappings={form.role_mappings}
          onChange={(mappings) => set('role_mappings', mappings)}
          groupLabel={t('role_mapping_group_entra')}
          defaultRole={form.default_role}
          onDefaultRoleChange={(role) => set('default_role', role)}
        />
      </div>

      <div className="mt-4 rounded-lg border border-border p-3">
        <p className="mb-2 text-sm font-medium text-text-muted">{t('provider_test')}</p>
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" loading={busy === 'test'} disabled={!ready || !!busy} onClick={testSignIn}>
            {t('entra_test_sign_in')}
          </Button>
          {draft && (
            <Button type="button" variant="ghost" loading={busy === 'discard'} disabled={!!busy}
              onClick={() => discard(draft.draft_id)}>
              {t('entra_discard_draft')}
            </Button>
          )}
        </div>
        <div className="mt-2 space-y-2" aria-live="polite">
          {!ready ? <p className="text-xs text-text-muted">{t('entra_test_incomplete')}</p>
            : dirty ? <p className="text-xs text-warning">{t('entra_test_changes')}</p>
            : <TestStatus state={proposal.last_test} />}
          {draft && <p className="text-xs text-text-muted">{t('entra_test_draft')}</p>}
        </div>
      </div>

      <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="sm:max-w-md">
          <ToggleSwitch checked={form.enabled} label={t('provider_sign_in_enabled')} description={t('provider_test_required')} onChange={(value) => set('enabled', value)} />
        </div>
        <Button loading={busy === 'save'} disabled={!!busy || (form.enabled && !tested)} onClick={save}>
          {t('save_changes')}
        </Button>
      </div>
    </Card>
  )
}

// ── Audit log ───────────────────────────────────────────────────────────────

function AuditCard() {
  const { t } = useI18n()
  const [events, setEvents] = useState<AuthAuditEvent[] | null>(null)
  const sort = useSort()
  const load = () => authProvidersApi.audit().then(setEvents).catch(() => setEvents([]))
  useEffect(() => { void load() }, [])
  return (
    <Card>
      <SectionTitle title={t('audit_title')} hint={t('audit_hint')}
        badge={<Button size="sm" variant="ghost" onClick={() => { setEvents(null); void load() }}>{t('refresh')}</Button>} />
      {events === null ? <div className="flex justify-center py-6"><Spinner /></div> : events.length === 0 ? (
        <p className="text-sm text-text-subtle">{t('audit_empty')}</p>
      ) : (
        <div className="max-h-96 overflow-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-border text-left text-text-subtle">
                <SortTh sort={sort} sortKey="created_at" className="py-2 pr-3 font-medium">{t('audit_time')}</SortTh>
                <SortTh sort={sort} sortKey="actor_username" className="py-2 pr-3 font-medium">{t('audit_actor')}</SortTh>
                <SortTh sort={sort} sortKey="action" className="py-2 pr-3 font-medium">{t('audit_action')}</SortTh>
                <SortTh sort={sort} sortKey="target" className="py-2 pr-3 font-medium">{t('audit_target')}</SortTh>
                <th className="py-2 font-medium">{t('audit_details')}</th>
              </tr>
            </thead>
            <tbody>
              {sort.apply(events).map((event) => (
                <tr key={event.id} className="border-b border-border/60 align-top">
                  <td className="py-1.5 pr-3 whitespace-nowrap text-text-muted">{formatDateTime(event.created_at)}</td>
                  <td className="py-1.5 pr-3">{event.actor_username ?? '—'}</td>
                  <td className="py-1.5 pr-3 font-mono">{event.action}</td>
                  <td className="py-1.5 pr-3">{event.target ?? '—'}</td>
                  <td className="py-1.5 font-mono text-text-subtle break-all">{event.details ? JSON.stringify(event.details) : ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

export default function AccessManagement({ userManagement, ldap, entra }: { userManagement: boolean; ldap: boolean; entra: boolean }) {
  const { t } = useI18n()
  return (
    <div>
      <h2 className="mb-3 text-xs font-semibold uppercase tracking-widest text-text-subtle">{t('access_settings_tab')}</h2>
      <div className="space-y-4">
        {userManagement && <UsersCard />}
        {ldap && <LdapCard />}
        {entra && <EntraCard />}
        <AuditCard />
      </div>
    </div>
  )
}
