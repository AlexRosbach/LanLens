import { useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import { apiTokensApi, type ApiToken, type ApiTokenInventory, type ApiTokenScope } from '../../api/apiTokens'
import { SortTh, useSort } from '../ui/sorting'
import { useI18n } from '../../i18n'
import { withBasePath } from '../../utils/basePath'
import Button from '../ui/Button'
import Card from '../ui/Card'
import Input from '../ui/Input'
import Modal from '../ui/Modal'
import Spinner from '../ui/Spinner'

export default function ApiTokensCard({ onManageFeatures }: { onManageFeatures: () => void }) {
  const { t } = useI18n()
  const [inventory, setInventory] = useState<ApiTokenInventory | null>(null)
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)
  const [name, setName] = useState('')
  const [scanAllowed, setScanAllowed] = useState(false)
  const [expiry, setExpiry] = useState('90')
  const [creating, setCreating] = useState(false)
  const [revoking, setRevoking] = useState<number | null>(null)
  const sort = useSort()
  const stateOf = (token: ApiTokenInventory['tokens'][number]) => token.revoked_at ? 'api_revoked' as const
    : token.expires_at !== null && new Date(token.expires_at).getTime() <= Date.now() ? 'api_expired' as const : 'api_active' as const
  const [newToken, setNewToken] = useState<{ token: string; name: string } | null>(null)

  async function load() {
    setLoading(true); setFailed(false)
    try { setInventory(await apiTokensApi.list()) }
    catch { setFailed(true) }
    finally { setLoading(false) }
  }
  useEffect(() => { void load() }, [])

  async function createToken(event: React.FormEvent) {
    event.preventDefault()
    if (!name.trim() || !inventory?.enabled || creating) return
    setCreating(true)
    const scopes: ApiTokenScope[] = scanAllowed ? ['inventory:read', 'scans:trigger'] : ['inventory:read']
    try {
      const { token, ...metadata } = await apiTokensApi.create({ name: name.trim(), scopes, expires_in_days: expiry === 'none' ? null : Number(expiry) })
      // Only public metadata enters the list. The one-time secret stays in
      // component memory and disappears when the modal or section closes.
      setInventory(current => current ? { ...current, tokens: [metadata, ...current.tokens] } : current)
      setNewToken({ token, name: metadata.name })
      setName(''); setScanAllowed(false); setExpiry('90')
    } catch { toast.error(t('api_request_failed')) }
    finally { setCreating(false) }
  }

  async function revokeToken(token: ApiToken) {
    if (!window.confirm(t('api_revoke_confirm', { name: token.name }))) return
    setRevoking(token.id)
    try {
      const updated = await apiTokensApi.revoke(token.id)
      setInventory(current => current ? { ...current, tokens: current.tokens.map(item => item.id === token.id ? updated : item) } : current)
      toast.success(t('api_token_revoked'))
    } catch { toast.error(t('api_request_failed')) }
    finally { setRevoking(null) }
  }

  async function copyToken() {
    if (!newToken) return
    try { await navigator.clipboard.writeText(newToken.token); toast.success(t('api_token_copied')) }
    catch { toast.error(t('api_token_copy_failed')) }
  }

  function date(value: string | null, fallback: string) {
    return value ? new Date(value).toLocaleString() : fallback
  }
  const exampleUrl = new URL(withBasePath('/api/devices'), window.location.origin).toString()

  return <div className="space-y-5">
    <Card>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div><h2 className="text-lg font-semibold text-text-base">{t('api_settings')}</h2><p className="mt-1 text-sm text-text-subtle">{t('api_tokens_hint')}</p></div>
        <Button variant="outline" onClick={onManageFeatures}>{t('api_manage_features')}</Button>
      </div>
      {loading && <div className="py-6"><Spinner /></div>}
      {failed && <div role="alert" className="mt-4 flex flex-wrap items-center gap-3 text-danger"><span>{t('api_load_failed')}</span><Button variant="outline" onClick={() => void load()}>{t('api_retry')}</Button></div>}
      {inventory && !loading && <>
        <p className={`mt-4 text-sm font-medium ${inventory.enabled ? 'text-success' : 'text-text-muted'}`}>{t(inventory.enabled ? 'api_enabled' : 'api_disabled')}</p>
        {!inventory.enabled && <p className="mt-1 text-sm text-text-subtle">{t('api_disabled_hint')}</p>}
        {inventory.legacy_configured && <div className="mt-3 rounded-lg bg-surface2 p-3 text-sm text-text-muted"><p>{t('api_legacy')}</p>{inventory.legacy_read_only && <p className="mt-1">{t('api_legacy_readonly')}</p>}</div>}
        <form onSubmit={event => void createToken(event)} className="mt-5 space-y-3 rounded-lg border border-border p-4">
          <div className="grid gap-3 sm:grid-cols-2"><Input label={t('api_token_name')} placeholder={t('api_token_name_placeholder')} maxLength={100} required value={name} onChange={event => setName(event.target.value)} disabled={!inventory.enabled || creating} autoComplete="off" />
            <label className="flex flex-col gap-1 text-sm font-medium text-text-muted">{t('api_token_expiry')}
              <select className="input-field" value={expiry} disabled={!inventory.enabled || creating} onChange={event => setExpiry(event.target.value)}>
                {[30, 90, 365].map(days => <option key={days} value={days}>{t('api_token_days', { days })}</option>)}<option value="none">{t('api_token_no_expiry')}</option>
              </select>
            </label>
          </div>
          <div className="flex flex-wrap gap-4 text-sm text-text-muted"><label className="inline-flex items-center gap-2"><input type="checkbox" checked disabled />{t('api_read_scope')}</label><label className="inline-flex items-center gap-2"><input type="checkbox" checked={scanAllowed} disabled={!inventory.enabled || creating} onChange={event => setScanAllowed(event.target.checked)} />{t('api_scan_scope')}</label></div>
          <p className="text-xs text-text-subtle">{t('api_read_scope_hint')}</p>
          <Button type="submit" loading={creating} disabled={!inventory.enabled || !name.trim()}>{t('api_create_token')}</Button>
        </form>
      </>}
    </Card>
    {inventory && <Card>
      <h2 className="text-lg font-semibold text-text-base">{t('api_tokens')}</h2>
      {!inventory.tokens.length ? <p className="mt-4 text-sm text-text-subtle">{t('api_tokens_empty')}</p> : <div className="mt-3 overflow-x-auto"><table className="w-full text-left text-sm"><thead className="text-xs text-text-subtle"><tr>
        {[['name', t('api_token_name')], ['scopes', t('api_permissions')], ['created_at', t('api_created')], ['expires_at', t('api_expires')], ['last_used_at', t('api_last_used')], ['state', 'Status']].map(([key, label]) => <SortTh key={key} className="px-2 py-2" sort={sort} sortKey={key}>{label}</SortTh>)}<th className="px-2 py-2" /></tr></thead>
        <tbody className="divide-y divide-border">{sort.apply(inventory.tokens, { state: token => t(stateOf(token)) }).map(token => {
          const state = stateOf(token)
          return <tr key={token.id}>
            <td className="px-2 py-3"><span className="block font-medium text-text-base">{token.name}</span><code className="text-xs text-text-subtle">{token.token_prefix}…</code></td>
            <td className="px-2 py-3 text-text-muted">{token.scopes.map(scope => <span className="block" key={scope}>{scope === 'inventory:read' ? t('api_read_scope') : scope === 'scans:trigger' ? t('api_scan_scope') : scope}</span>)}</td>
            <td className="px-2 py-3 text-text-subtle">{date(token.created_at, '—')}</td><td className="px-2 py-3 text-text-subtle">{date(token.expires_at, t('api_token_no_expiry'))}</td><td className="px-2 py-3 text-text-subtle">{date(token.last_used_at, t('api_never_used'))}</td>
            <td className={`px-2 py-3 ${state === 'api_active' ? 'text-success' : 'text-text-subtle'}`}>{t(state)}</td>
            <td className="px-2 py-3"><Button variant="outline" size="sm" disabled={!!token.revoked_at || revoking !== null} loading={revoking === token.id} onClick={() => void revokeToken(token)} aria-label={`${t('api_revoke')} ${token.name}`}>{t('api_revoke')}</Button></td>
          </tr>
        })}</tbody></table></div>}
    </Card>}
    <Card className="space-y-3">
      <h2 className="text-lg font-semibold text-text-base">{t('api_connect_n8n')}</h2>
      <ol className="list-decimal space-y-2 pl-5 text-sm text-text-muted"><li>{t('api_n8n_step1')}</li><li>{t('api_n8n_step2')}</li><li>{t('api_n8n_step3')}</li></ol>
      <code className="block overflow-x-auto rounded-lg bg-surface2 p-3 text-xs text-text-base">GET {exampleUrl}</code>
      <div className="flex flex-wrap gap-x-4 gap-y-2 text-sm text-primary">
        <a href="https://github.com/AlexRosbach/LanLens/wiki/REST-API" target="_blank" rel="noreferrer">{t('api_documentation')}</a>
        <a href="https://github.com/AlexRosbach/LanLens/wiki/n8n-Examples" target="_blank" rel="noreferrer">{t('api_examples')}</a>
        <a href={withBasePath('/api/docs')} target="_blank" rel="noreferrer">{t('api_interactive_docs')}</a>
        <a href={withBasePath('/api/openapi.json')} target="_blank" rel="noreferrer">{t('api_schema')}</a>
        <a href={withBasePath('/api/integrations/capabilities')} target="_blank" rel="noreferrer">{t('api_capabilities')}</a>
      </div>
    </Card>
    <Modal open={newToken !== null} onClose={() => setNewToken(null)} title={t('api_token_created')}>
      {newToken && <div className="space-y-4"><p className="font-medium text-text-base">{newToken.name}</p><p className="text-sm text-text-muted">{t('api_token_once')}</p>
        <Input label={t('api_token_value')} readOnly value={newToken.token} autoComplete="off" spellCheck={false} onFocus={event => event.target.select()} className="font-mono text-xs" />
        <div className="flex flex-wrap gap-2"><Button onClick={() => void copyToken()}>{t('api_token_copy')}</Button><Button variant="outline" onClick={() => setNewToken(null)}>{t('api_token_done')}</Button></div>
      </div>}
    </Modal>
  </div>
}
