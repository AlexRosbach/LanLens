import { useState } from 'react'
import toast from 'react-hot-toast'
import type { AutoScanRule } from '../../api/autoScanRules'
import { credentialsApi, type AuthMethod, type Credential, type CredentialTestResult, type CredentialType } from '../../api/credentials'
import type { DeepScanOverview } from '../../api/deepScanOverview'
import { useI18n } from '../../i18n'
import Button from '../ui/Button'
import Drawer from '../ui/Drawer'
import { Cell, Empty, errorDetail, Icon, SelectField, Table, TextField, Two } from '../ui/kit'
import { useSort } from '../ui/sorting'
import { ResultBadge } from './ScanRules'

interface Props {
  credentials: Credential[]
  rules: AutoScanRule[]
  overview: DeepScanOverview | null
  adding: boolean
  onAdding: (adding: boolean) => void
  onChanged: () => Promise<void>
}

export default function Credentials({ credentials, rules, overview, adding, onAdding, onChanged }: Props) {
  const { t, lang } = useI18n()
  const [editing, setEditing] = useState<Credential | null>(null)
  const sort = useSort()
  const close = () => { setEditing(null); onAdding(false) }
  const usage = (credential: Credential) => {
    const item = overview?.credentials.find((entry) => entry.credential_id === credential.id)
    if (!item) return '–'
    const devices = item.devices.toLocaleString(lang)
    return item.rules === 0 ? t('ds_cr_no_rule') : item.rules === 1 ? t('ds_cr_one_rule', { devices }) : t('ds_cr_rules', { rules: item.rules, devices })
  }
  const connection = (credential: Credential) => t(credential.credential_type === 'windows_winrm' ? 'ds_cr_winrm' : credential.auth_method === 'key' ? 'ds_cr_ssh_key' : 'ds_cr_ssh_password')
  const entry = (credential: Credential) => overview?.credentials.find((item) => item.credential_id === credential.id)
  return (
    <div className="space-y-4">
      {credentials.length === 0 ? (
        <Empty title={t('ds_cr_none')} hint={t('ds_cr_none_hint')}><Button onClick={() => onAdding(true)}>{t('ds_cr_add')}</Button></Empty>
      ) : (
        <Table sort={sort} minWidth={900} testId="credentials" columns={[{ sortKey: 'name', label: t('credential_name') }, { sortKey: 'connection', label: t('ds_cr_connection') }, { sortKey: 'username', label: t('ds_cr_user') }, { sortKey: 'used_in', label: t('ds_cr_used_in') }, { sortKey: 'last_run_at', label: t('ds_cr_last') }, { label: t('edit'), hidden: true }]}>
          {sort.apply(credentials, { connection, used_in: (item) => [entry(item)?.rules, entry(item)?.devices], last_run_at: (item) => entry(item)?.last_run_at }).map((credential) => (
            <tr key={credential.id}>
              <Cell><Two title={credential.name} sub={credential.description} /></Cell>
              <Cell>{connection(credential)}</Cell>
              <Cell className="break-all font-mono text-[13px]">{credential.username}</Cell>
              <Cell>{usage(credential)}</Cell>
              <Cell><ResultBadge result={overview?.credentials.find((item) => item.credential_id === credential.id)} unused={t('ds_cr_unused')} /></Cell>
              <Cell align="right"><button type="button" aria-label={`${t('edit')}: ${credential.name}`} className="text-sm font-medium text-accent hover:underline" onClick={() => setEditing(credential)}>{t('edit')}</button></Cell>
            </tr>
          ))}
        </Table>
      )}
      <p className="max-w-3xl text-[13px] text-text-muted">{t('ds_cr_note')}</p>
      {(adding || editing) && <CredentialDrawer key={editing?.id ?? 'new'} credential={editing} usage={editing ? usage(editing) : undefined}
        rules={rules.filter((rule) => rule.credential_id === editing?.id).map((rule) => rule.name)} onClose={close} onSaved={async () => { close(); await onChanged() }} />}
    </div>
  )
}

function CredentialDrawer({ credential, usage, rules, onClose, onSaved }: { credential: Credential | null; usage?: string; rules: string[]; onClose: () => void; onSaved: () => Promise<void> }) {
  const { t } = useI18n()
  const [form, setForm] = useState({
    name: credential?.name ?? '', type: credential?.credential_type ?? 'linux_ssh' as CredentialType, method: credential?.auth_method ?? 'password' as AuthMethod,
    username: credential?.username ?? '', description: credential?.description ?? '', secret: '',
  })
  const [target, setTarget] = useState('')
  const [result, setResult] = useState<CredentialTestResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [testing, setTesting] = useState(false)
  const set = (change: Partial<typeof form>) => setForm((current) => ({ ...current, ...change }))
  const methodChanged = credential !== null && form.method !== credential.auth_method
  const changed = !credential || form.secret !== '' || methodChanged || form.name !== credential.name || form.type !== credential.credential_type
    || form.username !== credential.username || form.description !== (credential.description ?? '')
  // A stored password cannot serve as a key, nor the other way round.
  const secretNeeded = !credential || methodChanged
  const complete = form.name.trim() && form.username.trim() && (!secretNeeded || form.secret.trim())

  async function save() {
    setBusy(true)
    const data = { name: form.name.trim(), credential_type: form.type, auth_method: form.method, username: form.username.trim(), description: form.description.trim() }
    try {
      if (credential) await credentialsApi.update(credential.id, { ...data, ...(form.secret.trim() ? { secret: form.secret.trim() } : {}) })
      else await credentialsApi.create({ ...data, secret: form.secret.trim() })
      toast.success(t('credential_save_success'))
      await onSaved()
    } catch (error) {
      toast.error(errorDetail(error) ?? t('failed_to_save_credential'))
      setBusy(false)
    }
  }
  async function remove() {
    if (!credential || !window.confirm(rules.length ? t('ds_cr_delete_rules_confirm', { name: credential.name, rules: rules.join(', ') }) : t('ds_cr_delete_confirm', { name: credential.name }))) return
    setBusy(true)
    try {
      await credentialsApi.delete(credential.id)
      toast.success(t('credential_deleted'))
      await onSaved()
    } catch (error) { toast.error(errorDetail(error) ?? t('credential_delete_in_use')); setBusy(false) }
  }
  async function test() {
    if (!credential || !target.trim()) return
    setTesting(true); setResult(null)
    try { setResult((await credentialsApi.test(credential.id, target.trim())).data) } catch (error) {
      setResult({ success: false, message: errorDetail(error) ?? t('credential_test_failed'), latency_ms: null })
    } finally { setTesting(false) }
  }

  const key = form.method === 'key'
  return (
    <Drawer title={credential?.name ?? t('ds_cr_new')} subtitle={usage ? `${t('ds_cr_used_in')}: ${usage}` : t('ds_cr_none_hint')} onClose={onClose} footer={<>
      {credential && <Button variant="ghost" className="mr-auto" disabled={busy} onClick={remove}><span className="text-danger">{t('ds_cr_delete')}</span></Button>}
      <Button variant="outline" onClick={onClose}>{t('cancel')}</Button>
      <Button onClick={save} loading={busy} disabled={!complete || !changed}>{t('save')}</Button>
    </>}>
      <TextField label={t('credential_name')} value={form.name} maxLength={128} onChange={(event) => set({ name: event.target.value })} />
      <SelectField label={t('ds_cr_connection')} value={form.type} options={[['linux_ssh', t('ds_cr_linux')], ['windows_winrm', t('ds_cr_windows')]]}
        onChange={(event) => set({ type: event.target.value as CredentialType, ...(event.target.value === 'windows_winrm' ? { method: 'password' } : {}) })} />
      <TextField label={t('ds_cr_user')} value={form.username} maxLength={128} autoComplete="off" onChange={(event) => set({ username: event.target.value })} />
      {form.type === 'linux_ssh' && <SelectField label={t('ds_cr_with')} value={form.method} options={[['password', t('ds_cr_password')], ['key', t('ds_cr_key')]]} onChange={(event) => set({ method: event.target.value as AuthMethod, secret: '' })} />}
      {key ? (
        <label className="flex flex-col gap-1.5 text-[13px] font-medium text-text-base">{t(credential ? 'ds_cr_new_key' : 'ds_cr_private_key')}
          <textarea rows={6} spellCheck={false} autoComplete="off" value={form.secret} onChange={(event) => set({ secret: event.target.value })}
            className="rounded-lg border border-border bg-background px-3 py-2 font-mono text-xs font-normal text-text-base focus:border-primary focus:outline-none" />
          <span className="font-normal text-text-muted">{secretNeeded ? t('paste_private_key_hint') : t('ds_cr_keep')}</span>
        </label>
      ) : (
        <TextField label={t(credential ? 'ds_cr_new_password' : 'ds_cr_password')} type="password" autoComplete="new-password" value={form.secret} hint={secretNeeded ? undefined : t('ds_cr_keep')} onChange={(event) => set({ secret: event.target.value })} />
      )}
      <TextField label={t('credential_description')} value={form.description} onChange={(event) => set({ description: event.target.value })} />
      {credential && (
        <form className="space-y-3 border-t border-border pt-5" onSubmit={(event) => { event.preventDefault(); void test() }}>
          <div className="flex items-end gap-2">
            <TextField label={t('ds_cr_test_on')} placeholder={t('ds_cr_test_ip')} value={target} maxLength={253} wrapper="flex-1" onChange={(event) => setTarget(event.target.value)} />
            <Button type="submit" variant="outline" loading={testing} disabled={changed || !target.trim()}>{t('ds_cr_test')}</Button>
          </div>
          {changed ? <p className="text-[13px] text-text-muted">{t('ds_cr_test_save')}</p> : result && (
            <p role="status" className="flex items-start gap-2 text-sm text-text-base">
              <Icon name={result.success ? 'check' : 'error'} className={`mt-0.5 h-4 w-4 ${result.success ? 'text-success' : 'text-danger'}`} />
              <span className="min-w-0 break-words">{result.success ? t('ds_cr_test_ok', { ms: result.latency_ms ?? '–' }) : result.message}</span>
            </p>
          )}
        </form>
      )}
    </Drawer>
  )
}
