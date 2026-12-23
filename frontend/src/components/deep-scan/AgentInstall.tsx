import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { agentFleetApi, agentsApi, type AgentOverview, type CreatedEnrollmentToken, type EnrollmentToken } from '../../api/agents'
import { useI18n, type TranslationKey } from '../../i18n'
import { agentCommand, isServerUrl, maskToken } from '../../utils/agentCommand'
import { formatDayTime, formatRelativeTime, parseDateStr } from '../../utils/formatters'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import { Cell, CheckField, Choice, errorDetail, EVERY_DAY, Heading, Icon, Panel, ScheduleFields, scheduleValid, SelectField, Table, TextField, Two, type ScheduleValue } from '../ui/kit'
import { useSort } from '../ui/sorting'

const VALIDITIES = ['60', '1440', '10080', '43200', '129600', '525600', 'never'] as const
const ENROLLED_SHOWN = 8

function Step({ number, title, hint, children }: { number: number; title: string; hint?: string; children: ReactNode }) {
  return (
    <section className="flex gap-4">
      <span aria-hidden="true" className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-primary-dim text-sm font-bold text-accent">{number}</span>
      <div className="min-w-0 flex-1 space-y-3">
        <div>
          <h2 className="text-base font-semibold leading-7 text-text-base">{title}</h2>
          {hint && <p className="text-sm text-text-muted">{hint}</p>}
        </div>
        {children}
      </div>
    </section>
  )
}

export default function AgentInstall({ initialPlatform }: { initialPlatform: 'windows' | 'linux' }) {
  const { t, lang } = useI18n()
  const [platform, setPlatform] = useState(initialPlatform)
  const [reusable, setReusable] = useState(false)
  const [name, setName] = useState(() => t('ds_in_name_default', { date: new Date().toLocaleDateString(lang) }))
  const [validity, setValidity] = useState<typeof VALIDITIES[number]>('10080')
  const [schedule, setSchedule] = useState<ScheduleValue>({ mode: 'weekly', minutes: 60, days: EVERY_DAY, time: '05:00' })
  const [serverUrl, setServerUrl] = useState(() => window.location.origin)
  const [trustCertificate, setTrustCertificate] = useState(false)
  const [more, setMore] = useState(() => !isServerUrl(window.location.origin))
  const [created, setCreated] = useState<CreatedEnrollmentToken | null>(null)
  const [revealed, setRevealed] = useState(false)
  const [enrolled, setEnrolled] = useState<AgentOverview | null>(null)
  const [tokens, setTokens] = useState<EnrollmentToken[]>([])
  const [busy, setBusy] = useState(false)

  const validUrl = isServerUrl(serverUrl)
  const ready = validUrl && scheduleValid(schedule, 1440) && name.trim() !== ''
  const build = (token: string | null) => agentCommand({ platform, serverUrl, trustCertificate, schedule, token })
  const command = created && scheduleValid(schedule, 1440) ? build(created.token) : ''

  async function refresh() {
    try { setTokens((await agentsApi.listTokens()).data) } catch { toast.error(t('ds_load_failed')) }
  }
  useEffect(() => { void refresh() }, [])

  useEffect(() => {
    if (!created) { setEnrolled(null); return }
    let active = true
    const load = () => agentFleetApi.overview({ view: 'all', search: '', platform: '', segment_id: '', offset: 0, token_id: created.id }, { limit: ENROLLED_SHOWN })
      .then((data) => { if (active) setEnrolled(data) }).catch(() => {})
    void load()
    const timer = window.setInterval(load, 5000)
    return () => { active = false; window.clearInterval(timer) }
  }, [created])

  async function create() {
    setBusy(true)
    try {
      const result = (await agentsApi.createToken({ name: name.trim(), expires_in_minutes: validity === 'never' ? null : Number(validity), reusable })).data
      setCreated(result); setRevealed(false)
      await refresh()
    } catch (error) {
      toast.error(errorDetail(error) ?? t('ds_in_create_failed'))
    } finally { setBusy(false) }
  }

  async function copy(text: string) {
    try {
      await navigator.clipboard.writeText(text)
      toast.success(t('ds_in_copied'))
    } catch {
      setRevealed(true)
      toast.error(t('ds_in_copy_failed'))
    }
  }

  return (
    <div className="space-y-8">
      <div className="grid items-start gap-8 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div className="space-y-6">
          <Step number={1} title={t('ds_in_step_system')}>
            <div className="flex flex-wrap gap-3">
              <Choice title="Windows" hint={t('ds_in_windows_hint')} active={platform === 'windows'} onClick={() => setPlatform('windows')} />
              <Choice title="Linux" hint={t('ds_in_linux_hint')} active={platform === 'linux'} onClick={() => setPlatform('linux')} />
            </div>
          </Step>
          <Step number={2} title={t('ds_in_step_count')} hint={t('ds_in_count_hint')}>
            <div className="flex flex-wrap gap-3">
              <Choice title={t('ds_in_one')} hint={t('ds_in_one_hint')} active={!reusable} onClick={() => setReusable(false)} />
              <Choice title={t('ds_in_many')} hint={t('ds_in_many_hint')} active={reusable} onClick={() => setReusable(true)} />
            </div>
            <div className="flex flex-wrap gap-3">
              <TextField label={t('ds_in_name')} value={name} maxLength={128} wrapper="flex-[2_1_220px]" onChange={(event) => setName(event.target.value)} />
              <SelectField label={t('ds_in_valid')} value={validity} wrapper="flex-[1_1_140px]" onChange={(event) => setValidity(event.target.value as typeof validity)}
                options={VALIDITIES.map((value) => [value, t(`ds_in_valid_${value}` as TranslationKey)] as const)} />
            </div>
          </Step>
          <Step number={3} title={t('ds_in_step_schedule')} hint={t('ds_in_schedule_hint')}>
            <ScheduleFields value={schedule} max={1440} label={t('ds_sc_schedule')} timeHint={t('ds_ag_time_hint')} onChange={setSchedule} />
          </Step>
          <details className="border-t border-border pt-4 sm:ml-11" open={more} onToggle={(event) => setMore(event.currentTarget.open)}>
            <summary className="cursor-pointer text-sm font-semibold text-text-base">{t('ds_in_more')}</summary>
            <div className="mt-4 space-y-4">
              <TextField label={t('ds_in_url')} type="url" value={serverUrl} hint={t('ds_in_url_hint')} error={validUrl ? undefined : t('ds_in_url_invalid')} onChange={(event) => setServerUrl(event.target.value)} />
              <CheckField label={t('ds_in_trust')} hint={t('ds_in_trust_hint')} checked={trustCertificate} onChange={setTrustCertificate} />
            </div>
          </details>
        </div>

        <Panel className="space-y-5">
          <div className="space-y-3">
            <h2 className="text-base font-semibold text-text-base">{t('ds_in_command')}</h2>
            {!created ? <>
              <p className="text-sm text-text-muted">{t('ds_in_command_intro')}</p>
              {!validUrl && <p role="alert" className="text-sm text-warning">{t('ds_in_url_invalid')}</p>}
              <Button className="w-full justify-center" onClick={create} loading={busy} disabled={!ready}>{t('ds_in_create')}</Button>
            </> : <>
              <p className="text-sm text-text-muted">{t(platform === 'windows' ? 'ds_in_run_windows' : 'ds_in_run_linux')}</p>
              <pre data-testid="agent-command" className="max-h-64 overflow-y-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-background p-3.5 font-mono text-xs leading-relaxed text-text-base">{revealed ? command : maskToken(command, created.token)}</pre>
              <Button className="w-full justify-center" onClick={() => void copy(command)} disabled={!command}><Icon name="copy" />{t('ds_in_copy')}</Button>
              <div className="flex flex-wrap justify-between gap-2 text-sm">
                <button type="button" className="font-medium text-accent hover:underline" onClick={() => setRevealed((value) => !value)}>{t(revealed ? 'ds_in_hide' : 'ds_in_show')}</button>
                <button type="button" className="font-medium text-accent hover:underline disabled:opacity-50" onClick={create} disabled={busy || !ready}>{t('ds_in_create_again')}</button>
              </div>
              <p className="text-[13px] text-text-muted">{t('ds_in_once')}</p>
            </>}
          </div>
          {created && (
            <div className="space-y-2.5 border-t border-border pt-4" aria-live="polite">
              <h3 className="text-sm font-semibold text-text-base">{t('ds_in_enrolled')}</h3>
              {!enrolled?.items.length && <p className="text-[13px] text-text-muted">{t('ds_in_enrolled_none')}</p>}
              {enrolled?.items.map((item) => (
                <div key={item.agent_id} className="flex items-center gap-2.5 text-sm">
                  <Icon name="check" className="h-4 w-4 text-success" />
                  <Link to={`/devices/${item.device_id}`} className="min-w-0 flex-1 truncate text-text-base hover:underline">{item.name ?? item.device_id}</Link>
                  {item.enrolled_at && <span className="text-[13px] text-text-muted">{formatRelativeTime(item.enrolled_at, lang)}</span>}
                </div>
              ))}
              {enrolled && enrolled.item_total > enrolled.items.length && <p className="text-[13px] text-text-muted">{t('ds_in_enrolled_more', { count: enrolled.item_total - enrolled.items.length })}</p>}
            </div>
          )}
          <div className="space-y-2.5 border-t border-border pt-4">
            <h3 className="text-sm font-semibold text-text-base">{t('ds_in_existing')}</h3>
            <p className="text-[13px] text-text-muted">{t('ds_in_existing_hint')}</p>
            <Button size="sm" variant="outline" disabled={!validUrl} onClick={() => void copy(build(null))}><Icon name="copy" />{t('ds_in_existing_copy')}</Button>
            <p className="break-words text-[13px] text-text-muted">{t('ds_in_log', { path: platform === 'windows' ? 'C:\\ProgramData\\LanLensAgent\\agent.log' : '/var/log/lanlens-agent/agent.log' })}</p>
          </div>
        </Panel>
      </div>
      <TokenList tokens={tokens} onChanged={refresh} />
    </div>
  )
}

function TokenList({ tokens, onChanged }: { tokens: EnrollmentToken[]; onChanged: () => Promise<void> }) {
  const { t, lang } = useI18n()
  const [busy, setBusy] = useState(false)
  const sort = useSort()

  async function change(token: EnrollmentToken, remove: boolean) {
    const disablesAgent = !token.reusable && token.last_used_at !== null
    if (!remove && !window.confirm(t(disablesAgent ? 'ds_tk_disable_confirm' : 'ds_tk_revoke_confirm', { name: token.name }))) return
    setBusy(true)
    try {
      if (!token.revoked_at) await agentsApi.revokeToken(token.id)
      if (remove) await agentsApi.deleteRevokedToken(token.id)
      toast.success(t('ds_tk_done'))
    } catch (error) {
      toast.error(errorDetail(error) ?? t('ds_tk_failed'))
    } finally {
      setBusy(false)
      await onChanged()
    }
  }

  return (
    <section>
      <Heading title={t('ds_tk_title')} hint={t('ds_tk_hint')} />
      {tokens.length === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('ds_tk_none')}</p> : (
        <Table sort={sort} testId="token-table" columns={[{ sortKey: 'name', label: t('ds_tk_token') }, { sortKey: 'reusable', label: t('ds_tk_for') }, { sortKey: 'expires_at', label: t('ds_tk_until') }, { sortKey: 'used', label: t('ds_tk_used'), align: 'right' }, { sortKey: 'state', label: t('ds_state') }, { label: t('ds_tk_revoke'), hidden: true }]}>
          {sort.apply(tokens.map((token) => ({ token, expired: token.expires_at !== null && parseDateStr(token.expires_at).getTime() <= Date.now(), consumed: !token.reusable && token.last_used_at !== null })), {
            name: ({ token }) => token.name,
            reusable: ({ token }) => token.reusable,
            expires_at: ({ token }) => token.expires_at,
            used: ({ token, consumed }) => token.reusable ? token.usage_count : consumed ? 1 : 0,
            state: ({ token, expired, consumed }) => token.revoked_at ? 3 : consumed ? 1 : expired ? 2 : 0,
          }).map(({ token, expired, consumed }) => {
            // Removing an expired token must never disable the agent that used it.
            const remove = token.revoked_at !== null || (expired && !consumed)
            return (
              <tr key={token.id}>
                <Cell><Two title={token.name} sub={t('ds_tk_created', { time: formatDayTime(token.created_at, lang) })} /></Cell>
                <Cell>{t(token.reusable ? 'ds_in_many' : 'ds_in_one')}</Cell>
                <Cell>{token.expires_at ? formatDayTime(token.expires_at, lang) : t('ds_in_valid_never')}</Cell>
                <Cell align="right">{(token.reusable ? token.usage_count : consumed ? 1 : 0).toLocaleString(lang)}</Cell>
                <Cell>{token.revoked_at ? <Badge>{t('ds_tk_revoked')}</Badge> : consumed ? <Badge>{t('ds_tk_consumed')}</Badge> : expired ? <Badge>{t('ds_tk_expired')}</Badge> : <Badge variant="success">{t('ds_tk_valid')}</Badge>}</Cell>
                <Cell align="right"><button type="button" disabled={busy} aria-label={`${t(remove ? 'ds_tk_remove' : 'ds_tk_revoke')}: ${token.name}`} onClick={() => void change(token, remove)}
                  className={`text-sm font-medium hover:underline disabled:opacity-50 ${remove ? 'text-accent' : 'text-danger'}`}>{t(remove ? 'ds_tk_remove' : 'ds_tk_revoke')}</button></Cell>
              </tr>
            )
          })}
        </Table>
      )}
    </section>
  )
}
