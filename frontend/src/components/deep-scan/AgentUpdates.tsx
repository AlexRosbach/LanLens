import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { agentFleetApi, type AgentOverview, type AgentOverviewItem, type AgentReportingSettings } from '../../api/agents'
import { useI18n, type TranslationKey } from '../../i18n'
import { formatDayTime } from '../../utils/formatters'
import Button from '../ui/Button'
import { buttonLink, Cell, CheckField, deepScanLink, Heading, Icon, linkClass, Panel, Table, TextField, Two } from '../ui/kit'
import { useSort } from '../ui/sorting'

const HELP_SHOWN = 10
const ERRORS = ['download_failed', 'verification_failed', 'install_failed', 'restart_failed', 'rollback_failed', 'interrupted', 'unsupported', 'configuration_failed']

/** The running distribution, agents that are stuck, and starting a new one. */
export default function AgentUpdates({ overview, onChanged }: { overview: AgentOverview; onChanged: () => Promise<void> }) {
  const { t, lang } = useI18n()
  const [settings, setSettings] = useState<AgentReportingSettings | null>(null)
  const [parallel, setParallel] = useState('')
  const [batch, setBatch] = useState('')
  const [retryFailed, setRetryFailed] = useState(false)
  const [help, setHelp] = useState<{ items: AgentOverviewItem[]; total: number }>({ items: [], total: 0 })
  const [busy, setBusy] = useState(false)
  const helpSort = useSort(), versionSort = useSort()
  const number = (value: number) => value.toLocaleString(lang)

  useEffect(() => {
    agentFleetApi.getSettings().then((data) => { setSettings(data); setParallel(String(data.max_parallel_updates)) }).catch(() => toast.error(t('agent_load_failed')))
  }, [])

  const { updates } = overview
  const failures = updates.failed + updates.rolled_back
  useEffect(() => {
    if (failures + updates.manual === 0) { setHelp({ items: [], total: 0 }); return }
    let active = true
    const query = { search: '', platform: '', segment_id: '', offset: 0 }
    Promise.all([
      failures ? agentFleetApi.overview({ ...query, view: 'update_failed' }, { limit: HELP_SHOWN }) : null,
      updates.manual ? agentFleetApi.overview({ ...query, view: 'update_manual' }, { limit: HELP_SHOWN }) : null,
    ]).then(([failed, manual]) => {
      // An agent can be in both lists.
      const items = [...new Map([...(failed?.items ?? []), ...(manual?.items ?? [])].map((item) => [item.agent_id, item])).values()]
      if (active) setHelp({ items: items.slice(0, HELP_SHOWN), total: (failed?.item_total ?? 0) + (manual?.item_total ?? 0) })
    }).catch(() => {})
    return () => { active = false }
  }, [overview])

  const version = [...new Set([overview.available?.windows?.version, overview.available?.linux?.version].filter(Boolean))].join(' / ')
  const working = updates.downloading + updates.installing
  const current = Math.max(0, overview.agents - updates.outdated)
  const stuck = Math.min(updates.outdated, failures + updates.manual)
  const open = Math.max(0, updates.outdated - working - updates.queued - stuck)
  const rolling = working + updates.queued > 0
  const parallelNumber = Number(parallel)
  const parallelValid = Number.isInteger(parallelNumber) && parallelNumber >= 1 && parallelNumber <= 200
  const batchValid = batch.trim() === '' || (Number.isInteger(Number(batch)) && Number(batch) >= 1)

  async function act(action: () => Promise<string>) {
    setBusy(true)
    try { toast.success(await action()); await onChanged().catch(() => {}) } catch { toast.error(t('agent_update_failed')) } finally { setBusy(false) }
  }
  const start = () => {
    if (!settings || !window.confirm(t('agent_update_confirm'))) return
    void act(async () => {
      if (settings.max_parallel_updates !== parallelNumber) setSettings(await agentFleetApi.saveSettings({ ...settings, max_parallel_updates: parallelNumber }))
      const result = await agentFleetApi.startUpdates({ limit: batch.trim() ? Number(batch) : null, retry_failed: retryFailed })
      return t('agent_update_result', { queued: result.queued, manual: result.manual, failed: result.failed_before })
    })
  }
  const stop = () => void act(async () => t('agent_update_cancelled_count', { count: (await agentFleetApi.cancelUpdates()).cancelled }))
  const retry = (item: AgentOverviewItem) => void act(async () => {
    const result = await agentFleetApi.updateSelected([item.agent_id])
    return t('agent_update_selected_result', { queued: result.queued, current: result.current + result.active, manual: result.manual })
  })

  const versions = new Map<string, { windows: number; linux: number; total: number }>()
  for (const entry of overview.versions ?? []) {
    const row = versions.get(entry.version ?? '') ?? { windows: 0, linux: 0, total: 0 }
    if (entry.platform === 'windows' || entry.platform === 'linux') row[entry.platform] += entry.agents
    row.total += entry.agents
    versions.set(entry.version ?? '', row)
  }
  const segments = [
    [current, 'bg-primary', t('ds_up_current')], [working, 'bg-accent', t('ds_up_working')], [updates.queued, 'bg-text-muted', t('ds_up_queued')],
    [open, 'bg-text-subtle', t('ds_up_open')], [stuck, 'bg-danger', t('ds_up_help')],
  ] as const

  return (
    <div className="space-y-7">
      <Panel className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-text-base">{updates.outdated === 0 ? t('ds_up_all_current') : t(rolling ? 'ds_up_rolling' : 'ds_up_available', { version })}</h2>
            <p className="mt-1 text-sm text-text-muted">{t('ds_up_status', { current: number(current), total: number(overview.agents), limit: settings?.max_parallel_updates ?? '–' })}</p>
          </div>
          {updates.queued > 0 && <Button variant="outline" onClick={stop} disabled={busy}>{t('ds_up_stop')}</Button>}
        </div>
        <div role="img" aria-label={segments.filter(([count]) => count > 0).map(([count, , label]) => `${number(count)} ${label}`).join(', ')} className="flex h-3 gap-0.5 overflow-hidden rounded-full">
          {segments.map(([count, color]) => count > 0 && <span key={color} className={`min-w-2 ${color}`} style={{ flexGrow: count }} />)}
        </div>
        <div className="flex flex-wrap gap-x-7 gap-y-2">
          {segments.map(([count, color, label]) => (
            <span key={label} className="flex items-center gap-2 text-[13px] text-text-muted"><span aria-hidden="true" className={`h-2.5 w-2.5 rounded-sm ${color}`} />{label}<strong className="tabular-nums text-text-base">{number(count)}</strong></span>
          ))}
        </div>
      </Panel>

      {help.items.length > 0 && (
        <section>
          <Heading title={t('ds_up_help')} hint={t('ds_up_help_hint')} />
          <Table sort={helpSort} testId="agent-update-help" columns={[{ sortKey: 'name', label: t('col_device') }, { sortKey: 'problem', label: t('ds_up_what') }, { sortKey: 'since', label: t('ds_up_since') }, { label: t('ds_retry'), hidden: true }]}>
            {helpSort.apply(help.items, {
              name: (item) => item.name ?? String(item.device_id),
              problem: (item) => !item.update_capable ? t('ds_up_too_old') : t(item.update_status === 'rolled_back' ? 'ds_up_rolled_back' : 'ds_up_failed'),
              since: (item) => item.update_capable ? item.update_updated_at : null,
            }).map((item) => {
              const manual = !item.update_capable
              const error = item.update_error && ERRORS.includes(item.update_error) ? item.update_error : 'other'
              const system = item.platform === 'windows' ? 'Windows' : item.platform === 'linux' ? 'Linux' : null
              return (
                <tr key={item.agent_id}>
                  <Cell><Two title={item.name ?? item.device_id} to={`/devices/${item.device_id}`} sub={[system, item.ip_address].filter(Boolean).join(' · ')} /></Cell>
                  <Cell>{manual ? <Two title={t('ds_up_too_old')} sub={t('ds_up_too_old_hint', { version: item.version ?? t('ds_up_unknown') })} />
                    : <Two title={t(item.update_status === 'rolled_back' ? 'ds_up_rolled_back' : 'ds_up_failed')} sub={t(`ds_err_${error}` as TranslationKey)} />}</Cell>
                  <Cell>{!manual && item.update_updated_at ? formatDayTime(item.update_updated_at, lang) : '–'}</Cell>
                  <Cell align="right">{manual
                    ? <Link className={buttonLink.outline} to={deepScanLink({ tab: 'agents', view: 'install', platform: item.platform === 'linux' ? 'linux' : 'windows' })}>{t('ds_up_show_command')}</Link>
                    : <Button size="sm" variant="outline" disabled={busy} aria-label={`${t('ds_retry')}: ${item.name ?? item.device_id}`} onClick={() => retry(item)}>{t('ds_retry')}</Button>}</Cell>
                </tr>
              )
            })}
          </Table>
          {help.total > help.items.length && <p className="mt-2 text-sm text-text-muted">{t('ds_up_help_more', { count: number(help.total - help.items.length) })}{' '}<Link className={linkClass} to={deepScanLink({ tab: 'agents', state: failures ? 'update_failed' : 'update_manual' })}>{t('ds_ov_agents_open')}</Link></p>}
        </section>
      )}

      <div className="grid items-start gap-6 lg:grid-cols-2">
        <section>
          <Heading title={t('ds_up_versions')} />
          <Table sort={versionSort} minWidth={320} columns={[{ sortKey: 'name', label: t('agent_col_version') }, { sortKey: 'windows', label: 'Windows', align: 'right' }, { sortKey: 'linux', label: 'Linux', align: 'right' }, { sortKey: 'total', label: t('ds_up_total'), align: 'right' }]}>
            {versionSort.apply([...versions].map(([name, row]) => ({ name, ...row }))).map(({ name, ...row }) => (
              <tr key={name}><Cell className="font-semibold">{name || t('ds_up_unknown')}</Cell><Cell align="right">{number(row.windows)}</Cell><Cell align="right">{number(row.linux)}</Cell><Cell align="right">{number(row.total)}</Cell></tr>
            ))}
          </Table>
        </section>
        <Panel className="space-y-4">
          <div>
            <h2 className="text-base font-semibold text-text-base">{t('ds_up_new')}</h2>
            <p className="mt-0.5 text-sm text-text-muted">{t('ds_up_new_hint')}</p>
          </div>
          <div className="flex flex-wrap gap-3">
            <TextField label={t('ds_up_batch')} hint={t('ds_up_batch_hint')} type="number" min={1} value={batch} wrapper="flex-[1_1_180px]" onChange={(event) => setBatch(event.target.value)} />
            <TextField label={t('ds_up_parallel')} hint={t('ds_up_parallel_hint')} type="number" min={1} max={200} value={parallel} wrapper="flex-[1_1_180px]"
              error={!settings || parallelValid ? undefined : t('agent_range_error', { min: 1, max: 200 })} onChange={(event) => setParallel(event.target.value)} />
          </div>
          <CheckField label={t('ds_up_retry')} checked={retryFailed} onChange={setRetryFailed} />
          <Button onClick={start} loading={busy} disabled={!settings || !parallelValid || !batchValid || updates.outdated === 0}><Icon name="refresh" />{t('ds_up_start')}</Button>
        </Panel>
      </div>
    </div>
  )
}
