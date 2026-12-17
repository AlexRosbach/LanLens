import { useCallback, useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import {
  agentFleetApi, type AgentListQuery, type AgentOverview, type AgentReportingSettings,
} from '../../api/agents'
import { useI18n } from '../../i18n'
import Button from '../ui/Button'
import Card from '../ui/Card'
import Input from '../ui/Input'
import InstalledAgents, { AGENTS_PER_PAGE, formatDuration } from './InstalledAgents'

const REFRESH_MS = 15000
type NumberField = Exclude<keyof AgentReportingSettings, 'enabled'>

const RANGES: Record<NumberField, [number, number]> = {
  max_overall: [1, 200],
  max_per_location: [1, 200],
  start_delay_seconds: [0, 600],
  lease_minutes: [5, 60],
  max_retry_minutes: [5, 240],
  max_parallel_updates: [1, 200],
}

/** Duration of one complete round, and whether the limits can keep up with the schedules. */
export function estimateRound(overview: AgentOverview, settings: Pick<AgentReportingSettings, 'max_overall' | 'max_per_location'>) {
  const average = overview.average_report_seconds
  let rounds = Math.ceil(overview.agents / Math.max(1, settings.max_overall))
  let overloaded = overview.locations.reduce((sum, item) => sum + item.reports_per_second, 0) * average > settings.max_overall
  for (const location of overview.locations) {
    const limit = Math.max(1, location.own_limit ?? settings.max_per_location)
    rounds = Math.max(rounds, Math.ceil(location.agents / limit))
    if (location.reports_per_second * average > limit) overloaded = true
  }
  return { seconds: rounds * average, overloaded }
}

export default function AgentManagement({ onShowInstall }: { onShowInstall: () => void }) {
  const { t } = useI18n()
  const [settings, setSettings] = useState<AgentReportingSettings | null>(null)
  const [overview, setOverview] = useState<AgentOverview | null>(null)
  const [query, setQuery] = useState<AgentListQuery>({ view: 'all', search: '', platform: '', segment_id: '', offset: 0 })
  const [batch, setBatch] = useState('')
  const [saving, setSaving] = useState(false)
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    setOverview(await agentFleetApi.overview(query, { limit: AGENTS_PER_PAGE }))
  }, [query])

  useEffect(() => {
    agentFleetApi.getSettings().then(setSettings).catch(() => toast.error(t('agent_load_failed')))
  }, [])

  useEffect(() => {
    let active = true
    const load = () => agentFleetApi.overview(query, { limit: AGENTS_PER_PAGE }).then((data) => { if (active) setOverview(data) }).catch(() => {})
    void load()
    const timer = window.setInterval(load, REFRESH_MS)
    return () => { active = false; window.clearInterval(timer) }
  }, [query])

  if (!settings) return null
  const invalid = (Object.keys(RANGES) as NumberField[]).some((field) =>
    !Number.isInteger(settings[field]) || settings[field] < RANGES[field][0] || settings[field] > RANGES[field][1])

  async function save() {
    if (!settings || invalid) return
    setSaving(true)
    try {
      setSettings(await agentFleetApi.saveSettings(settings))
      toast.success(t('agent_saved'))
      await refresh().catch(() => {})
    } catch {
      toast.error(t('save_failed'))
    } finally {
      setSaving(false)
    }
  }

  async function startUpdates(retryFailed: boolean) {
    const limit = batch.trim() ? Number(batch) : null
    if (limit !== null && (!Number.isInteger(limit) || limit < 1)) return
    if (!window.confirm(t('agent_update_confirm'))) return
    setBusy(true)
    try {
      const result = await agentFleetApi.startUpdates({ limit, retry_failed: retryFailed })
      toast.success(t('agent_update_result', { queued: result.queued, manual: result.manual, failed: result.failed_before }))
      await refresh().catch(() => {})
    } catch {
      toast.error(t('agent_update_failed'))
    } finally {
      setBusy(false)
    }
  }

  async function cancelUpdates() {
    setBusy(true)
    try {
      const result = await agentFleetApi.cancelUpdates()
      toast.success(t('agent_update_cancelled_count', { count: result.cancelled }))
      await refresh().catch(() => {})
    } catch {
      toast.error(t('agent_update_failed'))
    } finally {
      setBusy(false)
    }
  }

  const field = (name: NumberField, label: string, hint: string) => (
    <Input
      label={label}
      hint={hint}
      type="number"
      min={RANGES[name][0]}
      max={RANGES[name][1]}
      value={String(settings[name])}
      disabled={name !== 'max_parallel_updates' && !settings.enabled}
      onChange={(event) => setSettings({ ...settings, [name]: event.target.value === '' ? 0 : Number(event.target.value) })}
      error={Number.isInteger(settings[name]) && settings[name] >= RANGES[name][0] && settings[name] <= RANGES[name][1]
        ? undefined : t('agent_range_error', { min: RANGES[name][0], max: RANGES[name][1] })}
    />
  )

  const round = overview && overview.agents > 0 ? estimateRound(overview, settings) : null
  const pendingUpdates = overview ? overview.updates.queued + overview.updates.downloading + overview.updates.installing : 0
  const failedUpdates = overview ? overview.updates.failed + overview.updates.rolled_back : 0

  return (
    <div className="space-y-4" data-testid="agent-management">
      {overview && <InstalledAgents overview={overview} query={query} onQuery={setQuery} onChanged={refresh} />}

      <Card>
        <h2 className="text-lg font-semibold text-text-base mb-1">{t('agent_updates_title')}</h2>
        <p className="text-sm text-text-subtle mb-4">{t('agent_updates_hint')}</p>
        {overview && (
          <p className="mb-4 text-sm text-text-muted">
            {t('agent_updates_summary', { outdated: overview.updates.outdated, pending: pendingUpdates, failed: failedUpdates })}
          </p>
        )}
        {overview && overview.updates.manual > 0 && (
          <p className="mb-4 text-xs text-warning">
            {t('agent_update_manual_hint', { count: overview.updates.manual })}{' '}
            <button type="button" onClick={onShowInstall} className="underline">{t('agent_update_manual_link')}</button>
          </p>
        )}
        <div className="grid gap-4 md:grid-cols-2">
          {field('max_parallel_updates', t('agent_max_updates'), t('agent_max_updates_hint'))}
          <Input label={t('agent_update_batch')} hint={t('agent_update_batch_hint')} type="number" min={1} value={batch}
            onChange={(event) => setBatch(event.target.value)} />
        </div>
        <div className="mt-4 flex flex-wrap gap-2">
          <Button onClick={() => startUpdates(false)} loading={busy} disabled={!overview || overview.updates.outdated === 0}>{t('agent_update_start')}</Button>
          {failedUpdates > 0 && <Button variant="outline" onClick={() => startUpdates(true)} disabled={busy}>{t('agent_update_retry')}</Button>}
          {overview && overview.updates.queued > 0 && <Button variant="outline" onClick={cancelUpdates} disabled={busy}>{t('agent_update_stop')}</Button>}
          <Button variant="ghost" onClick={save} loading={saving} disabled={invalid}>{t('save_changes')}</Button>
        </div>
      </Card>

      <Card>
        <h2 className="text-lg font-semibold text-text-base mb-1">{t('agent_reporting_title')}</h2>
        <p className="text-sm text-text-subtle mb-4">{t('agent_reporting_hint')}</p>
        <label className="flex items-center gap-2 text-sm text-text-base mb-4">
          <input type="checkbox" checked={settings.enabled} onChange={(event) => setSettings({ ...settings, enabled: event.target.checked })} />
          {t('agent_reporting_enabled')}
        </label>
        <div className="grid gap-4 md:grid-cols-2">
          {field('max_overall', t('agent_max_overall'), t('agent_max_overall_hint'))}
          {field('max_per_location', t('agent_max_per_location'), t('agent_max_per_location_hint'))}
          {field('start_delay_seconds', t('agent_start_delay'), t('agent_start_delay_hint'))}
          {field('lease_minutes', t('agent_lease_minutes'), t('agent_lease_minutes_hint'))}
          {field('max_retry_minutes', t('agent_retry_minutes'), t('agent_retry_minutes_hint'))}
        </div>
        {overview && round && settings.enabled && !invalid && (
          <div className="mt-4 rounded-lg border border-border bg-surface2 p-3 text-sm" data-testid="agent-round-estimate">
            <p className="font-medium text-text-base">{t('agent_round_value', { duration: formatDuration(round.seconds), agents: overview.agents })}</p>
            <p className="text-xs text-text-subtle">
              {t(overview.average_measured ? 'agent_basis_measured' : 'agent_basis_assumed', { seconds: overview.average_report_seconds })}
            </p>
            {round.overloaded && <p role="alert" className="mt-1 text-xs text-warning">{t('agent_round_overload')}</p>}
          </div>
        )}
        <div className="mt-4"><Button onClick={save} loading={saving} disabled={invalid}>{t('save_changes')}</Button></div>
        {overview && overview.agents > 0 && (
          <div className="mt-4 overflow-x-auto">
            <table className="min-w-full text-left text-xs">
              <thead className="text-text-subtle"><tr>
                <th className="px-2 py-1 font-medium">{t('agent_col_location')}</th><th className="px-2 py-1 font-medium">{t('agents_settings_tab')}</th>
                <th className="px-2 py-1 font-medium">{t('agent_state_running')}</th><th className="px-2 py-1 font-medium">{t('agent_state_waiting')}</th>
                <th className="px-2 py-1 font-medium">{t('agent_col_limit')}</th>
              </tr></thead>
              <tbody className="divide-y divide-border">
                {overview.locations.map((location) => (
                  <tr key={location.segment_id ?? 'none'}>
                    <td className="px-2 py-1 text-text-base">{location.name ?? t('agent_unassigned')}</td><td className="px-2 py-1">{location.agents}</td>
                    <td className="px-2 py-1">{location.running}</td><td className="px-2 py-1">{location.waiting}</td>
                    <td className="px-2 py-1">{location.own_limit ?? settings.max_per_location}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}
