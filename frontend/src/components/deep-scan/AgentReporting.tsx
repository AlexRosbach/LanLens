import { useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import { agentFleetApi, type AgentOverview, type AgentReportingSettings } from '../../api/agents'
import { segmentsApi } from '../../api/segments'
import { useI18n } from '../../i18n'
import Button from '../ui/Button'
import { formatDuration } from './InstalledAgents'
import { Cell, Heading, Panel, Table, TextField, Toggle } from '../ui/kit'
import { useSort } from '../ui/sorting'

type NumberField = Exclude<keyof AgentReportingSettings, 'enabled' | 'max_parallel_updates'>
const RANGES: Record<NumberField, [number, number]> = {
  max_overall: [1, 200], max_per_location: [1, 200], start_delay_seconds: [0, 600], lease_minutes: [5, 60], max_retry_minutes: [5, 240],
}
const inRange = (value: number, [min, max]: [number, number]) => Number.isInteger(value) && value >= min && value <= max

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

export default function AgentReporting({ overview, onChanged }: { overview: AgentOverview; onChanged: () => Promise<void> }) {
  const { t, lang } = useI18n()
  const [saved, setSaved] = useState<AgentReportingSettings | null>(null)
  const [settings, setSettings] = useState<AgentReportingSettings | null>(null)
  // Changed limits per segment as entered; empty means the default limit.
  const [limits, setLimits] = useState<Record<number, string>>({})
  const [saving, setSaving] = useState(false)
  const sort = useSort()

  useEffect(() => {
    agentFleetApi.getSettings().then((data) => { setSaved(data); setSettings(data) }).catch(() => toast.error(t('agent_load_failed')))
  }, [])
  if (!settings || !saved) return <p className="text-sm text-text-muted">{t('loading')}</p>

  const limitValid = (text: string) => text.trim() === '' || inRange(Number(text), [1, 200])
  const changedLimits = overview.locations.filter((item) => item.segment_id !== null && item.segment_id in limits && limits[item.segment_id].trim() !== String(item.own_limit ?? ''))
  const invalid = (Object.keys(RANGES) as NumberField[]).some((name) => !inRange(settings[name], RANGES[name])) || changedLimits.some((item) => !limitValid(limits[item.segment_id as number]))
  const settingsChanged = JSON.stringify(settings) !== JSON.stringify(saved)
  const dirty = settingsChanged || changedLimits.length > 0

  async function save() {
    if (!settings || invalid) return
    setSaving(true)
    try {
      if (settingsChanged) {
        const result = await agentFleetApi.saveSettings(settings)
        setSaved(result); setSettings(result)
      }
      for (const item of changedLimits) {
        const id = item.segment_id as number
        await segmentsApi.update(id, { agent_report_limit: limits[id].trim() ? Number(limits[id]) : null })
      }
      await onChanged().catch(() => {})
      setLimits({})
      toast.success(t('agent_saved'))
    } catch {
      toast.error(t('save_failed'))
    } finally {
      setSaving(false)
    }
  }

  const field = (name: NumberField, label: string, hint: string) => (
    <TextField label={label} hint={hint} type="number" min={RANGES[name][0]} max={RANGES[name][1]} value={Number.isNaN(settings[name]) ? '' : settings[name]} disabled={!settings.enabled} wrapper="flex-[1_1_220px]"
      onChange={(event) => setSettings({ ...settings, [name]: event.target.value === '' ? NaN : Number(event.target.value) })}
      error={inRange(settings[name], RANGES[name]) ? undefined : t('agent_range_error', { min: RANGES[name][0], max: RANGES[name][1] })} />
  )
  // The estimate follows the entered values before they are saved.
  const draft: AgentOverview = { ...overview, locations: overview.locations.map((item) => {
    const text = item.segment_id === null ? undefined : limits[item.segment_id]
    return text === undefined || !limitValid(text) ? item : { ...item, own_limit: text.trim() ? Number(text) : null }
  }) }
  const round = overview.agents > 0 && settings.enabled && !invalid ? estimateRound(draft, settings) : null

  return (
    <div className="space-y-7">
      <div className="grid gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Panel className="space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-text-base">{t('agent_reporting_enabled')}</h2>
              <p className="mt-1 text-sm text-text-muted">{t('ds_rp_hint')}</p>
            </div>
            <Toggle label={t('agent_reporting_enabled')} checked={settings.enabled} onChange={(enabled) => setSettings({ ...settings, enabled })} />
          </div>
          <div className="flex flex-wrap gap-3">
            {field('max_overall', t('ds_rp_overall'), t('ds_rp_overall_hint'))}
            {field('max_per_location', t('ds_rp_location'), t('ds_rp_location_hint'))}
          </div>
        </Panel>
        <Panel className="flex flex-col justify-center">
          {round ? <div data-testid="agent-round-estimate">
            <p className="text-sm text-text-muted">{t('ds_rp_round')}</p>
            <p className="my-1.5 text-4xl font-bold tracking-tight text-text-base">{formatDuration(round.seconds)}</p>
            <p className="text-sm text-text-muted">{t(overview.average_measured ? 'ds_rp_basis_measured' : 'ds_rp_basis_assumed', { agents: overview.agents.toLocaleString(lang), seconds: overview.average_report_seconds })}{!round.overloaded && ` ${t('ds_rp_fits')}`}</p>
            {round.overloaded && <p role="alert" className="mt-2 text-sm text-warning">{t('agent_round_overload')}</p>}
          </div> : <p className="text-sm text-text-muted">{overview.agents === 0 ? t('ds_ov_no_agents') : '–'}</p>}
        </Panel>
      </div>
      {overview.counts.not_capable > 0 && <p className="text-sm text-warning">{t('ds_rp_old_agents', { count: overview.counts.not_capable })}</p>}

      {overview.locations.length > 0 && (
        <section>
          <Heading title={t('ds_rp_locations')} hint={t('ds_rp_locations_hint')} />
          <Table sort={sort} testId="agent-locations" columns={[{ sortKey: 'name', label: t('agent_col_location') }, { sortKey: 'agents', label: t('ds_tab_agents'), align: 'right' }, { sortKey: 'running', label: t('ds_rp_running'), align: 'right' }, { sortKey: 'waiting', label: t('ds_rp_waiting'), align: 'right' }, { sortKey: 'own_limit', label: t('ds_rp_limit'), className: 'w-72' }]}>
            {sort.apply(overview.locations, { name: (item) => item.name ?? t('agent_unassigned') }).map((item) => {
              const id = item.segment_id, name = item.name ?? t('agent_unassigned')
              const text = id === null ? '' : limits[id] ?? String(item.own_limit ?? '')
              const fallback = Number.isNaN(settings.max_per_location) ? '–' : settings.max_per_location
              return (
                <tr key={id ?? 'none'}>
                  <Cell className="font-semibold">{name}</Cell>
                  <Cell align="right">{item.agents.toLocaleString(lang)}</Cell><Cell align="right">{item.running}</Cell><Cell align="right">{item.waiting}</Cell>
                  <Cell>{id === null ? <span className="text-text-muted">{t('ds_rp_default', { limit: fallback })}</span> : (
                    <div className="flex items-center gap-2.5">
                      <TextField label={t('ds_rp_limit_for', { name })} hideLabel type="number" min={1} max={200} placeholder={String(fallback)} value={text} disabled={!settings.enabled} wrapper="w-24"
                        aria-invalid={!limitValid(text)} className={limitValid(text) ? '' : 'border-danger'} onChange={(event) => setLimits({ ...limits, [id]: event.target.value })} />
                      {text.trim() === '' && <span className="text-[13px] text-text-muted">{t('ds_rp_empty_default')}</span>}
                      {!limitValid(text) && <span className="text-[13px] text-danger">1–200</span>}
                    </div>
                  )}</Cell>
                </tr>
              )
            })}
          </Table>
        </section>
      )}

      <Panel className="space-y-4">
        <div>
          <h2 className="text-base font-semibold text-text-base">{t('ds_rp_advanced')}</h2>
          <p className="mt-0.5 text-sm text-text-muted">{t('ds_rp_advanced_hint')}</p>
        </div>
        <div className="flex flex-wrap gap-3">
          {field('start_delay_seconds', t('ds_rp_delay'), t('ds_rp_delay_hint'))}
          {field('lease_minutes', t('ds_rp_lease'), t('ds_rp_lease_hint'))}
          {field('max_retry_minutes', t('ds_rp_retry'), t('ds_rp_retry_hint'))}
        </div>
      </Panel>
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={save} loading={saving} disabled={!dirty || invalid}>{t('save_changes')}</Button>
        <Button variant="outline" disabled={!dirty || saving} onClick={() => { setSettings(saved); setLimits({}) }}>{t('ds_discard')}</Button>
      </div>
    </div>
  )
}
