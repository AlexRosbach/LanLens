import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { agentFleetApi, type AgentListQuery, type AgentOverview, type AgentOverviewItem, type AgentSchedule } from '../../api/agents'
import { useI18n } from '../../i18n'
import { formatRelativeTime } from '../../utils/formatters'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import Card from '../ui/Card'
import Modal from '../ui/Modal'

export const AGENTS_PER_PAGE = 50
const VIEWS = ['all', 'waiting', 'running', 'failed', 'outdated', 'updating', 'update_failed', 'not_capable', 'local', 'revoked'] as const
const TIME = /^([01]\d|2[0-3]):[0-5]\d$/

export function formatDuration(seconds: number): string {
  const minutes = Math.max(1, Math.round(seconds / 60))
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`
}

// 1 January 2024 was a Monday; weekday 0 is Monday in the agent schedule.
const weekday = (index: number, lang: string, style: 'short' | 'long' = 'short') =>
  new Date(2024, 0, 1 + index).toLocaleDateString(lang, { weekday: style })

interface Props {
  overview: AgentOverview
  query: AgentListQuery
  onQuery: (query: AgentListQuery) => void
  onChanged: () => Promise<void>
}

/** Every registered agent: filter, select, change one or many. */
export default function InstalledAgents({ overview, query, onQuery, onChanged }: Props) {
  const { t, lang } = useI18n()
  const [search, setSearch] = useState(query.search)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [editing, setEditing] = useState<{ ids: string[]; agent?: AgentOverviewItem } | null>(null)
  const [busy, setBusy] = useState(false)
  const latestQuery = useRef(query)
  latestQuery.current = query

  function filter(change: Partial<AgentListQuery>) {
    // A selection always belongs to the list it was made in.
    setSelected(new Set())
    onQuery({ ...latestQuery.current, ...change, offset: 0 })
  }
  useEffect(() => {
    if (search === query.search) return
    const timer = window.setTimeout(() => filter({ search }), 300)
    return () => window.clearTimeout(timer)
  }, [search, query.search])

  useEffect(() => {
    // The last page can disappear after a change or while agents report.
    if (query.offset > 0 && overview.items.length === 0) onQuery({ ...query, offset: 0 })
  }, [overview, query])

  const viewLabels: Record<typeof VIEWS[number], string> = {
    all: t('agent_view_all'), waiting: t('agent_state_waiting'), running: t('agent_state_running'), failed: t('agent_state_failed'),
    outdated: t('agent_view_outdated'), updating: t('agent_view_updating'), update_failed: t('agent_view_update_failed'),
    not_capable: t('agent_view_not_capable'), local: t('agent_view_local'), revoked: t('agent_view_revoked'),
  }
  const pageIds = overview.items.filter((item) => !item.revoked).map((item) => item.agent_id)
  const pageSelected = pageIds.length > 0 && pageIds.every((id) => selected.has(id))

  function toggle(ids: string[], on: boolean) {
    setSelected((current) => {
      const next = new Set(current)
      ids.forEach((id) => { if (on) next.add(id); else next.delete(id) })
      return next
    })
  }

  async function selectAll() {
    const requested = query
    setBusy(true)
    try {
      const result = await agentFleetApi.overview({ ...requested, offset: 0 }, { limit: 1, include_ids: true })
      if (latestQuery.current.view === requested.view && latestQuery.current.search === requested.search
        && latestQuery.current.platform === requested.platform && latestQuery.current.segment_id === requested.segment_id) {
        setSelected(new Set(result.matching_ids ?? []))
      }
    } catch {
      toast.error(t('agent_action_failed'))
    } finally {
      setBusy(false)
    }
  }

  async function run(action: () => Promise<string>) {
    setBusy(true)
    try {
      toast.success(await action())
      setEditing(null)
      setSelected(new Set())
      await onChanged().catch(() => {})
    } catch {
      toast.error(t('agent_action_failed'))
    } finally {
      setBusy(false)
    }
  }

  const saveSchedule = (ids: string[], schedule: AgentSchedule) => run(async () => {
    const result = await agentFleetApi.setSchedules(ids, schedule)
    return t('agent_schedule_result', { changed: result.changed, local: result.local, unavailable: result.unavailable })
  })
  const update = (ids: string[]) => {
    if (!window.confirm(t('agent_update_selected_confirm', { count: ids.length }))) return
    void run(async () => {
      const result = await agentFleetApi.updateSelected(ids)
      return t('agent_update_selected_result', { queued: result.queued, current: result.current + result.active, manual: result.manual })
    })
  }
  const revoke = (ids: string[], name?: string) => {
    if (!window.confirm(name ? t('agent_revoke_one_confirm', { name }) : t('agent_revoke_confirm', { count: ids.length }))) return
    void run(async () => t('agent_revoke_result', { count: (await agentFleetApi.revokeSelected(ids)).revoked }))
  }

  const scheduleText = (item: AgentOverviewItem) => item.schedule.mode === 'weekly'
    ? `${item.schedule.days.length === 7 ? t('agent_every_day') : item.schedule.days.map((day) => weekday(day, lang)).join(', ')} · ${item.schedule.time ?? '—'}`
    : t('agent_every_minutes', { minutes: item.schedule.interval_minutes ?? '—' })

  const stateLabel = (item: AgentOverviewItem) => {
    if (item.revoked) return <Badge variant="danger">{t('agent_view_revoked')}</Badge>
    if (item.state === 'waiting') return <Badge variant="warning">{t('agent_state_waiting')}{item.position ? ` · #${item.position}` : ''}</Badge>
    if (item.state === 'running') return <Badge variant="primary">{t('agent_state_running')}</Badge>
    if (item.state === 'failed') return <Badge variant="danger">{t('agent_state_failed')}</Badge>
    return <Badge variant="muted">{t('agent_state_idle')}</Badge>
  }
  const updateLabels: Record<string, string> = {
    queued: t('agent_update_queued'), downloading: t('agent_update_downloading'), installing: t('agent_update_installing'),
    failed: t('agent_view_update_failed'), rolled_back: t('agent_update_rolled_back'),
  }
  const updateLabel = (item: AgentOverviewItem) => {
    if (item.revoked) return '—'
    if (item.update_status && item.update_status in updateLabels) {
      const failed = item.update_status === 'failed' || item.update_status === 'rolled_back'
      return (
        <div>
          <Badge variant={failed ? 'danger' : 'primary'}>{updateLabels[item.update_status]}</Badge>
          <p className="mt-1 text-text-subtle">
            {item.update_target}{item.update_error ? ` · ${item.update_error.replace(/_/g, ' ')}` : ''}
            {item.update_updated_at ? ` · ${formatRelativeTime(item.update_updated_at, lang)}` : ''}
          </p>
        </div>
      )
    }
    if (!item.outdated) return <Badge variant="success">{t('agent_update_current')}</Badge>
    return <Badge variant="warning">{item.update_capable ? t('agent_view_outdated') : t('agent_update_manual')}</Badge>
  }

  const page = Math.floor(query.offset / AGENTS_PER_PAGE) + 1
  const pages = Math.max(1, Math.ceil(overview.item_total / AGENTS_PER_PAGE))
  const ids = [...selected]

  return (
    <Card>
      <h2 className="text-lg font-semibold text-text-base mb-1">{t('agent_installed_title')}</h2>
      <p className="text-sm text-text-subtle mb-3">{t('agent_installed_hint')}</p>
      <p className="mb-3 text-sm text-text-muted" data-testid="agent-counts">
        {t('agent_counts', { agents: overview.agents, running: overview.counts.running, waiting: overview.counts.waiting, failed: overview.counts.failed })}
        {overview.expected_end_seconds != null && ` · ${t('agent_expected_end', { duration: formatDuration(overview.expected_end_seconds) })}`}
      </p>
      {overview.counts.not_capable > 0 && <p className="mb-3 text-xs text-warning">{t('agent_not_capable_hint', { count: overview.counts.not_capable })}</p>}

      <div className="mb-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <label className="flex flex-col gap-1 text-sm font-medium text-text-muted">{t('agent_search')}
          <input className="input-field" maxLength={200} value={search} onChange={(event) => setSearch(event.target.value)} />
        </label>
        <label className="flex flex-col gap-1 text-sm font-medium text-text-muted">{t('agent_view')}
          <select className="input-field" value={query.view} onChange={(event) => filter({ view: event.target.value })}>
            {VIEWS.map((name) => <option key={name} value={name}>{viewLabels[name]}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-sm font-medium text-text-muted">{t('patches_platform')}
          <select className="input-field" value={query.platform} onChange={(event) => filter({ platform: event.target.value })}>
            <option value="">{t('application_catalog_all')}</option><option value="windows">Windows</option><option value="linux">Linux</option>
          </select>
        </label>
        <label className="flex flex-col gap-1 text-sm font-medium text-text-muted">{t('agent_col_location')}
          <select className="input-field" value={query.segment_id} onChange={(event) => filter({ segment_id: event.target.value })}>
            <option value="">{t('application_catalog_all')}</option>
            {overview.locations.map((location) => <option key={location.segment_id ?? 0} value={String(location.segment_id ?? 0)}>{location.name ?? t('agent_unassigned')}</option>)}
          </select>
        </label>
      </div>

      {selected.size > 0 && (
        <div role="region" aria-label={t('agent_bulk_actions')} className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border border-primary/30 bg-primary-dim/20 p-3 text-sm">
          <span className="font-medium text-text-base">{t('agent_selected', { count: selected.size })}</span>
          {selected.size < overview.item_total && <button type="button" className="text-primary hover:underline" disabled={busy} onClick={() => void selectAll()}>{t('agent_select_all', { count: overview.item_total })}</button>}
          <div className="ml-auto flex flex-wrap gap-2">
            <Button size="sm" disabled={busy} onClick={() => setEditing({ ids })}>{t('agent_schedule_change')}</Button>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => update(ids)}>{t('agent_update_action')}</Button>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => revoke(ids)}><span className="text-danger">{t('agent_revoke_action')}</span></Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>{t('agent_clear_selection')}</Button>
          </div>
        </div>
      )}

      {overview.items.length === 0 ? <p className="text-sm text-text-subtle">{overview.agents + overview.revoked === 0 ? t('agent_none') : t('agent_no_match')}</p> : (
        <div className="overflow-x-auto">
          <table className="min-w-full text-left text-xs" data-testid="agent-table">
            <thead className="text-text-subtle"><tr>
              <th className="px-2 py-1"><input type="checkbox" aria-label={t('agent_select_page')} checked={pageSelected} disabled={pageIds.length === 0} onChange={(event) => toggle(pageIds, event.target.checked)} /></th>
              {[t('col_device'), t('patches_platform'), t('agent_col_location'), t('agent_col_schedule'), t('agent_col_report'), t('agent_col_last'), t('agent_col_version'), t('agent_col_update')].map((title) =>
                <th key={title} className="px-2 py-1 font-medium">{title}</th>)}
              <th className="px-2 py-1"><span className="sr-only">{t('edit')}</span></th>
            </tr></thead>
            <tbody className="divide-y divide-border">
              {overview.items.map((item) => (
                <tr key={item.agent_id} className="align-top">
                  <td className="px-2 py-2">{!item.revoked && <input type="checkbox" aria-label={t('agent_select_one', { name: item.name ?? item.device_id })} checked={selected.has(item.agent_id)} onChange={(event) => toggle([item.agent_id], event.target.checked)} />}</td>
                  <td className="px-2 py-2"><Link className="font-medium text-primary hover:underline" to={`/devices/${item.device_id}`}>{item.name}</Link>{item.ip_address && item.ip_address !== item.name && <p className="text-text-subtle">{item.ip_address}</p>}</td>
                  <td className="px-2 py-2">{item.platform === 'windows' ? 'Windows' : item.platform === 'linux' ? 'Linux' : '—'}</td>
                  <td className="px-2 py-2">{item.segment_name ?? t('agent_unassigned')}</td>
                  <td className="px-2 py-2">{scheduleText(item)}
                    {item.schedule_owner === 'local' && <p className="mt-1 text-text-subtle">{t('agent_view_local')}</p>}
                    {item.schedule.pending && <p className="mt-1 text-text-subtle">{t('agent_schedule_pending')}</p>}</td>
                  <td className="px-2 py-2">{stateLabel(item)}{item.expected_seconds != null && <p className="mt-1 text-text-subtle">{t('agent_expected_start', { duration: formatDuration(item.expected_seconds) })}</p>}{!item.slot_capable && !item.revoked && <p className="mt-1 text-text-subtle">{t('agent_view_not_capable')}</p>}</td>
                  <td className="px-2 py-2">{item.last_report_at ? formatRelativeTime(item.last_report_at, lang) : '—'}{item.last_report_seconds ? ` · ${item.last_report_seconds} s` : ''}</td>
                  <td className="px-2 py-2">{item.version ?? '—'}{item.build ? <p className="text-text-subtle">{item.build}</p> : null}</td>
                  <td className="px-2 py-2">{updateLabel(item)}</td>
                  <td className="px-2 py-2 text-right">{!item.revoked && <Button size="sm" variant="ghost" aria-label={`${t('edit')}: ${item.name ?? item.device_id}`} onClick={() => setEditing({ ids: [item.agent_id], agent: item })}>{t('edit')}</Button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {overview.item_total > AGENTS_PER_PAGE && (
        <div className="mt-3 flex items-center gap-3 text-sm text-text-muted">
          <Button size="sm" variant="outline" disabled={query.offset === 0} onClick={() => onQuery({ ...query, offset: Math.max(0, query.offset - AGENTS_PER_PAGE) })}>{t('applications_previous')}</Button>
          <span>{t('applications_page')} {page} / {pages}</span>
          <Button size="sm" variant="outline" disabled={page >= pages} onClick={() => onQuery({ ...query, offset: query.offset + AGENTS_PER_PAGE })}>{t('applications_next')}</Button>
        </div>
      )}

      {editing && <ScheduleDialog key={editing.ids.join()} ids={editing.ids} agent={editing.agent} busy={busy} onClose={() => setEditing(null)}
        onSave={(schedule) => void saveSchedule(editing.ids, schedule)}
        onUpdate={editing.agent?.outdated && editing.agent.update_capable ? () => update(editing.ids) : undefined}
        onRevoke={editing.agent ? () => revoke(editing.ids, editing.agent?.name ?? undefined) : undefined} />}
    </Card>
  )
}

interface DialogProps {
  ids: string[]
  agent?: AgentOverviewItem
  busy: boolean
  onClose: () => void
  onSave: (schedule: AgentSchedule) => void
  onUpdate?: () => void
  onRevoke?: () => void
}

function ScheduleDialog({ ids, agent, busy, onClose, onSave, onUpdate, onRevoke }: DialogProps) {
  const { t, lang } = useI18n()
  const [mode, setMode] = useState<'interval' | 'weekly'>(agent?.schedule.mode ?? 'weekly')
  const [interval, setIntervalMinutes] = useState(String(agent?.schedule.interval_minutes ?? 60))
  const [days, setDays] = useState<number[]>(agent?.schedule.days.length ? agent.schedule.days : [0, 1, 2, 3, 4, 5, 6])
  const [time, setTime] = useState(agent?.schedule.time ?? '05:00')
  const local = agent?.schedule_owner === 'local'
  const minutes = Number(interval)
  const valid = mode === 'weekly' ? days.length > 0 && TIME.test(time) : Number.isInteger(minutes) && minutes >= 5 && minutes <= 1440

  return (
    <Modal open onClose={onClose} title={agent ? t('agent_edit_title', { name: agent.name ?? agent.device_id }) : t('agent_schedule_title', { count: ids.length })}>
      <div className="space-y-4 text-sm">
        {local ? <p className="text-text-muted">{t(agent?.platform === 'linux' ? 'agent_local_hint_linux' : 'agent_local_hint_windows')}</p> : <>
          <p className="text-text-subtle">{t(agent ? 'agent_schedule_hint' : 'agent_schedule_bulk_hint')}</p>
          <label className="flex flex-col gap-1 font-medium text-text-muted">{t('agent_col_schedule')}
            <select className="input-field" value={mode} onChange={(event) => setMode(event.target.value as 'interval' | 'weekly')}>
              <option value="weekly">{t('agent_schedule_weekly')}</option><option value="interval">{t('agent_schedule_interval')}</option>
            </select>
          </label>
          {mode === 'interval' ? (
            <label className="flex flex-col gap-1 font-medium text-text-muted">{t('agent_schedule_minutes')}
              <input className="input-field" type="number" min={5} max={1440} value={interval} onChange={(event) => setIntervalMinutes(event.target.value)} />
            </label>
          ) : <>
            <div className="flex flex-wrap gap-1" role="group" aria-label={t('agent_schedule_days')}>
              {[0, 1, 2, 3, 4, 5, 6].map((day) => <button type="button" key={day} aria-label={weekday(day, lang, 'long')} aria-pressed={days.includes(day)}
                onClick={() => setDays((current) => current.includes(day) ? current.filter((value) => value !== day) : [...current, day].sort())}
                className={`rounded border px-3 py-1.5 ${days.includes(day) ? 'border-primary bg-primary-dim text-text-base' : 'border-border text-text-muted'}`}>{weekday(day, lang)}</button>)}
            </div>
            <label className="flex flex-col gap-1 font-medium text-text-muted">{t('agent_schedule_time')}
              <input className="input-field" type="time" value={time} onChange={(event) => setTime(event.target.value)} />
            </label>
          </>}
        </>}
        <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          {onRevoke && <Button variant="ghost" disabled={busy} onClick={onRevoke}><span className="text-danger">{t('agent_revoke_action')}</span></Button>}
          {onUpdate && <Button variant="outline" disabled={busy} onClick={onUpdate}>{t('agent_update_action')}</Button>}
          <Button variant="ghost" onClick={onClose}>{t('cancel')}</Button>
          {!local && <Button loading={busy} disabled={!valid} onClick={() => onSave({
            schedule_mode: mode, report_interval_minutes: Number.isInteger(minutes) && minutes >= 5 && minutes <= 1440 ? minutes : 60,
            schedule_days: mode === 'weekly' ? days : [], schedule_time: mode === 'weekly' ? time : null,
          })}>{t('agent_schedule_save')}</Button>}
        </div>
      </div>
    </Modal>
  )
}
