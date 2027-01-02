import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { agentFleetApi, type AgentListQuery, type AgentOverview, type AgentOverviewItem, type AgentSchedule } from '../../api/agents'
import { useI18n } from '../../i18n'
import { formatDayTime } from '../../utils/formatters'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import Drawer from '../ui/Drawer'
import {
  buttonLink, Cell, deepScanLink, Empty, EVERY_DAY, Facts, formatDays, Icon, Pager, ScheduleFields, scheduleValid, SearchField, SelectField, Table, Two,
  useIntervalText, useMediaQuery, type ScheduleValue,
} from '../ui/kit'
import { useSort } from '../ui/sorting'

export const AGENTS_PER_PAGE = 50
export const AGENT_STATES = ['all', 'failed', 'running', 'waiting', 'outdated', 'updating', 'update_failed', 'update_manual', 'not_capable', 'local', 'revoked'] as const

export function formatDuration(seconds: number): string {
  const minutes = Math.max(1, Math.round(seconds / 60))
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`
}

interface Props {
  overview: AgentOverview
  query: AgentListQuery
  onQuery: (query: AgentListQuery) => void
  onChanged: () => Promise<void>
}

/** Every registered agent: filter, select, change one or many. */
export default function InstalledAgents({ overview, query, onQuery, onChanged }: Props) {
  const { t, lang } = useI18n()
  const intervalText = useIntervalText()
  const wide = useMediaQuery('(min-width: 768px)')
  const [filters, setFilters] = useState(query.view !== 'all')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [editing, setEditing] = useState<{ ids: string[]; agent?: AgentOverviewItem } | null>(null)
  const [busy, setBusy] = useState(false)
  const latestQuery = useRef(query)
  latestQuery.current = query
  // The server sorts all agents, not only the page shown here.
  const sort = useSort((state) => onQuery({ ...latestQuery.current, sort: state?.key, direction: state?.direction, offset: 0 }),
    query.sort ? { key: query.sort, direction: query.direction ?? 'asc' } : null)

  function filter(change: Partial<AgentListQuery>) {
    // A selection always belongs to the list it was made in.
    setSelected(new Set())
    onQuery({ ...latestQuery.current, ...change, offset: 0 })
  }
  useEffect(() => {
    // The last page can disappear after a change or while agents report.
    if (query.offset > 0 && overview.items.length === 0) onQuery({ ...query, offset: 0 })
  }, [overview, query])

  const stateNames: Record<typeof AGENT_STATES[number], string> = {
    all: t('ds_all'), waiting: t('agent_state_waiting'), running: t('agent_state_running'), failed: t('agent_state_failed'),
    outdated: t('agent_view_outdated'), updating: t('agent_view_updating'), update_failed: t('agent_view_update_failed'), update_manual: t('ds_ag_manual_view'),
    not_capable: t('agent_view_not_capable'), local: t('agent_view_local'), revoked: t('agent_view_revoked'),
  }
  const name = (item: AgentOverviewItem) => item.name ?? String(item.device_id)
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
  const revoke = (ids: string[], one?: string) => {
    if (!window.confirm(one ? t('agent_revoke_one_confirm', { name: one }) : t('agent_revoke_confirm', { count: ids.length }))) return
    void run(async () => t('agent_revoke_result', { count: (await agentFleetApi.revokeSelected(ids)).revoked }))
  }

  const schedule = (item: AgentOverviewItem) => {
    const text = item.schedule.mode === 'weekly'
      ? `${item.schedule.days.length === 7 ? t('agent_every_day') : formatDays(item.schedule.days, lang)} ${item.schedule.time ?? ''}`
      : item.schedule.interval_minutes ? intervalText(item.schedule.interval_minutes) : '–'
    return (
      <>
        {item.schedule_owner === 'local' ? t('ds_ag_local_prefix', { schedule: text }) : text}
        {item.schedule.pending && <p className="mt-0.5 text-[13px] text-text-muted">{t('ds_ag_schedule_pending')}</p>}
      </>
    )
  }
  const system = (item: AgentOverviewItem) => item.platform === 'windows' ? 'Windows' : item.platform === 'linux' ? 'Linux' : null
  const lastReport = (item: AgentOverviewItem) => item.last_report_at ? formatDayTime(item.last_report_at, lang) : t('ds_never')

  /** One state per agent, the most urgent first, with its detail below. */
  function state(item: AgentOverviewItem): ReactNode {
    let badge = <Badge variant="success">{t('ds_ag_current')}</Badge>
    let detail: string | null = item.slot_capable || item.revoked ? null : t('agent_view_not_capable')
    const target = item.update_target ?? ''
    if (item.revoked) badge = <Badge>{t('agent_view_revoked')}</Badge>
    else if (item.state === 'failed') badge = <Badge variant="danger">{t('agent_state_failed')}</Badge>
    else if (item.update_status === 'failed' || item.update_status === 'rolled_back') {
      badge = <Badge variant="danger">{t(item.update_status === 'failed' ? 'agent_view_update_failed' : 'agent_update_rolled_back')}</Badge>
      detail = [target, (item.update_error ?? '').replace(/_/g, ' '), item.update_updated_at ? formatDayTime(item.update_updated_at, lang) : ''].filter(Boolean).join(' · ')
    } else if (item.update_status === 'downloading' || item.update_status === 'installing' || item.update_status === 'queued') {
      badge = <Badge variant="primary">{t(item.update_status === 'queued' ? 'ds_ag_update_queued' : 'ds_ag_updating')}</Badge>
      detail = [target, item.update_status === 'queued' ? '' : t(item.update_status === 'downloading' ? 'agent_update_downloading' : 'agent_update_installing')].filter(Boolean).join(' · ')
    } else if (item.state === 'running') badge = <Badge variant="primary">{t('agent_state_running')}</Badge>
    else if (item.state === 'waiting') {
      badge = <Badge>{t('agent_state_waiting')}</Badge>
      if (item.position) detail = t('ds_ag_waiting_place', { position: item.position, duration: formatDuration(item.expected_seconds ?? 60) })
    } else if (item.outdated) badge = <Badge variant="warning">{item.update_capable ? t('agent_view_outdated') : t('ds_ag_manual_view')}</Badge>
    return <>{badge}{detail && <p className="mt-1 text-[13px] text-text-muted">{detail}</p>}</>
  }

  const page = Math.floor(query.offset / AGENTS_PER_PAGE) + 1
  const pages = Math.max(1, Math.ceil(overview.item_total / AGENTS_PER_PAGE))
  const ids = [...selected]
  const checkbox = (label: string, checked: boolean, onChange: (on: boolean) => void, disabled = false) =>
    <input type="checkbox" className="h-4 w-4 accent-primary" aria-label={label} checked={checked} disabled={disabled} onChange={(event) => onChange(event.target.checked)} />
  const select = (item: AgentOverviewItem) => !item.revoked && checkbox(t('agent_select_one', { name: name(item) }), selected.has(item.agent_id), (on) => toggle([item.agent_id], on))
  const edit = (item: AgentOverviewItem) => !item.revoked && <button type="button" className="text-sm font-medium text-accent hover:underline" aria-label={`${t('edit')}: ${name(item)}`} onClick={() => setEditing({ ids: [item.agent_id], agent: item })}>{t('edit')}</button>

  if (overview.agents + overview.revoked === 0) {
    return (
      <Empty title={t('ds_ov_no_agents')} hint={t('ds_ov_no_agents_hint')}>
        <Link className={buttonLink.primary} to={deepScanLink({ tab: 'agents', view: 'install' })}><Icon name="plus" />{t('ds_ag_install_action')}</Link>
      </Empty>
    )
  }
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <SearchField value={query.search} placeholder={t('ds_ag_search')} wrapper="flex-[2_1_220px]" onSearch={(search) => filter({ search })} />
        {!wide && <Button variant="outline" aria-expanded={filters} onClick={() => setFilters((open) => !open)}>{t('ds_ag_filter')}</Button>}
        {(wide || filters) && <>
          <SelectField label={t('ds_state')} wrapper="flex-[1_1_170px]" value={query.view} onChange={(event) => filter({ view: event.target.value })} options={AGENT_STATES.map((key) => [key, stateNames[key]] as const)} />
          <SelectField label={t('patches_platform')} wrapper="flex-[1_1_130px]" value={query.platform} onChange={(event) => filter({ platform: event.target.value })} options={[['', t('ds_all')], ['windows', 'Windows'], ['linux', 'Linux']]} />
          <SelectField label={t('agent_col_location')} wrapper="flex-[1_1_170px]" value={query.segment_id} onChange={(event) => filter({ segment_id: event.target.value })}
            options={[['', t('ds_all')], ...overview.locations.map((location) => [String(location.segment_id ?? 0), location.name ?? t('agent_unassigned')] as const)]} />
        </>}
      </div>

      {selected.size > 0 && (
        <div role="region" aria-label={t('agent_bulk_actions')} className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-primary/40 bg-surface2 px-4 py-2.5 text-sm">
          <span className="font-semibold text-text-base">{t('agent_selected', { count: selected.size })}</span>
          {selected.size < overview.item_total && <button type="button" className="font-medium text-accent hover:underline" disabled={busy} onClick={() => void selectAll()}>{t('agent_select_all', { count: overview.item_total })}</button>}
          <div className="ml-auto flex flex-wrap gap-2">
            <Button size="sm" disabled={busy} onClick={() => setEditing({ ids })}>{t('agent_schedule_change')}</Button>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => update(ids)}><Icon name="refresh" />{t('agent_update_action')}</Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => revoke(ids)}><span className="text-danger">{t('agent_revoke_action')}</span></Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>{t('agent_clear_selection')}</Button>
          </div>
        </div>
      )}

      {overview.items.length === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('agent_no_match')}</p> : wide ? (
        <Table sort={sort} testId="agent-table" minWidth={900} columns={[
          checkbox(t('agent_select_page'), pageSelected, (on) => toggle(pageIds, on), pageIds.length === 0),
          { sortKey: 'name', label: t('col_device') }, { sortKey: 'segment_name', label: t('agent_col_location') }, { sortKey: 'schedule', label: t('agent_col_schedule') }, { sortKey: 'last_report_at', label: t('agent_col_last') },
          { sortKey: 'version', label: t('agent_col_version') }, { sortKey: 'state', label: t('ds_state') }, { label: t('edit'), hidden: true },
        ]}>
          {overview.items.map((item) => (
            <tr key={item.agent_id} className={selected.has(item.agent_id) ? 'bg-surface2' : ''}>
              <Cell className="w-10">{select(item)}</Cell>
              <Cell><Two title={name(item)} to={`/devices/${item.device_id}`} sub={[system(item), item.ip_address !== item.name && item.ip_address].filter(Boolean).join(' · ')} /></Cell>
              <Cell>{item.segment_name ?? t('agent_unassigned')}</Cell>
              <Cell>{schedule(item)}</Cell>
              <Cell>{lastReport(item)}</Cell>
              <Cell><span title={item.build ? `Build ${item.build}` : undefined}>{item.version ?? '–'}</span></Cell>
              <Cell>{state(item)}</Cell>
              <Cell align="right">{edit(item)}</Cell>
            </tr>
          ))}
        </Table>
      ) : (
        <ul className="divide-y divide-border border-y border-border" data-testid="agent-cards">
          {overview.items.map((item) => (
            <li key={item.agent_id} className="flex gap-3 py-3.5 text-sm">
              <div className="pt-0.5">{select(item)}</div>
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <Link to={`/devices/${item.device_id}`} className="text-[15px] font-semibold text-text-base">{name(item)}</Link>
                  <div className="text-right">{state(item)}</div>
                </div>
                <p className="text-text-muted">{[system(item), item.segment_name ?? t('agent_unassigned'), item.version].filter(Boolean).join(' · ')}</p>
                <p className="text-text-muted">{t('agent_col_last')}: {lastReport(item)}</p>
                {edit(item)}
              </div>
            </li>
          ))}
        </ul>
      )}
      <Pager page={page} pages={pages} onPage={(next) => onQuery({ ...query, offset: (next - 1) * AGENTS_PER_PAGE })}
        summary={`${t('ds_ag_total', { shown: overview.item_total.toLocaleString(lang), total: (query.view === 'revoked' ? overview.revoked : overview.agents).toLocaleString(lang) })}${overview.counts.running + overview.counts.waiting > 0 ? ` · ${t('ds_ag_queue', { running: overview.counts.running, waiting: overview.counts.waiting })}` : ''}`} />

      {editing && <AgentDrawer key={editing.ids.join()} ids={editing.ids} agent={editing.agent} system={editing.agent ? system(editing.agent) : null} busy={busy} onClose={() => setEditing(null)}
        onSave={(value) => void saveSchedule(editing.ids, value)}
        onUpdate={editing.agent?.outdated && editing.agent.update_capable ? () => update(editing.ids) : undefined}
        available={editing.agent?.platform === 'linux' ? overview.available?.linux?.version : overview.available?.windows?.version}
        onRevoke={editing.agent ? () => revoke(editing.ids, name(editing.agent as AgentOverviewItem)) : undefined} />}
    </div>
  )
}

interface DrawerProps {
  ids: string[]
  agent?: AgentOverviewItem
  system: string | null
  available?: string
  busy: boolean
  onClose: () => void
  onSave: (schedule: AgentSchedule) => void
  onUpdate?: () => void
  onRevoke?: () => void
}

function AgentDrawer({ ids, agent, system, available, busy, onClose, onSave, onUpdate, onRevoke }: DrawerProps) {
  const { t, lang } = useI18n()
  const [value, setValue] = useState<ScheduleValue>({
    mode: agent?.schedule.mode ?? 'weekly', minutes: agent?.schedule.interval_minutes ?? 60,
    days: agent?.schedule.days.length ? agent.schedule.days : EVERY_DAY, time: agent?.schedule.time ?? '05:00',
  })
  const local = agent?.schedule_owner === 'local'
  const minutes = Number.isInteger(value.minutes) && value.minutes >= 5 && value.minutes <= 1440 ? value.minutes : 60
  const heading = 'mb-2 text-[15px] font-semibold text-text-base'

  return (
    <Drawer onClose={onClose} title={agent ? agent.name ?? String(agent.device_id) : t('agent_schedule_title', { count: ids.length })}
      subtitle={agent ? [system, agent.ip_address !== agent.name && agent.ip_address, agent.segment_name].filter(Boolean).join(' · ') : undefined}
      footer={<>
        <Button variant="outline" onClick={onClose}>{t('cancel')}</Button>
        {!local && <Button loading={busy} disabled={!scheduleValid(value, 1440)} onClick={() => onSave({
          schedule_mode: value.mode, report_interval_minutes: minutes,
          schedule_days: value.mode === 'weekly' ? value.days : [], schedule_time: value.mode === 'weekly' ? value.time : null,
        })}>{t('agent_schedule_save')}</Button>}
      </>}>
      {agent && <Facts items={[
        [t('agent_col_last'), !agent.last_report_at ? t('ds_never') : agent.last_report_seconds ? t('ds_ag_took', { time: formatDayTime(agent.last_report_at, lang), seconds: agent.last_report_seconds }) : formatDayTime(agent.last_report_at, lang)],
        [t('agent_col_schedule'), t(local ? 'ds_ag_managed_local' : 'ds_ag_managed_central')],
        [t('agent_col_version'), agent.version ? `${agent.version}${agent.build ? ` (Build ${agent.build})` : ''}` : '–'],
      ]} />}
      <section>
        <h3 className={heading}>{t('agent_col_schedule')}</h3>
        {local ? <p className="text-sm text-text-muted">{t(agent?.platform === 'linux' ? 'agent_local_hint_linux' : 'agent_local_hint_windows')}</p> : <>
          <ScheduleFields value={value} max={1440} onChange={setValue} label={t(agent ? 'ds_ag_when' : 'ds_in_step_schedule')} timeHint={t('ds_ag_time_hint')} />
          <p className="mt-3 text-[13px] text-text-muted">{t(agent ? 'agent_schedule_hint' : 'agent_schedule_bulk_hint')}</p>
        </>}
      </section>
      {onUpdate && (
        <section>
          <h3 className={heading}>{t('agent_col_update')}</h3>
          <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-text-base">
            <span>{t('ds_ag_update_available', { version: available ?? '' })}</span>
            <Button size="sm" variant="outline" disabled={busy} onClick={onUpdate}><Icon name="refresh" />{t('ds_ag_update_now')}</Button>
          </div>
        </section>
      )}
      {onRevoke && (
        <section>
          <h3 className={heading}>{t('ds_ag_disable_title')}</h3>
          <p className="mb-2 text-sm text-text-muted">{t('ds_ag_disable_hint')}</p>
          <Button size="sm" variant="outline" disabled={busy} onClick={onRevoke}><span className="text-danger">{t('ds_ag_disable_title')}</span></Button>
        </section>
      )}
    </Drawer>
  )
}
