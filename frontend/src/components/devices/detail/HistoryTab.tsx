import { useEffect, useState } from 'react'
import { devicesApi } from '../../../api/devices'
import type { ChangeEvent } from '../../../api/inventory'
import { useI18n } from '../../../i18n'
import { formatDayTime } from '../../../utils/formatters'
import { Cell, LoadError, Pager, SearchField, SelectField, Table, Two } from '../../ui/kit'
import { useSort } from '../../ui/sorting'

const PAGE_SIZE = 25
const SOURCES: Record<string, string> = { vsphere: 'VMware', lanlens_windows_agent: 'Windows Agent', lanlens_linux_agent: 'Linux Agent', ssh: 'SSH', winrm: 'WinRM' }
const words = (value: string) => { const text = value.replace(/_/g, ' '); return text.charAt(0).toUpperCase() + text.slice(1) }

export default function HistoryTab({ deviceId }: { deviceId: number }) {
  const { t, lang } = useI18n()
  const [events, setEvents] = useState<ChangeEvent[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [retry, setRetry] = useState(0)
  const [search, setSearch] = useState('')
  const [kind, setKind] = useState('')
  const [source, setSource] = useState('')
  const [page, setPage] = useState(1)
  const sort = useSort(() => setPage(1))

  useEffect(() => {
    let active = true
    const refresh = () => devicesApi.getTimeline(deviceId).then((rows) => { if (active) { setEvents(rows); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    void refresh()
    const timer = window.setInterval(refresh, 15000)
    window.addEventListener('focus', refresh)
    return () => { active = false; window.clearInterval(timer); window.removeEventListener('focus', refresh) }
  }, [deviceId, retry])

  if (!events) return failed ? <LoadError onRetry={() => setRetry((value) => value + 1)} /> : <p className="text-sm text-text-muted">{t('loading')}</p>
  if (events.length === 0) return <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('no_changes_recorded')}</p>
  const term = search.trim().toLowerCase()
  const rows = sort.apply(events.filter((event) => (!kind || event.event_type === kind) && (!source || event.source === source)
    && (!term || [event.event_type, event.field_name, event.old_value, event.new_value, event.message].some((value) => value?.toLowerCase().includes(term)))), {
    what: (event) => event.field_name ? words(event.field_name) : event.message ?? words(event.event_type),
    source: (event) => SOURCES[event.source] ?? words(event.source),
  })
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE)), current = Math.min(page, pages)
  const options = (values: string[], label: (value: string) => string) => [['', t('ds_all')], ...[...new Set(values)].sort().map((value) => [value, label(value)] as const)] as const
  const filter = (apply: () => void) => { apply(); setPage(1) }

  return (
    <div className="space-y-4" id="device-timeline">
      <div className="flex flex-wrap items-end gap-3">
        <SearchField value={search} placeholder={t('dv_hist_search')} wrapper="flex-[2_1_220px]" onSearch={(value) => filter(() => setSearch(value))} />
        <SelectField label={t('dv_hist_kind')} value={kind} wrapper="flex-[1_1_170px]" onChange={(event) => filter(() => setKind(event.target.value))} options={options(events.map((event) => event.event_type), words)} />
        <SelectField label={t('dv_hist_by')} value={source} wrapper="flex-[1_1_170px]" onChange={(event) => filter(() => setSource(event.target.value))} options={options(events.map((event) => event.source), (value) => SOURCES[value] ?? words(value))} />
      </div>
      <Table sort={sort} minWidth={720} testId="device-history" columns={[{ sortKey: 'created_at', label: t('dv_hist_when'), className: 'w-44' }, { sortKey: 'what', label: t('dv_hist_what') }, { sortKey: 'event_type', label: t('dv_hist_kind') }, { sortKey: 'source', label: t('dv_hist_by') }]}>
        {rows.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE).map((event) => (
          <tr key={event.id}>
            <Cell>{formatDayTime(event.created_at, lang)}</Cell>
            <Cell className="max-w-xl break-words">{event.field_name
              ? <Two title={words(event.field_name)} sub={<>{event.old_value ?? '–'} → {event.new_value ?? '–'}{event.message && <span className="block">{event.message}</span>}</>} />
              : event.message ?? words(event.event_type)}</Cell>
            <Cell>{words(event.event_type)}</Cell>
            <Cell>{SOURCES[event.source] ?? words(event.source)}</Cell>
          </tr>
        ))}
      </Table>
      <Pager page={current} pages={pages} onPage={setPage} summary={t('dv_hist_shown', { shown: rows.length.toLocaleString(lang), total: events.length.toLocaleString(lang) })} />
    </div>
  )
}
