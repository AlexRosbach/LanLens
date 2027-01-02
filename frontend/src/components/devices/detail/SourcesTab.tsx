import { useState } from 'react'
import { Link } from 'react-router-dom'
import type { DeepScanRun } from '../../../api/deepScan'
import { useI18n } from '../../../i18n'
import { formatDayTime, formatRelativeTime } from '../../../utils/formatters'
import AgentUpdatePanel from '../../deep-scan/AgentUpdatePanel'
import DeepScanConfigForm from '../../deep-scan/DeepScanConfigForm'
import Badge from '../../ui/Badge'
import Button from '../../ui/Button'
import { Cell, deepScanLink, Heading, Panel, Table, Two } from '../../ui/kit'
import { useSort } from '../../ui/sorting'
import { SOURCE_LABELS, sourceOf, type DeviceScan } from './useDeviceScan'

function StatusBadge({ run }: { run: DeepScanRun | null }) {
  const { t } = useI18n()
  if (!run) return null
  const map: Record<string, { variant: 'success' | 'danger' | 'warning' | 'primary' | 'muted'; labelKey: string }> = {
    done:    { variant: 'success', labelKey: 'deep_scan_status_done' },
    error:   { variant: 'danger',  labelKey: 'deep_scan_status_error' },
    running: { variant: 'primary', labelKey: 'deep_scan_status_running' },
    skipped: { variant: 'muted',   labelKey: 'deep_scan_status_skipped' },
  }
  const info = map[run.status] ?? map.skipped
  return <Badge variant={info.variant}>{t(info.labelKey as Parameters<typeof t>[0])}</Badge>
}

/** Where the data of this device comes from, and how to control its agent and scans. */
export default function SourcesTab({ scan }: { scan: DeviceScan }) {
  const { t, lang } = useI18n()
  const [showConfig, setShowConfig] = useState(false)
  const sort = useSort()
  const {
    deviceId, vmware, config, setConfig, agentStatus, setAgentStatus, agentInterval, setAgentInterval, agentScheduleMode, setAgentScheduleMode,
    agentScheduleDays, setAgentScheduleDays, agentScheduleTime, setAgentScheduleTime, savingAgentInterval, saveAgentInterval, revokingAgent, revokeAgent,
    loadError, latestRun, findings, credentials, triggering, handleTrigger, sources, activeSources, sourceCount, german, agentRecoveryRunHint,
  } = scan
  const canTrigger = Boolean(config?.enabled && config?.credential_id && latestRun?.status !== 'running')
  const newest = (source: string) => (source === 'vsphere' ? vmware.map((item) => item.observed_at) : findings.filter((item) => sourceOf(item) === source).map((item) => item.observed_at)).sort().slice(-1)[0]

  return (
    <div className="space-y-6" id="device-deep-scan">
      {loadError && <p role="status" className="text-sm text-danger">{german ? 'Inventar konnte nicht vollständig geladen werden.' : 'Inventory could not be loaded completely.'}</p>}
      <section>
        <Heading title={t('dv_sources')} hint={t('dv_sources_hint')} />
        {sources.length === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('dv_sources_none')}</p> : (
          <Table sort={sort} minWidth={520} testId="device-sources" columns={[{ sortKey: 'name', label: t('ds_col_source') }, { sortKey: 'entries', label: t('dv_entries'), align: 'right' }, { sortKey: 'latest', label: t('dv_latest') }, { sortKey: 'state', label: t('ds_state') }]}>
            {sort.apply(sources.map((source) => ({ source, name: SOURCE_LABELS[source] || source, entries: sourceCount(source), latest: newest(source), active: activeSources.has(source) })), {
              state: (row) => !row.active ? 2 : row.latest ? 0 : 1,
            }).map(({ source, latest, active }) => {
              return (
                <tr key={source}>
                  <Cell><Two title={SOURCE_LABELS[source] || source} /></Cell>
                  <Cell align="right">{sourceCount(source).toLocaleString(lang)}</Cell>
                  <Cell>{latest ? formatDayTime(latest, lang) : '–'}</Cell>
                  <Cell><Badge variant={active && latest ? 'success' : 'muted'}>{t(!active ? 'dv_source_history' : latest ? 'dv_source_active' : 'dv_source_waiting')}</Badge></Cell>
                </tr>
              )
            })}
          </Table>
        )}
      </section>
      {agentStatus && <Panel className="space-y-2 text-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-base font-semibold text-text-base">{SOURCE_LABELS[agentStatus.platform === 'linux' ? 'linux_agent' : 'windows_agent']} · {agentStatus.revoked ? (german ? 'Widerrufen' : 'Revoked') : (agentStatus.last_seen_at ? (german ? 'Report empfangen' : 'Report received') : (german ? 'Registriert, noch kein Report' : 'Enrolled, no report yet'))}</div>
          {!agentStatus.revoked && agentStatus.agent_id && <Button size="sm" variant="outline" loading={revokingAgent} onClick={revokeAgent}><span className="text-danger">{german ? 'Agent sperren' : 'Disable agent'}</span></Button>}
        </div>
        {agentStatus.revoked && <p role="alert" className="text-danger">{german ? 'Die Registrierung wurde widerrufen. Der Server lehnt weitere Reports ab. Erstelle unter ' : 'The registration was revoked. The server rejects further reports. Create a new installation command in '}<Link className="underline" to={deepScanLink({ tab: 'agents', view: 'install', platform: agentStatus.platform === 'linux' ? 'linux' : 'windows' })}>{german ? 'Deep-Scan-Einstellungen' : 'Deep Scan settings'}</Link>{german ? ' einen neuen Installationsbefehl. ' : '. '}{agentRecoveryRunHint}{german ? ' Das bisherige Inventar bleibt erhalten.' : ' Existing inventory is retained.'}</p>}
        <div className="text-text-muted">Device ID: {agentStatus.device_id} · POST /api/agents/report</div>
        <div className="text-text-muted">{german ? 'Letzter empfangener Report' : 'Last accepted report'}: {agentStatus.last_seen_at ? formatRelativeTime(agentStatus.last_seen_at, lang) : '—'} · Sequence: {agentStatus.last_sequence}{agentStatus.last_run_id ? ' · Scan #' + agentStatus.last_run_id : ''}</div>
        {agentStatus.summary && <div className="text-text-muted">{german ? 'Anwendungen' : 'Applications'}: {agentStatus.summary.software_count ?? '—'} · Findings: {agentStatus.summary.finding_count ?? '—'}</div>}
        {agentStatus.schedule_owner && <div className="space-y-1 pt-2" data-testid="agent-schedule-source">
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="muted">{agentStatus.schedule_owner === 'local' ? (german ? 'Lokal verwaltet' : 'Managed locally') : (german ? 'Zentral verwaltet' : 'Managed centrally')}</Badge>
            <span className="text-text-muted">{german ? 'Zuletzt gemeldeter Zeitplan:' : 'Last reported schedule:'} {agentStatus.effective_schedule_mode === 'weekly'
              ? `${(agentStatus.effective_schedule_days ?? []).map(day => (german ? ['Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So'] : ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'])[day]).join(', ')} · ${agentStatus.effective_schedule_time ?? '—'}`
              : `${german ? 'alle' : 'every'} ${agentStatus.effective_report_interval_minutes ?? '—'} ${german ? 'Minuten' : 'minutes'}`}{agentStatus.schedule_timezone ? ` · ${agentStatus.schedule_timezone}` : ''}</span>
          </div>
          {agentStatus.schedule_owner === 'local' && <p className="max-w-2xl text-text-muted">{agentStatus.platform === 'linux'
            ? (german ? 'Ändere den Zeitplan mit sudo lanlens-agent settings auf dem Gerät. Für Änderungen hier wähle dort die zentrale Verwaltung und synchronisiere anschließend.' : 'Change the schedule with sudo lanlens-agent settings on the device. To edit it here, select central management there and then synchronize.')
            : (german ? 'Ändere den Zeitplan in den Einstellungen des Windows-Trays. Für Änderungen hier wähle dort die zentrale Verwaltung und synchronisiere anschließend.' : 'Change the schedule in the Windows tray settings. To edit it here, select central management there and then synchronize.')}</p>}
        </div>}
        {!agentStatus.revoked && <fieldset disabled={agentStatus.schedule_owner === 'local'} aria-label={german ? 'Zentraler Agent-Zeitplan' : 'Central agent schedule'} className="flex flex-wrap items-end gap-2 pt-2 disabled:opacity-60">
          <label className="flex flex-col gap-1 text-text-muted">{german ? 'Zentraler Zeitplan' : 'Central schedule'}
            <select className="input-field text-sm w-48" value={agentScheduleMode} onChange={(event) => setAgentScheduleMode(event.target.value as 'interval' | 'weekly')}><option value="interval">{german ? 'Alle X Minuten' : 'Every X minutes'}</option><option value="weekly">{german ? 'Wochentage und Uhrzeit' : 'Weekdays and time'}</option></select>
          </label>
          <label className="flex flex-col gap-1 text-text-muted">{german ? 'Berichtsintervall (Minuten)' : 'Reporting interval (minutes)'}
            <input disabled={agentScheduleMode === 'weekly'} className="input-field text-sm w-32" type="number" min={5} max={1440} value={agentInterval ?? agentStatus.report_interval_minutes} onChange={(event) => setAgentInterval(Number(event.target.value))} />
          </label>
          {agentScheduleMode === 'weekly' && <><label className="flex flex-col gap-1 text-text-muted">{german ? 'Uhrzeit' : 'Time'}<input className="input-field text-sm w-28" type="time" value={agentScheduleTime} onChange={event => setAgentScheduleTime(event.target.value)} /></label><div className="flex flex-wrap gap-1">{(german ? ['Mo','Di','Mi','Do','Fr','Sa','So'] : ['Mon','Tue','Wed','Thu','Fri','Sat','Sun']).map((day, index) => <button type="button" key={day} aria-pressed={agentScheduleDays.includes(index)} onClick={() => setAgentScheduleDays(days => days.includes(index) ? days.filter(value => value !== index) : [...days, index])} className={agentScheduleDays.includes(index) ? 'rounded border border-primary bg-primary-dim px-2 py-1' : 'rounded border border-border px-2 py-1'}>{day}</button>)}</div></>}
          <Button size="sm" variant="outline" loading={savingAgentInterval} disabled={agentInterval === null || !Number.isInteger(agentInterval) || agentInterval < 5 || agentInterval > 1440 || (agentScheduleMode === 'weekly' && (agentScheduleDays.length === 0 || !/^([01]\d|2[0-3]):[0-5]\d$/.test(agentScheduleTime)))} onClick={saveAgentInterval}>{german ? 'Zeitplan speichern' : 'Save schedule'}</Button>
          {agentStatus.schedule_owner !== 'local' && <p className="max-w-md text-text-muted">{agentStatus.update?.capable
            ? (german ? 'Der Agent prüft bei bestehender Verbindung etwa jede Minute auf Änderungen. Wochenpläne verwenden die lokale Zeitzone des Geräts.' : 'While connected, the agent checks for changes about once a minute. Weekly schedules use the device’s local timezone.')
            : (german ? 'Die Änderung wird mit dem nächsten erfolgreichen Bericht übernommen. Wochenpläne verwenden die lokale Zeitzone des Geräts.' : 'The change is applied with the next successful report. Weekly schedules use the device’s local timezone.')}</p>}
        </fieldset>}
        {agentStatus.update && <AgentUpdatePanel deviceId={deviceId} value={agentStatus.update} revoked={agentStatus.revoked} onChange={update => setAgentStatus(current => current ? { ...current, update } : current)} />}
      </Panel>}
      <Panel className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-text-base">{t('ds_src_agentless')}</h2>
            <p className="mt-0.5 text-sm text-text-muted">{config?.enabled ? t('ds_src_agentless_hint') : t('deep_scan_not_enabled')}</p>
          </div>
          <div className="flex items-center gap-2">
            <Button variant="outline" size="sm" aria-expanded={showConfig} onClick={() => setShowConfig(!showConfig)}>{t('deep_scan_configure')}</Button>
            <Button size="sm" onClick={handleTrigger} loading={triggering || latestRun?.status === 'running'} disabled={!canTrigger}>{latestRun?.status === 'running' ? t('deep_scan_running') : t('deep_scan_run')}</Button>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-sm text-text-muted">
          <StatusBadge run={latestRun} />
          <span>{latestRun ? `${t('deep_scan_last_scan')} ${formatRelativeTime(latestRun.started_at, lang)}` : t('deep_scan_never_scanned')}</span>
        </div>
        {latestRun?.status === 'error' && latestRun.error_message && <p className="break-words rounded-lg bg-danger-dim p-3 text-sm text-danger">{latestRun.error_message}</p>}
        {showConfig && config && <DeepScanConfigForm deviceId={deviceId} config={config} credentials={credentials} onSaved={(updated) => { setConfig(updated); setShowConfig(false) }} />}
      </Panel>
    </div>
  )
}
