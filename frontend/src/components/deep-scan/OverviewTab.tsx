import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { credentialsApi } from '../../api/credentials'
import type { DeepScanOverview } from '../../api/deepScanOverview'
import { useI18n } from '../../i18n'
import { formatDayTime, parseDateStr } from '../../utils/formatters'
import Badge from '../ui/Badge'
import { buttonLink, Cell, deepScanLink, Empty, Heading, Icon, LoadError, Panel, Table, Two } from '../ui/kit'

interface Notice { key: string; level: 'error' | 'warning'; title: string; hint?: string; action: string; to: string }

function Fact({ label, value, hint, tone = 'text-text-base', to }: { label: string; value: number; hint: string; tone?: string; to: string }) {
  const { lang } = useI18n()
  return (
    <Link to={to} className="group flex-1 basis-44">
      <span className="block text-[13px] text-text-muted group-hover:underline">{label}</span>
      <span className={`mt-1 block text-[28px] font-bold leading-tight tabular-nums ${tone}`}>{value.toLocaleString(lang)}</span>
      <span className="mt-1 block text-[13px] text-text-muted">{hint}</span>
    </Link>
  )
}

/** What is installed, what needs attention and where the data comes from. */
export default function OverviewTab({ overview, failed, onRetry, showVmware }: { overview: DeepScanOverview | null; failed: boolean; onRetry: () => void; showVmware: boolean }) {
  const { t, lang } = useI18n()
  const [names, setNames] = useState<Record<number, string>>({})
  useEffect(() => {
    let active = true
    credentialsApi.list().then(({ data }) => { if (active) setNames(Object.fromEntries(data.map((item) => [item.id, item.name]))) }).catch(() => {})
    return () => { active = false }
  }, [])

  if (!overview) return failed ? <LoadError onRetry={onRetry} /> : <p className="text-sm text-text-muted">{t('loading')}</p>
  const { agents, agentless, vmware } = overview
  const number = (value: number) => value.toLocaleString(lang)
  const when = (value: string | null | undefined) => value ? formatDayTime(value, lang) : t('ds_never')
  const outstanding = Math.max(0, agents.total - agents.reported - agents.failed)
  const versions = [...new Set([agents.available.windows?.version, agents.available.linux?.version].filter(Boolean))].join(' / ')

  const notices: Notice[] = []
  if (agents.failed > 0) notices.push({ key: 'agents', level: 'error', title: t(agents.failed === 1 ? 'ds_ov_agents_failed_one' : 'ds_ov_agents_failed', { count: number(agents.failed) }), hint: t('ds_ov_agents_failed_hint'), action: t('ds_ov_agents_open'), to: deepScanLink({ tab: 'agents', state: 'failed' }) })
  for (const item of overview.credentials) {
    if (item.failed > 0) notices.push({ key: `credential-${item.credential_id}`, level: 'error', title: t(item.failed === 1 ? 'ds_ov_cred_failed_one' : 'ds_ov_cred_failed', { name: names[item.credential_id] ?? `#${item.credential_id}`, count: number(item.failed) }), hint: item.last_error ?? undefined, action: t('ds_ov_cred_open'), to: deepScanLink({ tab: 'scans', view: 'credentials' }) })
  }
  if (agents.outdated > 0) notices.push({ key: 'updates', level: 'warning', title: t(agents.outdated === 1 ? 'ds_ov_updates_one' : 'ds_ov_updates', { count: number(agents.outdated) }), hint: agents.manual_updates > 0 ? t('ds_ov_updates_hint', { central: number(agents.outdated - agents.manual_updates), manual: number(agents.manual_updates) }) : t('ds_ov_updates_central'), action: t('ds_ov_updates_open'), to: deepScanLink({ tab: 'agents', view: 'updates' }) })
  if (showVmware && vmware?.configured) {
    // An attempt younger than the longest possible discovery may simply still be running.
    const started = vmware.last_attempt_at
    if (vmware.incomplete && started && Date.now() - parseDateStr(started).getTime() > 15 * 60_000) notices.push({ key: 'vmware', level: 'error', title: t('ds_ov_vmware_incomplete'), hint: t('ds_ov_vmware_incomplete_hint', { time: when(started) }), action: t('ds_ov_vmware_open'), to: deepScanLink({ tab: 'vmware', view: 'connection' }) })
    if (vmware.ambiguous > 0) notices.push({ key: 'ambiguous', level: 'warning', title: t(vmware.ambiguous === 1 ? 'ds_ov_ambiguous_one' : 'ds_ov_ambiguous', { count: number(vmware.ambiguous) }), hint: t('ds_ov_ambiguous_hint'), action: t('ds_ov_vmware_open'), to: deepScanLink({ tab: 'vmware', state: 'ambiguous' }) })
  }

  const state = (used: boolean, failures: number, unused = t('ds_not_used')): ReactNode => !used ? <Badge>{unused}</Badge>
    : failures > 0 ? <Badge variant="danger">{t('ds_failed_count', { count: number(failures) })}</Badge> : <Badge variant="success">{t('ds_ok')}</Badge>

  return (
    <div className="space-y-7">
      {agents.total === 0 ? (
        <Empty title={t('ds_ov_no_agents')} hint={t('ds_ov_no_agents_hint')}>
          <Link className={buttonLink.primary} to={deepScanLink({ tab: 'agents', view: 'install' })}><Icon name="plus" />{t('ds_ag_install_action')}</Link>
        </Empty>
      ) : (
        <Panel className="space-y-5">
          <div className="flex flex-wrap gap-x-6 gap-y-5">
            <Fact label={t('ds_ov_installed')} value={agents.total} hint={t('ds_ov_platforms', { windows: number(agents.platforms.windows.agents), linux: number(agents.platforms.linux.agents) })} to={deepScanLink({ tab: 'agents' })} />
            <Fact label={t('ds_ov_reported')} value={agents.reported} hint={t('ds_ov_outstanding', { count: number(outstanding) })} to={deepScanLink({ tab: 'agents', view: 'reporting' })} />
            <Fact label={t('ds_ov_failed')} value={agents.failed} hint={t('ds_ov_failed_hint')} tone={agents.failed ? 'text-danger' : undefined} to={deepScanLink({ tab: 'agents', state: 'failed' })} />
            <Fact label={t('ds_ov_outdated')} value={agents.outdated} hint={t('ds_ov_current_version', { version: versions })} tone={agents.outdated ? 'text-warning' : undefined} to={deepScanLink({ tab: 'agents', view: 'updates' })} />
          </div>
          <div role="img" aria-label={t('ds_ov_bar', { reported: number(agents.reported), outstanding: number(outstanding), failed: number(agents.failed) })} className="flex h-2 gap-0.5 overflow-hidden rounded-full">
            {([[agents.reported, 'bg-primary'], [outstanding, 'bg-text-subtle'], [agents.failed, 'bg-danger']] as const).map(([count, color]) =>
              count > 0 && <span key={color} className={`min-w-1.5 ${color}`} style={{ flexGrow: count }} />)}
          </div>
        </Panel>
      )}

      <section>
        <Heading title={t('ds_ov_attention')} />
        <div className="divide-y divide-border rounded-xl border border-border bg-surface px-5">
          {notices.length === 0 && <p className="flex items-center gap-3 py-4 text-sm text-text-base"><Icon name="check" className="h-5 w-5 text-success" />{t('ds_ov_nothing')}</p>}
          {notices.map((item) => (
            <div key={item.key} className="flex flex-wrap items-center gap-x-4 gap-y-3 py-3.5">
              <Icon name={item.level} className={`h-5 w-5 ${item.level === 'error' ? 'text-danger' : 'text-warning'}`} />
              <div className="min-w-0 flex-1 basis-64">
                <p className="font-semibold text-text-base">{item.title}</p>
                {item.hint && <p className="mt-0.5 break-words text-sm text-text-muted">{item.hint}</p>}
              </div>
              <Link to={item.to} className={buttonLink.outline}>{item.action}</Link>
            </div>
          ))}
        </div>
      </section>

      <section>
        <Heading title={t('ds_ov_sources')} />
        <Table columns={[{ label: t('ds_col_source') }, { label: t('ds_col_devices'), align: 'right' }, { label: t('ds_col_last_run') }, { label: t('ds_col_next_run') }, { label: t('ds_state') }]} testId="deep-scan-sources">
          {(['windows', 'linux'] as const).map((platform) => {
            const entry = agents.platforms[platform]
            return (
              <tr key={platform}>
                <Cell><Two title={t(platform === 'windows' ? 'ds_src_windows' : 'ds_src_linux')} sub={t('ds_src_agent_hint')} to={entry.agents ? deepScanLink({ tab: 'agents' }) : deepScanLink({ tab: 'agents', view: 'install', platform })} /></Cell>
                <Cell align="right">{number(entry.agents)}</Cell>
                <Cell>{entry.agents ? when(entry.last_report_at) : '–'}</Cell>
                <Cell>{entry.agents ? t('ds_next_by_agent') : '–'}</Cell>
                <Cell>{state(entry.agents > 0, entry.failed)}</Cell>
              </tr>
            )
          })}
          <tr>
            <Cell><Two title={t('ds_src_agentless')} sub={t('ds_src_agentless_hint')} to={deepScanLink({ tab: 'scans' })} /></Cell>
            <Cell align="right">{number(agentless.devices)}</Cell>
            <Cell>{agentless.last_run_at ? when(agentless.last_run_at) : '–'}</Cell>
            <Cell>{agentless.devices ? t('ds_next_by_rule') : '–'}</Cell>
            <Cell>{state(agentless.devices > 0 || agentless.last_run_at !== null, agentless.failed)}</Cell>
          </tr>
          {showVmware && (
            <tr>
              <Cell><Two title={t('ds_tab_vmware')} sub={t('ds_src_vmware_hint')} to={deepScanLink({ tab: 'vmware' })} /></Cell>
              <Cell align="right">{number(vmware?.vms ?? 0)}</Cell>
              <Cell>{vmware?.last_discovery_at ? when(vmware.last_discovery_at) : '–'}</Cell>
              <Cell>{vmware?.next_scan_at ? when(vmware.next_scan_at) : vmware?.configured ? t('ds_next_manual') : '–'}</Cell>
              <Cell>{!vmware?.configured ? <Badge>{t('ds_not_configured')}</Badge> : notices.some((item) => item.key === 'vmware') ? <Badge variant="danger">{t('deep_scan_status_error')}</Badge> : vmware.last_discovery_at ? <Badge variant="success">{t('ds_ok')}</Badge> : <Badge>{t('ds_never')}</Badge>}</Cell>
            </tr>
          )}
        </Table>
      </section>
    </div>
  )
}
