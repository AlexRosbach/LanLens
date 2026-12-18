import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { deepScanOverviewApi, type DeepScanOverview } from '../api/deepScanOverview'
import AgentsTab, { AGENT_VIEWS, type AgentView } from '../components/deep-scan/AgentsTab'
import OverviewTab from '../components/deep-scan/OverviewTab'
import ScansTab, { SCAN_VIEWS, type ScanView } from '../components/deep-scan/ScansTab'
import VmwareTab, { VMWARE_VIEWS, type VmwareView } from '../components/deep-scan/VmwareTab'
import { deepScanLink } from '../components/deep-scan/parts'
import { useI18n } from '../i18n'
import { useUiSettingsStore } from '../store/uiSettingsStore'

const TABS = ['overview', 'agents', 'scans', 'vmware'] as const
type Tab = typeof TABS[number]

// Addresses of earlier versions, as used in documentation and bookmarks.
const FORMER: Record<string, { tab: Tab; view?: string; platform?: string }> = {
  configuration: { tab: 'scans' }, vsphere: { tab: 'vmware' },
  windows_agent: { tab: 'agents', view: 'install', platform: 'windows' }, linux_agent: { tab: 'agents', view: 'install', platform: 'linux' },
}

export default function DeepScanSettings() {
  const { t } = useI18n()
  const showVsphere = useUiSettingsStore((state) => state.showVsphere)
  // Tab and view are part of the address, so hints and documentation can link to them.
  const [params] = useSearchParams()
  const former = FORMER[params.get('tab') ?? '']
  const requested = former?.tab ?? TABS.find((name) => name === params.get('tab')) ?? 'overview'
  const tab: Tab = requested === 'vmware' && !showVsphere ? 'overview' : requested
  const view = former?.view ?? params.get('view')
  const platform = former?.platform ?? params.get('platform')
  const [overview, setOverview] = useState<DeepScanOverview | null>(null)
  const [failed, setFailed] = useState(false)

  const load = useCallback(async () => {
    try { setOverview(await deepScanOverviewApi.get()); setFailed(false) } catch { setFailed(true) }
  }, [])
  useEffect(() => { if (tab === 'overview' || tab === 'scans') void load() }, [tab, view, load])

  const labels: Record<Tab, string> = { overview: t('ds_tab_overview'), agents: t('ds_tab_agents'), scans: t('ds_tab_scans'), vmware: t('ds_tab_vmware') }
  return (
    <div className="mx-auto max-w-[1280px] space-y-5">
      <h1 className="text-2xl font-bold tracking-tight text-text-base">{t('nav_deep_scan')}</h1>
      <nav aria-label={t('ds_sections')} className="flex gap-6 overflow-x-auto border-b border-border">
        {TABS.filter((name) => name !== 'vmware' || showVsphere).map((name) => (
          <Link key={name} to={deepScanLink({ tab: name })} aria-current={tab === name ? 'page' : undefined}
            className={`-mb-px whitespace-nowrap border-b-2 px-0.5 py-2.5 text-[15px] font-semibold ${tab === name ? 'border-primary text-text-base' : 'border-transparent text-text-muted hover:text-text-base'}`}>
            {labels[name]}
          </Link>
        ))}
      </nav>
      {tab === 'overview' && <OverviewTab overview={overview} failed={failed} onRetry={load} showVmware={showVsphere} />}
      {tab === 'agents' && <AgentsTab view={AGENT_VIEWS.find((name) => name === view) ?? 'installed' as AgentView} platform={platform === 'linux' ? 'linux' : 'windows'} state={params.get('state') ?? 'all'} />}
      {tab === 'scans' && <ScansTab view={SCAN_VIEWS.find((name) => name === view) ?? 'rules' as ScanView} overview={overview} onChanged={load} />}
      {tab === 'vmware' && <VmwareTab view={VMWARE_VIEWS.find((name) => name === view) ?? 'inventory' as VmwareView} />}
    </div>
  )
}
