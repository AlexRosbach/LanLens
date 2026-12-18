import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { agentFleetApi, type AgentListQuery, type AgentOverview } from '../../api/agents'
import { useI18n } from '../../i18n'
import AgentInstall from './AgentInstall'
import AgentReporting from './AgentReporting'
import AgentUpdates from './AgentUpdates'
import InstalledAgents, { AGENTS_PER_PAGE, AGENT_STATES } from './InstalledAgents'
import { buttonLink, deepScanLink, Icon, LoadError } from '../ui/kit'
import SubNav from './SubNav'

export const AGENT_VIEWS = ['installed', 'install', 'updates', 'reporting'] as const
export type AgentView = typeof AGENT_VIEWS[number]
const REFRESH_MS = 15000

export default function AgentsTab({ view, platform, state }: { view: AgentView; platform: 'windows' | 'linux'; state: string }) {
  const { t } = useI18n()
  const [query, setQuery] = useState<AgentListQuery>(() => ({ view: AGENT_STATES.find((name) => name === state) ?? 'all', search: '', platform: '', segment_id: '', offset: 0 }))
  const [overview, setOverview] = useState<AgentOverview | null>(null)
  const [failed, setFailed] = useState(false)

  const refresh = useCallback(async () => {
    setOverview(await agentFleetApi.overview(query, { limit: AGENTS_PER_PAGE }))
    setFailed(false)
  }, [query])

  useEffect(() => {
    if (view === 'install') return
    let active = true
    const load = () => agentFleetApi.overview(query, { limit: AGENTS_PER_PAGE })
      .then((data) => { if (active) { setOverview(data); setFailed(false) } }).catch(() => { if (active) setFailed(true) })
    void load()
    const timer = window.setInterval(load, REFRESH_MS)
    return () => { active = false; window.clearInterval(timer) }
  }, [query, view])

  return (
    <div className="space-y-5" data-testid="agent-management">
      <SubNav tab="agents" active={view}
        views={[['installed', t('ds_ag_installed')], ['install', t('ds_ag_install')], ['updates', t('ds_ag_updates')], ['reporting', t('ds_ag_reporting')]]}
        action={view === 'installed' && <Link className={buttonLink.primary} to={deepScanLink({ tab: 'agents', view: 'install' })}><Icon name="plus" />{t('ds_ag_install_action')}</Link>} />
      {view === 'install' ? <AgentInstall key={platform} initialPlatform={platform} />
        : !overview ? (failed ? <LoadError onRetry={() => void refresh().catch(() => {})} /> : <p className="text-sm text-text-muted">{t('loading')}</p>)
          : view === 'installed' ? <InstalledAgents overview={overview} query={query} onQuery={setQuery} onChanged={refresh} />
            : view === 'updates' ? <AgentUpdates overview={overview} onChanged={refresh} />
              : <AgentReporting overview={overview} onChanged={refresh} />}
    </div>
  )
}
