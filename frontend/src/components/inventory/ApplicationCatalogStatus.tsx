import type { ApplicationCatalogCounts, ApplicationCatalogState, ApplicationSyncCounts, ApplicationSyncState } from '../../api/inventory'
import { useI18n } from '../../i18n'

export const CATALOG_STATES: ApplicationCatalogState[] = ['present', 'missing', 'ambiguous', 'unknown']
export const SYNC_STATES: ApplicationSyncState[] = ['synced', 'partial', 'not_synced', 'error', 'unknown']
const catalogLabels = {
  present: 'application_catalog_present', missing: 'application_catalog_missing',
  ambiguous: 'application_catalog_ambiguous', unknown: 'application_catalog_unknown',
} as const
const syncLabels = {
  synced: 'application_sync_synced', partial: 'application_sync_partial',
  not_synced: 'application_sync_not_synced', error: 'application_sync_error', unknown: 'application_catalog_unknown',
} as const
const badge = 'inline-flex rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap'

export function ApplicationCatalogLabel({ state }: { state: ApplicationCatalogState }) {
  const { t } = useI18n()
  return <>{t(catalogLabels[state])}</>
}

export function ApplicationSyncLabel({ state }: { state: ApplicationSyncState }) {
  const { t } = useI18n()
  return <>{t(syncLabels[state])}</>
}

export function ApplicationCatalogStatus({ state, objectId }: { state?: ApplicationCatalogState; objectId?: string | null }) {
  const { t } = useI18n()
  const value = state && CATALOG_STATES.includes(state) ? state : 'unknown'
  const color = value === 'present' ? 'bg-success/10 text-success' : value === 'ambiguous' ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400' : 'bg-surface2 text-text-muted'
  return <span className="inline-flex flex-wrap items-center gap-1.5">
    <span className={`${badge} ${color}`}><ApplicationCatalogLabel state={value} /></span>
    {value === 'present' && objectId && <span className="text-xs text-text-subtle" title={t('application_catalog_object')}>#{objectId}</span>}
  </span>
}

export function ApplicationCatalogSummary({ counts }: { counts?: ApplicationCatalogCounts }) {
  if (!counts) return <ApplicationCatalogStatus />
  const entries = CATALOG_STATES.filter(state => Number(counts[state]) > 0)
  if (!entries.length) return <span className="text-text-subtle">—</span>
  return <span className="flex flex-wrap gap-1.5">{entries.map(state => <span key={state} className="inline-flex items-center gap-1 text-xs text-text-muted">
    <span>{counts[state]}</span><ApplicationCatalogStatus state={state} />
  </span>)}</span>
}

export function ApplicationSyncStatus({ state, counts }: { state?: ApplicationSyncState; counts?: ApplicationSyncCounts }) {
  const { t } = useI18n()
  const value = state && SYNC_STATES.includes(state) ? state : 'unknown'
  const title = counts ? (['synced', 'not_synced', 'error', 'unknown'] as const)
    .filter(key => counts[key] > 0).map(key => `${t(syncLabels[key])}: ${counts[key]}`).join(' · ') : undefined
  const color = value === 'synced' ? 'bg-success/10 text-success' : value === 'error' ? 'bg-danger/10 text-danger' : value === 'partial' ? 'bg-amber-500/10 text-amber-600 dark:text-amber-400' : 'bg-surface2 text-text-muted'
  return <span className={`${badge} ${color}`} title={title}><ApplicationSyncLabel state={value} /></span>
}
