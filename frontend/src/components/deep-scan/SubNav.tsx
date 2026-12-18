import type { ReactNode } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useI18n } from '../../i18n'
import { deepScanLink, SelectField } from '../ui/kit'

interface Props { tab: string; views: readonly (readonly [string, string])[]; active: string; action?: ReactNode }

/** Second level below the tabs, with the one main action of the page at the right. */
export default function SubNav({ tab, views, active, action }: Props) {
  const { t } = useI18n()
  const navigate = useNavigate()
  return (
    <div className="flex min-h-10 flex-wrap items-center justify-between gap-3">
      <nav aria-label={t('ds_view')} className="hidden flex-wrap gap-1 sm:flex">
        {views.map(([view, label]) => (
          <Link key={view} to={deepScanLink({ tab, view })} aria-current={active === view ? 'page' : undefined}
            className={`rounded-lg px-3.5 py-2 text-sm ${active === view ? 'bg-surface2 font-semibold text-text-base' : 'font-medium text-text-muted hover:text-text-base'}`}>{label}</Link>
        ))}
      </nav>
      <div className="w-full sm:hidden">
        <SelectField label={t('ds_view')} hideLabel options={views} value={active} onChange={(event) => navigate(deepScanLink({ tab, view: event.target.value }))} />
      </div>
      {action}
    </div>
  )
}
