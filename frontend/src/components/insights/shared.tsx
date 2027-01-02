import { useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { useI18n, type TranslationKey } from '../../i18n'
import { useAuthStore } from '../../store/authStore'
import { useUiSettingsStore, type OptionalFeature } from '../../store/uiSettingsStore'

/** Waits for the settings and shows the page only if its feature is turned on. */
export function FeatureGate({ feature, children }: { feature: OptionalFeature; children: ReactNode }) {
  const { t } = useI18n()
  const enabled = useUiSettingsStore((state) => state.advancedViewEnabled && state.features[feature])
  const fetchSettings = useUiSettingsStore((state) => state.fetchUiSettings)
  const [ready, setReady] = useState(false)
  useEffect(() => {
    let active = true
    fetchSettings().catch(() => {}).finally(() => { if (active) setReady(true) })
    return () => { active = false }
  }, [fetchSettings])
  if (!ready) return <p className="text-sm text-text-muted">{t('loading')}</p>
  if (!enabled) return <p className="text-text-muted">{t('in_disabled')} <Link className="text-accent underline" to="/settings">{t('nav_settings')}</Link></p>
  return <>{children}</>
}

/** Without user management everyone administers LanLens. */
export const useIsAdmin = () => useAuthStore((state) => state.user?.role ?? 'admin') === 'admin'

export function PageTitle({ title, intro, children }: { title: string; intro: string; children?: ReactNode }) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0 flex-1 basis-80">
        <h1 className="text-2xl font-bold tracking-tight text-text-base">{title}</h1>
        <p className="mt-1 max-w-3xl text-sm text-text-muted">{intro}</p>
      </div>
      {children && <div className="flex flex-wrap gap-2">{children}</div>}
    </div>
  )
}

export function Tabs<T extends string>({ base, current, tabs, onChange }: { base: string; current: T; tabs: readonly (readonly [T, string])[]; onChange?: () => void }) {
  const { t } = useI18n()
  return (
    <nav aria-label={t('ds_view')} className="flex flex-wrap gap-1">
      {tabs.map(([key, label], index) => (
        <Link key={key} to={index === 0 ? base : `${base}?view=${key}`} aria-current={current === key ? 'page' : undefined} onClick={onChange}
          className={`rounded-lg px-3.5 py-2 text-sm ${current === key ? 'bg-surface2 font-semibold text-text-base' : 'font-medium text-text-muted hover:text-text-base'}`}>{label}</Link>
      ))}
    </nav>
  )
}

export interface Figure { label: string; value: string; hint?: string; tone?: string }
export function Figures({ items, testId }: { items: Figure[]; testId?: string }) {
  return (
    <section className="flex flex-wrap gap-x-6 gap-y-5 rounded-xl border border-border bg-surface p-5" data-testid={testId}>
      {items.map((item) => (
        <div key={item.label} className="flex-1 basis-40">
          <p className="text-[13px] text-text-muted">{item.label}</p>
          <p className={`mt-1 text-[28px] font-bold leading-tight tabular-nums ${item.tone ?? 'text-text-base'}`}>{item.value}</p>
          {item.hint && <p className="mt-1 text-[13px] text-text-muted">{item.hint}</p>}
        </div>
      ))}
    </section>
  )
}

export const Note = ({ children }: { children: ReactNode }) => <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{children}</p>

export function formatBytes(value: number, lang: string): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  const index = Math.min(units.length - 1, value > 0 ? Math.floor(Math.log10(value) / 3) : 0)
  return `${(value / 1000 ** index).toLocaleString(lang, { maximumFractionDigits: index === 0 || value / 1000 ** index >= 100 ? 0 : 1 })} ${units[index]}`
}

/** A calendar day stored in UTC, shown without shifting it into the local zone. */
export const formatDay = (value: string | null | undefined, lang: string) => value
  ? new Intl.DateTimeFormat(lang, { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(value)) : '–'

export type TextKey = TranslationKey
