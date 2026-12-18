/** Small label and value pairs of the device page. */
export function InfoRow({ label, value, mono = false, tone = 'default' }: { label: string; value?: string | null; mono?: boolean; tone?: 'default' | 'success' | 'warning' }) {
  if (!value) return null
  const toneClass = tone === 'success' ? 'text-success' : tone === 'warning' ? 'text-warning' : 'text-text-base'
  return (
    <div className="min-w-0">
      <p className="mb-0.5 text-[13px] text-text-muted">{label}</p>
      <p className={`break-words text-sm ${toneClass} ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  )
}

export function Metric({ label, value, tone = 'default' }: { label: string; value: string | number; tone?: 'default' | 'danger' | 'primary' }) {
  const toneClass = { default: 'text-text-base', danger: 'text-danger', primary: 'text-accent' }[tone]
  return (
    <div className="rounded-lg border border-border bg-surface2/45 px-3 py-2">
      <p className="text-[13px] text-text-muted">{label}</p>
      <p className={`mt-1 truncate text-sm font-semibold ${toneClass}`}>{value}</p>
    </div>
  )
}
