import { useEffect, useId, useRef } from 'react'
import { useI18n } from '../../i18n'

interface DrawerProps {
  title: string
  subtitle?: string
  onClose: () => void
  children: React.ReactNode
  footer?: React.ReactNode
}

const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])'

/** Panel at the right edge for editing one entry while its list stays visible. */
export default function Drawer({ title, subtitle, onClose, children, footer }: DrawerProps) {
  const { t } = useI18n()
  const titleId = useId()
  const panel = useRef<HTMLDivElement>(null)
  const close = useRef(onClose)
  close.current = onClose

  useEffect(() => {
    const before = document.activeElement as HTMLElement | null
    panel.current?.focus()
    const handler = (event: KeyboardEvent) => {
      if (event.key === 'Escape') close.current()
      if (event.key !== 'Tab' || !panel.current) return
      const items = [...panel.current.querySelectorAll<HTMLElement>(FOCUSABLE)]
      const first = items[0], last = items[items.length - 1]
      const inside = panel.current.contains(document.activeElement)
      if (event.shiftKey && (!inside || document.activeElement === first || document.activeElement === panel.current)) {
        event.preventDefault(); last?.focus()
      } else if (!event.shiftKey && (!inside || document.activeElement === last)) {
        event.preventDefault(); first?.focus()
      }
    }
    document.addEventListener('keydown', handler)
    return () => { document.removeEventListener('keydown', handler); before?.focus?.() }
  }, [])

  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div className="absolute inset-0 bg-black/60" onClick={onClose} aria-hidden="true" />
      <div ref={panel} tabIndex={-1} role="dialog" aria-modal="true" aria-labelledby={titleId}
        className="relative flex h-full w-full max-w-[480px] flex-col border-l border-border bg-surface shadow-2xl outline-none">
        <div className="flex items-start justify-between gap-4 border-b border-border px-6 py-5">
          <div className="min-w-0">
            <h2 id={titleId} className="break-words text-lg font-semibold text-text-base">{title}</h2>
            {subtitle && <p className="mt-1 break-words text-sm text-text-muted">{subtitle}</p>}
          </div>
          <button type="button" aria-label={t('ds_close')} onClick={onClose}
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-border text-text-muted hover:border-primary hover:text-text-base">
            <svg className="h-4 w-4" fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden="true">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>
        <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5">{children}</div>
        {footer && <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border px-6 py-4">{footer}</div>}
      </div>
    </div>
  )
}
