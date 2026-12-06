import { useI18n } from '../../i18n'
import Badge from '../ui/Badge'

type Tone = 'success' | 'warning' | 'danger' | 'primary' | 'muted'
type Key = Parameters<ReturnType<typeof useI18n>['t']>[0]
type Props = { status?: string | null; syncEnabled?: boolean; lastError?: string | null }

function presentation({ status, syncEnabled }: Props): { tone: Tone; label: Key; hint: Key } {
  switch (status) {
    case 'synced':
      return { tone: 'success', label: 'idoit_state_synced', hint: 'idoit_state_synced_hint' }
    case 'synced_with_warnings':
      return { tone: 'warning', label: 'idoit_state_warnings', hint: 'idoit_state_warnings_hint' }
    case 'error':
      return { tone: 'danger', label: 'idoit_state_failed', hint: 'idoit_state_failed_hint' }
    case 'mapping_error':
      return { tone: 'danger', label: 'idoit_state_mapping', hint: 'idoit_state_mapping_hint' }
    case 'match_required':
      return { tone: 'muted', label: 'idoit_state_unmatched', hint: 'idoit_state_unmatched_hint' }
    case 'skipped':
      return { tone: 'muted', label: 'idoit_state_skipped', hint: syncEnabled === false ? 'idoit_state_disabled_hint' : 'idoit_state_skipped_hint' }
    case 'linked':
      return { tone: 'primary', label: 'idoit_state_linked', hint: 'idoit_state_linked_hint' }
    case 'pending_changes':
      return { tone: 'primary', label: 'idoit_state_pending', hint: 'idoit_state_preview_hint' }
    case 'validated':
    case 'preview_ready':
    case 'validated_pending_sync':
      return { tone: 'primary', label: 'idoit_state_preview', hint: 'idoit_state_preview_hint' }
    default:
      return { tone: 'muted', label: 'idoit_state_not_run', hint: syncEnabled === false ? 'idoit_state_disabled_hint' : 'idoit_state_not_run_hint' }
  }
}

export function IdoitSyncStatusBadge(props: Props) {
  const { t } = useI18n()
  const state = presentation(props)
  return <Badge variant={state.tone} dot>{t(state.label)}</Badge>
}

const tones: Record<Tone, string> = {
  success: 'border-success/20 bg-success-dim text-success',
  warning: 'border-warning/25 bg-warning-dim text-warning',
  danger: 'border-danger/25 bg-danger-dim text-danger',
  primary: 'border-primary/20 bg-primary-dim text-primary',
  muted: 'border-border bg-surface2/40 text-text-muted',
}

export default function IdoitSyncStatus(props: Props) {
  const { t } = useI18n()
  const state = presentation(props)
  return <section aria-label={t('idoit_sync')} data-testid="idoit-sync-status" data-tone={state.tone}
    className={`mb-4 rounded-lg border px-3 py-2.5 text-xs ${tones[state.tone]}`}>
    <p>{t(state.hint)}</p>
    {props.lastError && <details className="mt-2">
      <summary className="cursor-pointer font-medium">{t('debug_details')}</summary>
      <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words rounded bg-surface/70 p-3 font-sans text-text-muted">{props.lastError}</pre>
    </details>}
  </section>
}
