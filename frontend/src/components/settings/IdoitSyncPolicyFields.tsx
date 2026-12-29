import type { IdoitSyncCondition, IdoitSyncPolicy } from '../../api/idoit'
import { useI18n } from '../../i18n'

const conditions: IdoitSyncCondition[] = ['known_sysid', 'agent_installed', 'manual']
const selectClass = 'w-full rounded-lg border border-border bg-surface px-3 py-2 text-sm text-text-base'

interface Props {
  policy: IdoitSyncPolicy
  onChange: (changes: Partial<IdoitSyncPolicy>) => void
  disabled: boolean
}

export default function IdoitSyncPolicyFields({ policy, onChange, disabled }: Props) {
  const { t } = useI18n()
  const scope = policy.idoit_sync_scope
  const selected = policy.idoit_sync_conditions ?? []

  function changeScope(next: IdoitSyncPolicy['idoit_sync_scope']) {
    // When extending a preset, keep its restriction unless a custom list already exists.
    if (next === 'custom' && !selected.length && (scope === 'known_sysid' || scope === 'manual')) {
      onChange({ idoit_sync_scope: next, idoit_sync_conditions: [scope], idoit_sync_match: 'all' })
    } else {
      onChange({ idoit_sync_scope: next })
    }
  }

  return (
    <fieldset className="min-w-0 max-w-md" disabled={disabled}>
      <label htmlFor="idoit-sync-scope" className="block text-sm text-text-subtle mb-1">{t('idoit_sync_scope')}</label>
      <select id="idoit-sync-scope" className={selectClass} value={scope || 'all'}
        onChange={e => changeScope(e.target.value as IdoitSyncPolicy['idoit_sync_scope'])}>
        <option value="all">{t('idoit_sync_scope_all')}</option>
        <option value="manual">{t('idoit_sync_scope_manual')}</option>
        <option value="known_sysid">{t('idoit_sync_scope_known_sysid')}</option>
        <option value="custom">{t('idoit_sync_scope_custom')}</option>
      </select>
      {scope === 'custom' ? (
        <fieldset className="mt-3 min-w-0 space-y-3 rounded-lg border border-border p-3">
          <legend className="px-1 text-sm font-medium text-text-base">{t('idoit_sync_conditions')}</legend>
          <select aria-label={t('idoit_sync_match')} className={selectClass} value={policy.idoit_sync_match ?? 'all'}
            onChange={e => onChange({ idoit_sync_match: e.target.value === 'any' ? 'any' : 'all' })}>
            <option value="all">{t('idoit_sync_match_all')}</option>
            <option value="any">{t('idoit_sync_match_any')}</option>
          </select>
          {conditions.map(condition => (
            <div key={condition}>
              <label className="flex items-start gap-2 text-sm text-text-base">
                <input type="checkbox" className="mt-1" checked={selected.includes(condition)}
                  aria-describedby={condition === 'agent_installed' ? 'idoit-agent-hint' : undefined}
                  onChange={e => onChange({ idoit_sync_conditions: e.target.checked
                    ? [...selected, condition] : selected.filter(item => item !== condition) })} />
                {t(`idoit_condition_${condition}`)}
              </label>
              {condition === 'agent_installed' && (
                <p id="idoit-agent-hint" className="mt-1 pl-5 text-xs text-text-subtle">{t('idoit_agent_hint')}</p>
              )}
            </div>
          ))}
          {!selected.length && <p role="alert" className="text-sm text-warning">{t('idoit_conditions_required')}</p>}
          <p className="text-xs text-text-subtle">{t('idoit_custom_scope_hint')}</p>
        </fieldset>
      ) : <p className="mt-1 text-xs text-text-subtle">{t('idoit_sync_scope_hint')}</p>}
    </fieldset>
  )
}
