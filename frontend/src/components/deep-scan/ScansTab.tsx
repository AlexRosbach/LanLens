import { useEffect, useState } from 'react'
import { autoScanRulesApi, type AutoScanRule } from '../../api/autoScanRules'
import { credentialsApi, type Credential } from '../../api/credentials'
import type { DeepScanOverview } from '../../api/deepScanOverview'
import { useI18n } from '../../i18n'
import Button from '../ui/Button'
import Credentials from './Credentials'
import { Icon, LoadError } from '../ui/kit'
import ScanProfiles from './ScanProfiles'
import ScanRules from './ScanRules'
import SubNav from './SubNav'

export const SCAN_VIEWS = ['rules', 'credentials', 'profiles'] as const
export type ScanView = typeof SCAN_VIEWS[number]

/** Scans for devices without an agent: rules, the credentials they use and what they read. */
export default function ScansTab({ view, overview, onChanged }: { view: ScanView; overview: DeepScanOverview | null; onChanged: () => Promise<void> }) {
  const { t } = useI18n()
  const [credentials, setCredentials] = useState<Credential[] | null>(null)
  const [rules, setRules] = useState<AutoScanRule[] | null>(null)
  const [failed, setFailed] = useState(false)
  const [adding, setAdding] = useState(false)

  async function load() {
    try {
      const [first, second] = await Promise.all([credentialsApi.list(), autoScanRulesApi.list()])
      setCredentials(first.data); setRules(second); setFailed(false)
    } catch { setFailed(true) }
  }
  useEffect(() => { void load() }, [])
  useEffect(() => { setAdding(false) }, [view])
  const changed = async () => { await Promise.all([load(), onChanged()]) }

  const action = view === 'rules'
    ? !!credentials?.length && <Button onClick={() => setAdding(true)}><Icon name="plus" />{t('ds_ru_add')}</Button>
    : view === 'credentials' && <Button onClick={() => setAdding(true)}><Icon name="plus" />{t('ds_cr_add')}</Button>
  return (
    <div className="space-y-5">
      <SubNav tab="scans" active={view} action={action} views={[['rules', t('ds_ru_tab')], ['credentials', t('ds_cr_tab')], ['profiles', t('ds_pr_tab')]]} />
      {!credentials || !rules ? (failed ? <LoadError onRetry={() => void load()} /> : <p className="text-sm text-text-muted">{t('loading')}</p>)
        : view === 'rules' ? <ScanRules {...{ rules, credentials, overview, adding }} onAdding={setAdding} onChanged={changed} />
          : view === 'credentials' ? <Credentials {...{ rules, credentials, overview, adding }} onAdding={setAdding} onChanged={changed} />
            : <ScanProfiles rules={rules} />}
    </div>
  )
}
