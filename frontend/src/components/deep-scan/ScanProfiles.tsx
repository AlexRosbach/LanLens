import type { AutoScanRule } from '../../api/autoScanRules'
import type { CredentialType } from '../../api/credentials'
import { useI18n, type TranslationKey } from '../../i18n'
import { Cell, Icon, Table } from '../ui/kit'

export const PROFILES: { key: string; systems: CredentialType[] }[] = [
  { key: 'hardware_only', systems: ['linux_ssh', 'windows_winrm'] },
  { key: 'os_services', systems: ['linux_ssh', 'windows_winrm'] },
  { key: 'linux_container_host', systems: ['linux_ssh'] },
  { key: 'windows_audit', systems: ['windows_winrm'] },
  { key: 'hypervisor_inventory', systems: ['linux_ssh'] },
  { key: 'full', systems: ['linux_ssh', 'windows_winrm'] },
]
export const profileLabel = (key: string) => `ds_pr_${key}` as TranslationKey

// One flag per profile, in the order above.
const DATA: [TranslationKey, string][] = [
  ['ds_pd_vendor', '111111'], ['ds_pd_hardware', '111111'], ['ds_pd_os', '111111'], ['ds_pd_services', '011111'],
  ['ds_pd_containers', '001001'], ['ds_pd_roles', '000101'], ['ds_pd_vms', '000011'], ['ds_pd_matching', '000011'],
]
export const profileData = (key: string) => {
  const index = PROFILES.findIndex((profile) => profile.key === key)
  return DATA.filter(([, flags]) => flags[index] === '1').map(([label]) => label)
}

export default function ScanProfiles({ rules }: { rules: AutoScanRule[] }) {
  const { t } = useI18n()
  return (
    <div className="space-y-4">
      <p className="max-w-3xl text-sm text-text-muted">{t('ds_pr_intro')}</p>
      <Table minWidth={860} testId="scan-profiles" columns={[{ label: t('ds_pr_data'), className: 'w-[28%]' }, ...PROFILES.map((profile) => ({ label: t(profileLabel(profile.key)), align: 'center' as const }))]}>
        <tr>
          <Cell className="text-[13px] text-text-muted">{t('ds_pr_suitable')}</Cell>
          {PROFILES.map((profile) => <Cell key={profile.key} align="center" className="text-[13px]"><span className="text-text-muted">{profile.systems.map((system) => system === 'linux_ssh' ? 'Linux' : 'Windows').join(', ')}</span></Cell>)}
        </tr>
        {DATA.map(([label, flags]) => (
          <tr key={label}>
            <Cell className="font-medium">{t(label)}</Cell>
            {PROFILES.map((profile, index) => (
              <Cell key={profile.key} align="center">{flags[index] === '1'
                ? <><Icon name="check" className="mx-auto h-[18px] w-[18px] text-success" /><span className="sr-only">{t('ds_pr_included')}</span></>
                : <><span aria-hidden="true" className="text-text-subtle">–</span><span className="sr-only">{t('ds_pr_not_included')}</span></>}</Cell>
            ))}
          </tr>
        ))}
        <tr>
          <Cell className="text-[13px] text-text-muted">{t('ds_pr_in_rules')}</Cell>
          {PROFILES.map((profile) => <Cell key={profile.key} align="center">{rules.filter((rule) => rule.scan_profile === profile.key).length}</Cell>)}
        </tr>
      </Table>
      <p className="text-[13px] text-text-muted">{t('ds_pr_note')}</p>
    </div>
  )
}
