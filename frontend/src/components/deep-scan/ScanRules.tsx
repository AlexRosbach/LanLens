import { useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { autoScanRulesApi, type AutoScanRule } from '../../api/autoScanRules'
import type { Credential } from '../../api/credentials'
import type { DeepScanOverview, ScanResults } from '../../api/deepScanOverview'
import { useI18n } from '../../i18n'
import { formatDayTime } from '../../utils/formatters'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import Drawer from '../ui/Drawer'
import { buttonLink, Cell, deepScanLink, Empty, errorDetail, IntervalField, SelectField, Table, TextField, Toggle, Two, useIntervalText } from '../ui/kit'
import { useSort } from '../ui/sorting'
import { PROFILES, profileData, profileLabel } from './ScanProfiles'

const DEVICE_CLASSES = [
  'Server', 'Linux Server', 'Windows Server', 'VM', 'Linux VM', 'Windows VM', 'Workstation', 'Linux Workstation', 'Windows Workstation',
  'NAS', 'Router', 'Switch', 'AP', 'Firewall', 'Mobile', 'TV', 'VoIP', 'IoT', 'Printer', 'Camera', 'Unknown',
]
const MAX_MINUTES = 525600

/** The scheduler uses WinRM only for Windows classes and SSH only for the others. */
const usable = (deviceClass: string, credential?: Credential) => !credential
  || (credential.credential_type === 'windows_winrm') === deviceClass.startsWith('Windows')

export function ResultBadge({ result, unused, muted }: { result?: ScanResults; unused: string; muted?: boolean }) {
  const { t, lang } = useI18n()
  if (!result?.last_run_at) return <span className="text-text-muted">{unused}</span>
  return (
    <div title={result.last_error ?? undefined}>
      {result.failed > 0 ? <Badge variant={muted ? 'muted' : 'danger'}>{t('ds_failed_count', { count: result.failed })}</Badge>
        : <Badge variant={muted ? 'muted' : 'success'}>{t('ds_succeeded_count', { count: result.succeeded })}</Badge>}
      <p className="mt-1 text-[13px] text-text-muted">{formatDayTime(result.last_run_at, lang)}</p>
    </div>
  )
}

interface Props {
  rules: AutoScanRule[]
  credentials: Credential[]
  overview: DeepScanOverview | null
  adding: boolean
  onAdding: (adding: boolean) => void
  onChanged: () => Promise<void>
}

export default function ScanRules({ rules, credentials, overview, adding, onAdding, onChanged }: Props) {
  const { t, lang } = useI18n()
  const intervalText = useIntervalText()
  const [editing, setEditing] = useState<AutoScanRule | null>(null)
  const [busy, setBusy] = useState(false)
  const sort = useSort()
  const close = () => { setEditing(null); onAdding(false) }

  async function toggle(rule: AutoScanRule, enabled: boolean) {
    setBusy(true)
    try { await autoScanRulesApi.update(rule.id, { enabled }); await onChanged() } catch { toast.error(t('deep_scan_rule_update_failed')) } finally { setBusy(false) }
  }

  const resultOf = (rule: AutoScanRule) => overview?.rules.find((item) => item.rule_id === rule.id)
  const credentialName = (rule: AutoScanRule) => credentials.find((item) => item.id === rule.credential_id)?.name ?? `#${rule.credential_id}`

  return (
    <div className="space-y-4">
      <p className="max-w-3xl text-sm text-text-muted">{t('ds_ru_intro')}</p>
      {rules.length === 0 ? (
        <Empty title={t('ds_ru_none')} hint={credentials.length ? t('ds_ru_none_hint') : `${t('ds_ru_none_hint')} ${t('ds_ru_need_cred')}`}>
          {credentials.length ? <Button onClick={() => onAdding(true)}>{t('ds_ru_add')}</Button>
            : <Link className={buttonLink.primary} to={deepScanLink({ tab: 'scans', view: 'credentials' })}>{t('ds_cr_add')}</Link>}
        </Empty>
      ) : (
        <Table sort={sort} minWidth={960} testId="scan-rules" columns={[{ sortKey: 'name', label: t('ds_ru_rule') }, { sortKey: 'devices', label: t('ds_col_devices') }, { sortKey: 'credential', label: t('ds_cr_tab') }, { sortKey: 'profile', label: t('ds_ru_scope') }, { sortKey: 'runs', label: t('ds_ru_runs') }, { sortKey: 'last_run_at', label: t('ds_col_last_run') }, { label: t('edit'), hidden: true }]}>
          {sort.apply(rules, {
            devices: (rule) => resultOf(rule)?.devices,
            credential: credentialName,
            profile: (rule) => t(profileLabel(rule.scan_profile)),
            runs: (rule) => rule.enabled ? rule.interval_minutes : null,
            last_run_at: (rule) => resultOf(rule)?.last_run_at,
          }).map((rule) => {
            const result = resultOf(rule)
            return (
              <tr key={rule.id}>
                <Cell><div className="flex items-center gap-3"><Toggle label={t('ds_ru_active', { name: rule.name })} checked={rule.enabled} disabled={busy} onChange={(enabled) => void toggle(rule, enabled)} /><span className="font-semibold">{rule.name}</span></div></Cell>
                <Cell><Two title={result ? result.devices === 1 ? t('ds_one_device') : t('ds_devices_count', { count: result.devices.toLocaleString(lang) }) : '–'} sub={rule.device_class ?? t('deep_scan_all_device_classes')} /></Cell>
                <Cell>{credentialName(rule)}</Cell>
                <Cell>{t(profileLabel(rule.scan_profile))}</Cell>
                <Cell>{rule.enabled ? intervalText(rule.interval_minutes) : <span className="text-text-muted">{t('ds_ru_paused')}</span>}</Cell>
                <Cell><ResultBadge result={result} unused={t('ds_never')} muted={!rule.enabled} /></Cell>
                <Cell align="right"><button type="button" aria-label={`${t('edit')}: ${rule.name}`} className="text-sm font-medium text-accent hover:underline" onClick={() => setEditing(rule)}>{t('edit')}</button></Cell>
              </tr>
            )
          })}
        </Table>
      )}
      {(adding || editing) && <RuleDrawer key={editing?.id ?? 'new'} rule={editing} credentials={credentials} classes={overview?.device_classes} onClose={close} onSaved={async () => { close(); await onChanged() }} />}
    </div>
  )
}

function RuleDrawer({ rule, credentials, classes, onClose, onSaved }: { rule: AutoScanRule | null; credentials: Credential[]; classes?: Record<string, number>; onClose: () => void; onSaved: () => Promise<void> }) {
  const { t, lang } = useI18n()
  const [name, setName] = useState(rule?.name ?? '')
  const [deviceClass, setDeviceClass] = useState(rule?.device_class ?? '')
  const [credentialId, setCredentialId] = useState<number | null>(rule?.credential_id ?? (credentials.length === 1 ? credentials[0].id : null))
  const [profile, setProfile] = useState(rule?.scan_profile ?? 'os_services')
  const [minutes, setMinutes] = useState(rule?.interval_minutes ?? 720)
  const [busy, setBusy] = useState(false)
  const credential = credentials.find((item) => item.id === credentialId)
  const profiles = PROFILES.filter((item) => !credential || item.systems.includes(credential.credential_type) || item.key === rule?.scan_profile)
  const offered = DEVICE_CLASSES.filter((item) => usable(item, credential) || item === deviceClass)
  const matches = classes && credential
    ? Object.entries(classes).filter(([key]) => usable(key, credential) && (!deviceClass || key === deviceClass)).reduce((sum, [, count]) => sum + count, 0) : null

  function choose(id: number | null) {
    const next = credentials.find((item) => item.id === id)
    setCredentialId(id)
    if (deviceClass && !usable(deviceClass, next)) setDeviceClass('')
    if (next && !PROFILES.some((item) => item.key === profile && item.systems.includes(next.credential_type))) setProfile('os_services')
  }

  async function save() {
    if (credentialId === null) return
    setBusy(true)
    const data = { name: name.trim(), device_class: deviceClass || null, credential_id: credentialId, scan_profile: profile, interval_minutes: minutes }
    try {
      if (rule) await autoScanRulesApi.update(rule.id, data)
      else await autoScanRulesApi.create({ ...data, enabled: true })
      toast.success(t(rule ? 'deep_scan_rule_saved' : 'deep_scan_rule_created'))
      await onSaved()
    } catch (error) {
      toast.error(errorDetail(error) ?? t('deep_scan_rule_save_failed'))
      setBusy(false)
    }
  }
  async function remove() {
    if (!rule || !window.confirm(t('ds_ru_delete_confirm', { name: rule.name }))) return
    setBusy(true)
    try {
      await autoScanRulesApi.delete(rule.id)
      toast.success(t('deep_scan_rule_deleted'))
      await onSaved()
    } catch { toast.error(t('deep_scan_rule_delete_failed')); setBusy(false) }
  }

  return (
    <Drawer title={rule?.name ?? t('ds_ru_new')} subtitle={t('ds_ru_sub')} onClose={onClose} footer={<>
      {rule && <Button variant="ghost" className="mr-auto" disabled={busy} onClick={remove}><span className="text-danger">{t('ds_ru_delete')}</span></Button>}
      <Button variant="outline" onClick={onClose}>{t('cancel')}</Button>
      <Button onClick={save} loading={busy} disabled={!name.trim() || credentialId === null || !Number.isInteger(minutes) || minutes < 5 || minutes > MAX_MINUTES}>{t('save')}</Button>
    </>}>
      <TextField label={t('credential_name')} value={name} maxLength={128} placeholder={t('deep_scan_rule_name_placeholder')} onChange={(event) => setName(event.target.value)} />
      <SelectField label={t('ds_cr_tab')} value={credentialId ?? ''} onChange={(event) => choose(event.target.value ? Number(event.target.value) : null)}
        hint={credential && t(credential.credential_type === 'linux_ssh' ? 'ds_ru_cred_linux' : 'ds_ru_cred_windows')}>
        {credentialId === null && <option value="">{t('ds_ru_choose_cred')}</option>}
        {credentials.map((item) => <option key={item.id} value={item.id}>{item.name} ({item.credential_type === 'linux_ssh' ? 'SSH' : 'WinRM'}, {item.username})</option>)}
      </SelectField>
      <SelectField label={t('ds_ru_which')} value={deviceClass} hint={matches !== null ? t('ds_ru_matches', { count: matches.toLocaleString(lang) }) : undefined} onChange={(event) => setDeviceClass(event.target.value)}>
        <option value="">{t('deep_scan_all_device_classes')}</option>
        {offered.map((item) => <option key={item} value={item}>{item}</option>)}
      </SelectField>
      <SelectField label={t('ds_ru_what')} value={profile} hint={profileData(profile).map((key) => t(key)).join(', ')} onChange={(event) => setProfile(event.target.value)}
        options={profiles.map((item) => [item.key, t(profileLabel(item.key))] as const)} />
      <IntervalField minutes={minutes} max={MAX_MINUTES} onChange={setMinutes} />
    </Drawer>
  )
}
