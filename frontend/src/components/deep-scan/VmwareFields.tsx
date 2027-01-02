import { useEffect, useState, type ReactNode } from 'react'
import { vsphereApi, type VsphereAttribute, type VsphereConfig, type VsphereItem } from '../../api/vsphere'
import { useI18n, type TranslationKey } from '../../i18n'
import Button from '../ui/Button'
import { Cell, CheckField, errorDetail, Heading, Icon, Panel, SelectField, Table, TextField, Two } from '../ui/kit'

const TARGETS = ['label', 'purpose', 'description', 'location', 'responsible', 'asset_tag', 'notes', 'os_info'] as const
const FIELDS: [string, TranslationKey][] = [
  ['host_id', 'vsphere_host'], ['cluster_id', 'vsphere_cluster'], ['datacenter_id', 'vsphere_datacenter'], ['power_state', 'ds_vm_power'], ['macs', 'vsphere_macs'],
  ['ips', 'vsphere_ips'], ['guest_os', 'vsphere_guest_os'], ['cpu_count', 'vsphere_cpu'], ['memory_size_mib', 'vsphere_memory'], ['disks', 'vsphere_disks'], ['hardware', 'vh_field'],
  ['instance_uuid', 'vsphere_instance_uuid'], ['bios_uuid', 'vsphere_bios_uuid'], ['tags', 'vsphere_tags'],
]
const SYSID = 'idoit_sysid'

interface Props { config: VsphereConfig; edit: (patch: Partial<VsphereConfig>) => void; footer: ReactNode; disabled: boolean; revision: number }

/** Which VMware values appear on a device and which device fields they fill. */
export default function VmwareFields({ config, edit, footer, disabled, revision }: Props) {
  const { t } = useI18n()
  const [attributes, setAttributes] = useState<VsphereAttribute[]>([])
  const [samples, setSamples] = useState<VsphereItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reload, setReload] = useState(0)

  useEffect(() => {
    let active = true
    setLoading(true); setError('')
    // Both lookups share the operation lock of the server; fetch them one after the other.
    void (async () => {
      const found: VsphereAttribute[] = []
      for (const request of [vsphereApi.attributes, vsphereApi.tagCategories]) {
        try { found.push(...await request()) } catch (failure) { if (active) setError(errorDetail(failure) ?? t('vsphere_failed')) }
        if (!active) return
        setAttributes([...found])
      }
      setLoading(false)
    })()
    vsphereApi.inventory({ kind: 'vm', limit: 100 }).then((data) => { if (active) setSamples(data.items) }).catch(() => {})
    return () => { active = false }
  }, [revision, reload])

  const sysidKey = config.sysid_field_key === null ? null : String(config.sysid_field_key)
  const chosen = [...new Set([...Object.keys(config.attribute_mappings), ...Object.keys(config.device_field_mappings), ...(config.read_sysid && sysidKey ? [sysidKey] : [])])]
  const describe = (key: string): VsphereAttribute => attributes.find((item) => item.key === key)
    ?? { key, name: config.attribute_mappings[key] || (key.startsWith('tag:') ? key : `#${key}`), kind: key.startsWith('tag:') ? 'tag' : 'attribute' }
  const kindName = (item: VsphereAttribute) => t(item.kind === 'tag' ? 'ds_vm_tag' : 'ds_vm_attribute')
  const example = (key: string) => {
    for (const item of samples) {
      const value = (item.metadata.attributes as Record<string, unknown> | undefined)?.[key]
      if (value !== null && value !== undefined && value !== '') return String(value)
    }
    return '–'
  }
  const without = <T,>(values: Record<string, T>, key: string) => Object.fromEntries(Object.entries(values).filter(([name]) => name !== key))
  const isSysid = (key: string) => config.read_sysid && sysidKey === key

  function setTarget(key: string, target: string) {
    const rules = without(config.device_field_mappings, key)
    if (target === SYSID) return edit({ device_field_mappings: rules, read_sysid: true, sysid_field_key: Number(key) })
    edit({
      // Keep the row while neither a name nor a target is set; saving drops it.
      device_field_mappings: { ...rules, [key]: { target, overwrite: false } }, ...(isSysid(key) ? { read_sysid: false } : {}),
    })
  }
  const remove = (key: string) => edit({
    attribute_mappings: without(config.attribute_mappings, key), device_field_mappings: without(config.device_field_mappings, key), ...(isSysid(key) ? { read_sysid: false } : {}),
  })
  const available = attributes.filter((item) => !chosen.includes(item.key))
  const customAttributes = attributes.filter((item) => item.kind === 'attribute')

  return (
    <div className="space-y-6">
      <section>
        <Heading title={t('ds_vm_map_title')} hint={`${t('ds_vm_map_hint')} ${t('ds_vm_after_save')}`}
          action={<Button size="sm" variant="outline" loading={loading} disabled={disabled} onClick={() => setReload((value) => value + 1)}><Icon name="refresh" />{t('ds_vm_reload')}</Button>} />
        {error && <p role="alert" className="mb-3 break-words text-sm text-warning">{t('ds_vm_attr_failed', { error })}</p>}
        {chosen.length === 0 ? <p className="rounded-xl border border-border bg-surface px-5 py-6 text-sm text-text-muted">{t('ds_vm_map_none')}</p> : (
          <Table minWidth={940} testId="vmware-fields" columns={[{ label: t('ds_vm_map_in') }, { label: t('ds_vm_map_example') }, { label: t('ds_vm_map_label') }, { label: t('ds_vm_map_target') }, { label: t('ds_vm_map_existing') }, { label: t('ds_tk_remove'), hidden: true }]}>
            {chosen.map((key) => {
              const item = describe(key), rule = config.device_field_mappings[key]
              const sysidTaken = sysidKey !== null && sysidKey !== key && (config.read_sysid || config.writeback_sysid)
              return (
                <tr key={key}>
                  <Cell><Two title={item.name} sub={kindName(item)} /></Cell>
                  <Cell className="max-w-48 break-words text-text-muted">{example(key)}</Cell>
                  <Cell><TextField label={t('ds_vm_map_label_for', { name: item.name })} hideLabel maxLength={100} disabled={disabled} placeholder={t('ds_vm_map_hidden')} value={config.attribute_mappings[key] ?? ''}
                    onChange={(event) => edit({ attribute_mappings: { ...config.attribute_mappings, [key]: event.target.value } })} /></Cell>
                  <Cell>
                    <SelectField label={t('ds_vm_map_target_for', { name: item.name })} hideLabel disabled={disabled} value={isSysid(key) ? SYSID : rule?.target ?? ''} onChange={(event) => setTarget(key, event.target.value)}>
                      <option value="">{t('ds_none')}</option>
                      {item.kind === 'attribute' && <option value={SYSID} disabled={sysidTaken}>i-doit SYSID</option>}
                      {TARGETS.map((target) => <option key={target} value={target} disabled={Object.entries(config.device_field_mappings).some(([other, value]) => other !== key && value.target === target)}>{t(target)}</option>)}
                    </SelectField>
                  </Cell>
                  <Cell>{isSysid(key) ? <span className="text-[13px] text-text-muted">{t('ds_vm_map_protected')}</span> : rule?.target ? (
                    <SelectField label={t('ds_vm_map_existing_for', { name: item.name })} hideLabel disabled={disabled} value={rule.overwrite ? 'overwrite' : 'fill'} options={[['fill', t('ds_vm_map_fill')], ['overwrite', t('ds_vm_map_overwrite')]]}
                      onChange={(event) => edit({ device_field_mappings: { ...config.device_field_mappings, [key]: { ...rule, overwrite: event.target.value === 'overwrite' } } })} />
                  ) : '–'}</Cell>
                  <Cell align="right"><button type="button" disabled={disabled} aria-label={t('ds_vm_map_remove', { name: item.name })} className="text-sm font-medium text-danger hover:underline disabled:opacity-50" onClick={() => remove(key)}>{t('ds_tk_remove')}</button></Cell>
                </tr>
              )
            })}
          </Table>
        )}
        <div className="mt-3 max-w-sm">
          <SelectField label={t('ds_vm_map_add')} value="" disabled={disabled || available.length === 0} onChange={(event) => {
            const item = attributes.find((entry) => entry.key === event.target.value)
            if (item) edit({ attribute_mappings: { ...config.attribute_mappings, [item.key]: item.name } })
          }}>
            <option value="">{loading ? t('loading') : available.length ? t('ds_vm_map_choose') : t('vsphere_no_attributes')}</option>
            {available.map((item) => <option key={item.key} value={item.key}>{item.name} ({kindName(item)})</option>)}
          </SelectField>
        </div>
      </section>

      <div className="grid gap-6 lg:grid-cols-2">
        <Panel className="space-y-4">
          <div>
            <h2 className="text-base font-semibold text-text-base">{t('ds_vm_sysid_title')}</h2>
            <p className="mt-0.5 text-sm text-text-muted">{t('ds_vm_sysid_hint')}</p>
          </div>
          <SelectField label={t('ds_vm_sysid_target')} hint={t('ds_vm_sysid_rights')} disabled={disabled} value={sysidKey ?? ''}
            onChange={(event) => edit(event.target.value === '' ? { sysid_field_key: null, writeback_sysid: false, read_sysid: false } : { sysid_field_key: Number(event.target.value) })}>
            <option value="">{t('ds_vm_sysid_choose')}</option>
            {sysidKey !== null && !customAttributes.some((item) => item.key === sysidKey) && <option value={sysidKey}>#{sysidKey}</option>}
            {customAttributes.map((item) => <option key={item.key} value={item.key}>{item.name}</option>)}
          </SelectField>
          <CheckField label={t('ds_vm_sysid_write')} checked={config.writeback_sysid} disabled={disabled || sysidKey === null} onChange={(writeback_sysid) => edit({ writeback_sysid })} />
        </Panel>
        <Panel className="space-y-4">
          <div>
            <h2 className="text-base font-semibold text-text-base">{t('ds_vm_cols_title')}</h2>
            <p className="mt-0.5 text-sm text-text-muted">{t('ds_vm_cols_hint')}</p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            {FIELDS.map(([key, label]) => <CheckField key={key} label={t(label)} disabled={disabled} checked={config.visible_fields.includes(key)}
              onChange={(on) => edit({ visible_fields: on ? FIELDS.map(([name]) => name).filter((name) => name === key || config.visible_fields.includes(name)) : config.visible_fields.filter((name) => name !== key) })} />)}
          </div>
        </Panel>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="outline" disabled={disabled} onClick={() => edit({
          visible_fields: FIELDS.map(([name]) => name), attribute_mappings: {}, device_field_mappings: {}, read_sysid: false, writeback_sysid: false, sysid_field_key: null,
        })}>{t('ds_vm_reset')}</Button>
        <span className="text-[13px] text-text-muted">{t('ds_vm_reset_hint')}</span>
      </div>
      {footer}
    </div>
  )
}
