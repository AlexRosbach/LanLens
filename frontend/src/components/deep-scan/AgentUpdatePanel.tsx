import { useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { deepScanApi, type AgentUpdateState } from '../../api/deepScan'
import { useI18n } from '../../i18n'
import Badge from '../ui/Badge'
import Button from '../ui/Button'
import { deepScanLink } from '../ui/kit'
import { formatRelativeTime } from '../../utils/formatters'

const errors: Record<string, [string, string]> = {
  download_failed: ['Download fehlgeschlagen. Prüfe Verbindung und Zertifikat.', 'Download failed. Check the connection and certificate.'],
  verification_failed: ['Die Paketprüfung ist fehlgeschlagen. Es wurden keine ungeprüften Dateien installiert.', 'Package verification failed. No unverified files were installed.'],
  install_failed: ['Die Installation ist fehlgeschlagen. Details stehen im Agent-Protokoll.', 'Installation failed. See the agent log for details.'],
  restart_failed: ['Der aktualisierte Dienst konnte nicht gestartet werden.', 'The updated service could not start.'],
  rollback_failed: ['Die Wiederherstellung ist fehlgeschlagen. Prüfe den Agenten direkt auf dem Gerät.', 'Rollback failed. Check the agent directly on the device.'],
  interrupted: ['Das Update wurde unterbrochen. Prüfe den Agent-Status vor einem neuen Versuch.', 'The update was interrupted. Check the agent status before retrying.'],
  unsupported: ['Der installierte Agent unterstützt diesen Updateweg noch nicht.', 'The installed agent does not support this update method yet.'],
  configuration_failed: ['Die Update-Einstellungen konnten nicht sicher gespeichert werden.', 'Update settings could not be saved safely.'],
}

export default function AgentUpdatePanel({ deviceId, value, revoked, onChange }: {
  deviceId: number; value: AgentUpdateState; revoked: boolean; onChange: (value: AgentUpdateState) => void
}) {
  const { lang } = useI18n()
  const de = lang === 'de'
  const [saving, setSaving] = useState(false)
  const busy = ['queued', 'downloading', 'installing'].includes(value.status ?? '')
  const failed = value.status === 'failed' || value.status === 'rolled_back'
  const labels = {
    queued: de ? 'Wartet auf Agent' : 'Waiting for agent',
    downloading: de ? 'Wird heruntergeladen' : 'Downloading',
    installing: de ? 'Wird installiert' : 'Installing',
    failed: de ? 'Update fehlgeschlagen' : 'Update failed',
    rolled_back: de ? 'Vorherige Version wiederhergestellt' : 'Previous version restored',
  }
  const label = revoked ? (de ? 'Registrierung widerrufen' : 'Registration revoked')
    : value.status && value.status in labels ? labels[value.status as keyof typeof labels]
    : value.available ? (de ? 'Update verfügbar' : 'Update available')
    : value.capable ? (de ? 'Aktuell' : 'Up to date') : (de ? 'Einmaliges lokales Update erforderlich' : 'One local upgrade required')
  const request = async () => {
    setSaving(true)
    try {
      const { data } = await deepScanApi.requestAgentUpdate(deviceId)
      onChange(data)
      toast.success(de ? 'Agent-Update angefordert' : 'Agent update requested')
    } catch (error: unknown) {
      const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail
      toast.error(typeof detail === 'string' ? detail : (de ? 'Agent-Update konnte nicht angefordert werden' : 'Could not request the agent update'))
    } finally { setSaving(false) }
  }
  return <section aria-label={de ? 'Agent-Updates' : 'Agent updates'} className="space-y-2 border-t border-border pt-3 mt-3">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex flex-wrap items-center gap-2"><span className="font-semibold">{de ? 'Agent-Updates' : 'Agent updates'}</span><Badge variant={revoked ? 'muted' : value.status === 'failed' ? 'danger' : value.status === 'rolled_back' ? 'warning' : busy || value.available ? 'primary' : value.capable ? 'success' : 'muted'}>{label}</Badge></div>
      {value.capable && value.available && !revoked && <Button size="sm" variant="outline" loading={saving} disabled={busy} onClick={request}>{failed ? (de ? 'Update erneut versuchen' : 'Retry update') : (de ? 'Update installieren' : 'Install update')}</Button>}
    </div>
    <p className="text-text-muted">{de ? 'Installiert:' : 'Installed:'} {value.installed_version ?? (de ? 'Noch nicht gemeldet' : 'Not reported yet')}{value.installed_build ? ` · Build ${value.installed_build}` : ''}</p>
    {value.available && <p className="text-text-muted">{de ? 'Verfügbar:' : 'Available:'} {value.available_version} · Build {value.available_build}</p>}
    {value.request_id && value.target_version && <p className="text-text-subtle">{de ? 'Angefordert:' : 'Requested:'} {value.target_version}{value.target_build ? ` · Build ${value.target_build}` : ''}{value.requested_at ? ` · ${formatRelativeTime(value.requested_at, lang)}` : ''}</p>}
    {revoked && <p className="text-text-subtle">{de ? 'Diese Registrierung kann keine Updateaufträge mehr empfangen. Registriere den Agenten erneut, bevor du ein Update anforderst.' : 'This registration cannot receive update requests. Re-enroll the agent before requesting an update.'}</p>}
    {busy && !revoked && <p role="status" className="text-text-muted">{de ? 'Der Agent prüft bei bestehender Verbindung etwa jede Minute auf Aufträge. Während der Installation startet sein Dienst neu. Registrierung und Zeitplan bleiben erhalten.' : 'While connected, the agent checks for requests about once a minute. Its service restarts during installation. Registration and schedule are retained.'}</p>}
    {failed && <p role="alert" className={value.status === 'rolled_back' ? 'text-warning' : 'text-danger'}>{(errors[value.error_code ?? ''] ?? ['Details stehen im lokalen Agent-Protokoll.', 'See the local agent log for details.'])[de ? 0 : 1]}</p>}
    {!value.capable && !revoked && <p className="max-w-2xl text-text-subtle">{de ? 'Führe den aktuellen Installationsbefehl aus den ' : 'Run the current installation command from '}<Link to={deepScanLink({ tab: 'agents', view: 'install' })} className="underline">{de ? 'Deep-Scan-Einstellungen' : 'Deep Scan settings'}</Link>{de ? ' einmal auf dem Gerät aus. Danach kann LanLens weitere Updates anfordern; die aktive Registrierung bleibt erhalten.' : ' once on the device. LanLens can request subsequent updates; the active registration is retained.'}</p>}
    {value.capable && !busy && !failed && !revoked && <p className="text-text-subtle">{de ? 'Updates werden hier ausdrücklich angefordert. Der Agent lädt ausschließlich das geprüfte Paket seines konfigurierten LanLens-Servers.' : 'Updates are requested explicitly here. The agent downloads only the verified bundle from its configured LanLens server.'}</p>}
  </section>
}
