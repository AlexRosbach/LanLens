import { useEffect, useState } from 'react'
import toast from 'react-hot-toast'
import { agentsApi, type CreatedEnrollmentToken, type EnrollmentToken } from '../../api/agents'
import Button from '../ui/Button'
import Input from '../ui/Input'
import { useI18n } from '../../i18n'

const durations = [
  { label: '1 hour', value: 60 }, { label: '24 hours', value: 1440 },
  { label: '7 days', value: 10080 }, { label: '30 days', value: 43200 },
  { label: '90 days', value: 129600 }, { label: '1 year', value: 525600 },
  { label: 'Never expires', value: null },
]

interface Props { platform?: 'windows' | 'linux' }

export default function WindowsAgentPanel({ platform = 'windows' }: Props) {
  const {lang} = useI18n()
  const german = lang === 'de'
  const [trustCertificate, setTrustCertificate] = useState(false)
  const [tokens, setTokens] = useState<EnrollmentToken[]>([])
  const [name, setName] = useState(platform === 'windows' ? 'Windows inventory agent' : 'Linux inventory agent')
  const [duration, setDuration] = useState<number | null>(10080)
  const [reusable, setReusable] = useState(false)
  const [interval, setInterval] = useState(60)
  const [scheduleMode, setScheduleMode] = useState<'interval' | 'weekly'>('interval')
  const [scheduleDays, setScheduleDays] = useState<number[]>([0, 1, 2, 3, 4])
  const [scheduleTime, setScheduleTime] = useState('09:00')
  const [serverUrl, setServerUrl] = useState(() => window.location.origin)
  const [created, setCreated] = useState<CreatedEnrollmentToken | null>(null)
  const [loading, setLoading] = useState(false)

  const validServerUrl = /^https:\/\/[a-zA-Z0-9.\-\[\]:]+(?:\/[a-zA-Z0-9._~\/-]*)?$/.test(serverUrl)
  const buildCommand = (existingOnly = false) => {
    if (!validServerUrl || (platform === 'linux' && !created && !existingOnly)) return ''
    const url = serverUrl.replace(/\/$/, '')
    if (platform === 'linux') {
      const scheduleArgs = scheduleMode === 'weekly'
        ? `--schedule-mode weekly --schedule-days '${scheduleDays.join(',')}' --schedule-time '${scheduleTime}'`
        : `--schedule-mode interval --interval-minutes ${interval}`
      const enrollmentArgs = existingOnly ? '--update-existing' : `--enrollment-token '${created?.token ?? ''}' ${scheduleArgs}`
      const trustArg = trustCertificate ? ' --trust-untrusted-certificate' : ''
      return `curl${trustCertificate ? ' -k' : ''} --proto '=https' --proto-redir '=https' -fsS '${url}/api/agents/linux/install.sh' | sudo bash -s -- --server-url '${url}' ${enrollmentArgs}${trustArg}`
    }
    const scheduleArgs = scheduleMode === 'weekly' ? `-ScheduleMode weekly -ScheduleDays '${scheduleDays.join(',')}' -ScheduleTime '${scheduleTime}'` : `-ScheduleMode interval -IntervalMinutes ${interval}`
    const args = existingOnly ? '-UpdateExisting' : created ? `-EnrollmentToken '${created.token}' ${scheduleArgs}` : scheduleArgs
    const install = `& ([ScriptBlock]::Create((iwr -UseBasicParsing -MaximumRedirection 0 '${url}/api/agents/windows/install.ps1').Content)) -ServerUrl '${url}' ${args}`
    if (!trustCertificate) return `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "${install}"`
    const bootstrap = `$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class LanLensBootstrapTls {
    public static RemoteCertificateValidationCallback ForUntrustedCertificate() {
        return delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
            return cert != null;
        };
    }
}
'@
$request = [Net.HttpWebRequest][Net.WebRequest]::Create('${url}/api/agents/windows/install.ps1')
$request.AllowAutoRedirect = $false
$request.Timeout = 30000
$request.ServerCertificateValidationCallback = [LanLensBootstrapTls]::ForUntrustedCertificate()
$response = $request.GetResponse()
try {
    if ([int]$response.StatusCode -lt 200 -or [int]$response.StatusCode -ge 300) { throw 'Unexpected HTTP status.' }
    $reader = New-Object IO.StreamReader($response.GetResponseStream())
    try { $script = $reader.ReadToEnd() } finally { $reader.Dispose() }
} finally { $response.Dispose() }
& ([ScriptBlock]::Create($script)) -ServerUrl '${url}' ${args} -TrustUntrustedCertificate`
    // Windows PowerShell expects UTF-16LE for EncodedCommand; avoids shell quoting issues.
    const bytes = Array.from(bootstrap, char => String.fromCharCode(char.charCodeAt(0)&255, char.charCodeAt(0)>>8)).join('')
    return 'powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + btoa(bytes)
  }
  const command = buildCommand()
  const updateCommand = buildCommand(true)

  async function refresh() {
    try { setTokens((await agentsApi.listTokens()).data) } catch { toast.error('Could not load installation tokens') }
  }
  useEffect(() => { void refresh() }, [])

  async function create() {
    if (!name.trim()) { toast.error('Enter a token name'); return }
    if (!validServerUrl) { toast.error('Use a public HTTPS URL for off-LAN agents'); return }
    setLoading(true)
    try {
      const result = (await agentsApi.createToken({ name: name.trim(), expires_in_minutes: duration, reusable })).data
      setCreated(result)
      await refresh()
      toast.success('Installation token created')
    } catch (error: any) { toast.error(error.response?.data?.detail || 'Could not create token') } finally { setLoading(false) }
  }

  async function revoke(id: number) {
    const token = tokens.find(item => item.id === id)
    const disablesAgent = Boolean(token && !token.reusable && token.last_used_at)
    try { await agentsApi.revokeToken(id); await refresh(); toast.success(disablesAgent ? (german ? 'Agent gesperrt' : 'Agent disabled') : (german ? 'Token widerrufen' : 'Installation token revoked')) }
    catch { toast.error('Could not revoke token') }
  }
  async function removeRevoked(id: number) {
    try { await agentsApi.deleteRevokedToken(id); await refresh(); toast.success(german ? 'Widerrufenes Token entfernt' : 'Revoked token removed') }
    catch (error: any) { toast.error(error.response?.data?.detail || (german ? 'Token konnte nicht entfernt werden' : 'Could not remove token')) }
  }
  async function copy() { await navigator.clipboard.writeText(command); toast.success('Installation command copied') }

  return <div className="space-y-5">
    <div className="rounded-xl border border-primary/25 bg-primary-dim/30 p-4">
      <h3 className="font-semibold text-text-base">Outbound {platform === 'windows' ? 'Windows' : 'Linux'} Agent</h3>
      <p className="mt-1 text-sm text-text-muted">Installs a {platform === 'windows' ? 'Windows service' : 'systemd service'} that sends inventory over HTTPS to LanLens. No inbound {platform === 'windows' ? 'WinRM' : 'SSH'} connection is required. The first inventory run starts immediately; the selected schedule applies afterwards.</p>
    </div>
    <div className="grid gap-4 md:grid-cols-2">
      <Input label="Installation token name" value={name} onChange={(e) => setName(e.target.value)} />
      <div className="flex flex-col gap-1"><label htmlFor="agent-token-validity" className="text-sm font-medium text-text-muted">Token validity</label><select id="agent-token-validity" className="input-field" value={duration ?? 'never'} onChange={(e) => setDuration(e.target.value === 'never' ? null : Number(e.target.value))}>{durations.map((item) => <option key={String(item.value)} value={item.value ?? 'never'}>{item.label}</option>)}</select></div>
      <label className="flex items-center gap-2 text-sm text-text-base md:col-span-2"><input type="checkbox" checked={reusable} onChange={event => setReusable(event.target.checked)} />{german ? 'Für mehrere Server wiederverwendbar' : 'Reusable for multiple servers'}</label>
      {reusable && <p className="text-xs text-text-muted md:col-span-2">{german ? 'Der Token kann bis zum Ablauf auf mehreren Windows- und Linux-Servern verwendet werden. Ein Widerruf stoppt nur neue Registrierungen; bereits installierte Agents bleiben aktiv und werden einzeln am Gerät gesperrt.' : 'The token can be used on multiple Windows and Linux servers until it expires. Revoking it stops new enrollments only; installed agents remain active and are disabled per device.'}</p>}
      <Input label="Public LanLens HTTPS URL" value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} hint="This URL must be reachable from the target endpoint." />
      <div className="flex flex-col gap-1"><label className="text-sm font-medium text-text-muted">{german ? 'Zeitplan' : 'Schedule'}</label><select className="input-field" value={scheduleMode} onChange={e => setScheduleMode(e.target.value as 'interval' | 'weekly')}><option value="interval">{german ? 'Alle X Minuten' : 'Every X minutes'}</option><option value="weekly">{german ? 'Wochentage und Uhrzeit' : 'Weekdays and time'}</option></select></div>
      {scheduleMode === 'interval' ? <Input label="Reporting interval (minutes)" type="number" min={5} max={1440} value={interval} onChange={(e) => setInterval(Math.min(1440, Math.max(5, Number(e.target.value) || 60)))} /> : <><div className="flex flex-col gap-1"><label className="text-sm font-medium text-text-muted">{german ? 'Uhrzeit' : 'Time'}</label><input className="input-field" type="time" value={scheduleTime} onChange={e => setScheduleTime(e.target.value)} /></div><div className="flex flex-wrap items-end gap-1">{['Mo','Di','Mi','Do','Fr','Sa','So'].map((day, index) => <button type="button" key={day} aria-pressed={scheduleDays.includes(index)} onClick={() => setScheduleDays(days => days.includes(index) ? days.filter(value => value !== index) : [...days, index])} className={scheduleDays.includes(index) ? 'rounded border border-primary bg-primary-dim px-2 py-1 text-sm' : 'rounded border border-border px-2 py-1 text-sm'}>{day}</button>)}</div></>}
    </div>
    <div className="space-y-2">
      <label className="flex items-center gap-2 text-sm text-text-base"><input type="checkbox" checked={trustCertificate} onChange={e=>setTrustCertificate(e.target.checked)} />{german ? 'Nicht vertrauenswürdigem Zertifikat explizit vertrauen' : 'Explicitly trust an untrusted certificate'}</label>
      {trustCertificate && <p className="text-xs text-warning">{german ? 'Die Zertifikatskette wird nicht mehr als Vertrauensnachweis geprüft. Angreifer könnten den Server imitieren, den Installer manipulieren oder Agent-Zugangsdaten abfangen. Nur in einer vertrauenswürdigen Umgebung verwenden. Auch Hostname und Gültigkeitszeitraum werden bei dieser Ausnahme nicht geprüft.' : 'The certificate chain is no longer required to be trusted. Attackers could impersonate the server, tamper with the installer, or intercept agent credentials. Only use in a trusted environment. This exception also disables hostname and validity-date checks.'}</p>}
    </div>
    <Button onClick={create} loading={loading}>{german ? 'Neuen Installationsbefehl erstellen' : 'Create new installation command'}</Button>
    {created && <div className="rounded-xl border border-success/40 bg-surface2 p-4 space-y-3">
      <p className="text-sm text-text-base">{created.reusable ? (german ? 'Der Token kann bis zum Ablauf für mehrere Windows- und Linux-Server verwendet werden. Er wird nur jetzt angezeigt. Ein Widerruf verhindert neue Registrierungen, deaktiviert aber keine bereits installierten Agents.' : 'This token can be used for multiple Windows and Linux servers until it expires. It is shown only now. Revoking it prevents new enrollments but does not disable installed agents.') : platform === 'windows' ? (german ? 'Als Administrator in PowerShell ausführen. Derselbe Befehl aktualisiert eine aktive Installation automatisch. Ist die bisherige Registrierung gesperrt oder ungültig, registriert dieser neue Befehl den Agent erneut und behält seine Einstellungen. Das neue Token wird nur jetzt angezeigt. Ein Widerruf deaktiviert auch den zugehörigen Agent.' : 'Run in elevated PowerShell. Running the same command again automatically updates an active installation. If its previous registration is revoked or invalid, this new command registers the agent again while preserving its settings. The new token is only shown now. Revoking it also disables the enrolled agent.') : (german ? 'Einmal mit root oder sudo ausführen. Der erste Inventarscan startet sofort, danach gilt der gewählte Zeitplan. Status: sudo lanlens-agent status. Das Token ist einmalig und wird nur jetzt angezeigt. Ein Widerruf deaktiviert auch den zugehörigen Agent.' : 'Run once with root or sudo. The first inventory scan starts immediately, then the selected schedule applies. Status: sudo lanlens-agent status. The token is single-use and shown only now. Revoking it also disables the enrolled agent.')}</p>
      <textarea readOnly value={command} className="input-field min-h-32 font-mono text-xs" />
      <Button variant="outline" size="sm" onClick={copy} disabled={!command}>Copy installation command</Button>
    </div>}
    <div className="rounded-xl border border-border p-3 space-y-2">
      <h3 className="font-semibold text-text-base">{german ? 'Vorhandenen Agent aktualisieren oder reparieren' : 'Update or repair an existing agent'}</h3>
      <p className="text-xs text-text-muted">{platform === 'windows'
        ? (german ? 'Den Befehl als Administrator in PowerShell ausführen. Die vorhandene Installation wird aktualisiert; Registrierung, Zeitplan und Sequenz bleiben erhalten. Verwende die ursprüngliche Serveradresse und Zertifikatsoption. Deinstallation: Windows-Einstellungen → Apps → LanLens Inventory Agent.' : 'Run the command as administrator in PowerShell. It updates the existing installation while retaining registration, schedule and sequence. Use the original server URL and certificate option. Uninstall: Windows Settings → Apps → LanLens Inventory Agent.')
        : (german ? 'Den Befehl auf dem Linux-Gerät mit sudo ausführen. Die aktive Registrierung wird geprüft und ohne neues Token übernommen; Zeitplan und Sequenz bleiben erhalten. Verwende die ursprüngliche Serveradresse und dieselbe Zertifikatsoption.' : 'Run the command with sudo on the Linux device. The active registration is verified and reused without a new token; schedule and sequence are retained. Use the original server URL and the same certificate option.')}</p>
      <p className="text-xs text-text-muted">{german ? 'Nach diesem einmaligen Update lassen sich weitere Agent-Updates in LanLens unter Gerät → Deep Scan → Agent-Updates anfordern. Bei widerrufener Registrierung stattdessen oben einen neuen Installationsbefehl erstellen.' : 'After this one-time upgrade, request subsequent agent updates in LanLens under Device → Deep Scan → Agent updates. For a revoked registration, create a new installation command above instead.'}</p>
      <Button variant="outline" size="sm" disabled={!updateCommand} onClick={async()=>{await navigator.clipboard.writeText(updateCommand); toast.success(german ? 'Updatebefehl kopiert' : 'Update command copied')}}>{german ? 'Befehl für vorhandene Installation kopieren' : 'Copy command for existing installation'}</Button>
      <p className="text-xs text-text-muted">Log: {platform === 'windows' ? 'C:\\ProgramData\\LanLensAgent\\agent.log' : '/var/log/lanlens-agent/agent.log'}</p>
    </div>
    <div className="space-y-2"><h3 className="font-semibold text-text-base">Installation tokens</h3>
      <p className="text-xs text-text-muted">{german ? 'Das Ablaufdatum gilt nur für die Registrierung und stoppt keinen bereits installierten Agent. Einmal-Tokens sperren beim Widerruf ihren zugehörigen Agent; wiederverwendbare Tokens stoppen nur neue Registrierungen. Agents lassen sich am jeweiligen Gerät sperren.' : 'Token expiration only limits enrollment and does not stop an installed agent. Revoking a single-use token disables its enrolled agent; revoking a reusable token stops new enrollments only. Disable agents from their device.'}</p>
      {tokens.length === 0 ? <p className="text-sm text-text-subtle">No installation tokens yet.</p> : tokens.map((token) => <div key={token.id} className="rounded-lg border border-border bg-surface2 p-3 flex items-center justify-between gap-3"><div><p className="text-sm font-medium text-text-base">{token.name}</p><p className="text-xs text-text-subtle">{token.revoked_at ? (german ? 'Widerrufen' : 'Revoked') : token.reusable ? (german ? `Wiederverwendbar · ${token.usage_count} Registrierungen` : `Reusable · ${token.usage_count} enrollments`) : token.last_used_at ? 'Used (agent enrolled)' : token.expires_at ? `Expires ${new Date(token.expires_at).toLocaleString()}` : 'Never expires'}</p></div>{token.revoked_at ? <Button size="sm" variant="ghost" onClick={() => removeRevoked(token.id)}><span className="text-danger">{german ? 'Entfernen' : 'Remove'}</span></Button> : <Button size="sm" variant="ghost" onClick={() => revoke(token.id)}><span className="text-danger">{token.reusable ? (german ? 'Token widerrufen' : 'Revoke token') : token.last_used_at ? (german ? 'Agent sperren' : 'Disable agent') : (german ? 'Token widerrufen' : 'Revoke token')}</span></Button>}</div>)}</div>
  </div>
}
