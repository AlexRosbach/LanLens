import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import toast from 'react-hot-toast'
import { aiApi, type AiAnalysis as Analysis, type AiAnalysisSummary, type AiConfig, type AiFinding, type AiKind, type AiProvider } from '../api/insights'
import { FeatureGate, Note, PageTitle, useIsAdmin } from '../components/insights/shared'
import Badge from '../components/ui/Badge'
import Button from '../components/ui/Button'
import Drawer from '../components/ui/Drawer'
import { CheckField, Choice, Empty, errorDetail, Heading, linkClass, LoadError, Panel, SelectField, TextField } from '../components/ui/kit'
import { useI18n } from '../i18n'
import { formatDayTime } from '../utils/formatters'

const KINDS: AiKind[] = ['anomalies', 'topology', 'incidents']
const ADDRESSES: Record<AiProvider, string> = { ollama: 'http://127.0.0.1:11434', openai_compatible: 'http://127.0.0.1:1234/v1', openai: 'https://api.openai.com/v1' }
const SEVERITY: Record<AiFinding['severity'], 'danger' | 'warning' | 'primary' | 'muted'> = { high: 'danger', medium: 'warning', low: 'primary', info: 'muted' }

export default function AiAnalysis() {
  return <FeatureGate feature="show_ai_analysis_nav"><Content /></FeatureGate>
}

function Content() {
  const { t, lang } = useI18n()
  const admin = useIsAdmin()
  const [config, setConfig] = useState<AiConfig | null>(null)
  const [list, setList] = useState<AiAnalysisSummary[] | null>(null)
  const [current, setCurrent] = useState<Analysis | null>(null)
  const [failed, setFailed] = useState(false)
  const [settings, setSettings] = useState(false)
  const [kind, setKind] = useState<AiKind>('anomalies')
  const [hours, setHours] = useState(168)
  const [preview, setPreview] = useState<{ system: string; data: unknown; omitted: number; characters: number } | null>(null)
  const [busy, setBusy] = useState(false)
  const request = { kind, hours, language: lang }

  async function load(select?: number) {
    try {
      const [settings_, analyses] = await Promise.all([aiApi.config(), aiApi.list()])
      setConfig(settings_); setList(analyses.items); setFailed(false)
      const id = select ?? current?.id ?? analyses.items[0]?.id
      setCurrent(id && analyses.items.some((item) => item.id === id) ? await aiApi.get(id) : null)
    } catch {
      setFailed(true)
    }
  }
  useEffect(() => { void load() }, [])
  const running = list?.some((item) => item.status === 'running') ?? false
  useEffect(() => {
    if (!running) return
    const timer = window.setInterval(() => void load(), 3000)
    return () => window.clearInterval(timer)
  }, [running, current?.id])

  async function run(action: () => Promise<void>) {
    setBusy(true)
    try { await action() } catch (error) { toast.error(errorDetail(error) ?? t('in_failed')) } finally { setBusy(false) }
  }
  if (failed && !list) return <LoadError onRetry={() => void load()} />
  if (!list || !config) return <p className="text-sm text-text-muted">{t('loading')}</p>
  return (
    <div className="mx-auto max-w-[1280px] space-y-5">
      <PageTitle title={t('nav_ai_analysis')} intro={t('ai_intro')}>{admin && config.model && <Button variant="outline" onClick={() => setSettings(true)}>{t('in_settings')}</Button>}</PageTitle>
      {!config.model ? <Empty title={t('ai_set_up')} hint={t('ai_set_up_hint')}>{admin && <Button onClick={() => setSettings(true)}>{t('ai_set_up')}</Button>}</Empty> : admin && (
        <Panel className="space-y-4">
          <div role="group" aria-label={t('ai_kind')} className="flex flex-wrap gap-3">{KINDS.map((item) => <Choice key={item} title={t(`ai_kind_${item}`)} hint={t(`ai_kind_${item}_hint`)} active={kind === item} onClick={() => setKind(item)} />)}</div>
          <div className="flex flex-wrap items-end gap-3">
            <SelectField label={t('tr_period')} value={hours} wrapper="w-56" disabled={kind === 'topology'} onChange={(event) => setHours(Number(event.target.value))} options={[['24', t('tr_hours_24')], ['168', t('tr_hours_168')], ['720', t('tr_hours_720')]]} />
            <Button loading={busy && !preview} disabled={running} onClick={() => void run(async () => { const started = await aiApi.start(request); await load(started.id) })}>{t('ai_start')}</Button>
            <Button variant="outline" disabled={busy} onClick={() => void run(async () => setPreview(await aiApi.preview(request)))}>{t('ai_preview')}</Button>
          </div>
        </Panel>
      )}
      {(config.model || list.length > 0) && (
        <section>
          <Heading title={t('ai_results')} />
          {list.length === 0 ? <Note>{t('ai_none')}</Note> : (
            <div className="grid items-start gap-5 lg:grid-cols-[280px_minmax(0,1fr)]">
              <ul className="divide-y divide-border overflow-hidden rounded-xl border border-border bg-surface" data-testid="ai-list">
                {list.map((item) => (
                  <li key={item.id}>
                    <button type="button" aria-current={current?.id === item.id ? 'true' : undefined} onClick={() => void run(async () => setCurrent(await aiApi.get(item.id)))} className={`w-full px-4 py-3 text-left text-sm hover:bg-surface2 ${current?.id === item.id ? 'bg-surface2' : ''}`}>
                      <span className="block font-semibold text-text-base">{t(`ai_kind_${item.kind}`)}</span>
                      <span className="mt-0.5 block text-[13px] text-text-muted">{formatDayTime(item.created_at, lang)} · {item.status === 'running' ? t('ai_running') : item.status === 'error' ? t('ai_error') : t('ai_done', { count: item.finding_count })}</span>
                    </button>
                  </li>
                ))}
              </ul>
              {current && <Result analysis={current} admin={admin} onRemove={() => void run(async () => { await aiApi.remove(current.id); setCurrent(null); await load(-1) })} />}
            </div>
          )}
        </section>
      )}
      {preview && (
        <Drawer title={t('ai_preview_title')} subtitle={t(`ai_kind_${kind}`)} onClose={() => setPreview(null)}>
          <p className="mb-4 text-sm text-text-muted">{t('ai_preview_size', { count: preview.characters.toLocaleString(lang) })}{preview.omitted > 0 && ` ${t('ai_preview_omitted', { count: preview.omitted.toLocaleString(lang) })}`}</p>
          <Sent system={preview.system} data={preview.data} />
        </Drawer>
      )}
      {settings && <AiSettings config={config} onClose={() => setSettings(false)} onSaved={() => void load()} />}
    </div>
  )
}

function Sent({ system, data }: { system: string; data: unknown }) {
  const { t } = useI18n()
  return (
    <div className="space-y-4 text-sm">
      <div><h3 className="font-semibold text-text-base">{t('ai_instructions')}</h3><p className="mt-1 whitespace-pre-wrap break-words text-text-muted">{system}</p></div>
      <div><h3 className="font-semibold text-text-base">{t('ai_data')}</h3><pre className="mt-1 max-h-[60vh] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-background p-3 font-mono text-xs text-text-muted">{JSON.stringify(data, null, 2)}</pre></div>
    </div>
  )
}

function Result({ analysis, admin, onRemove }: { analysis: Analysis; admin: boolean; onRemove: () => void }) {
  const { t, lang } = useI18n()
  const [sent, setSent] = useState(false)
  const result = analysis.result
  return (
    <div className="min-w-0 space-y-4" data-testid="ai-result">
      <Panel className="space-y-3 text-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-base font-semibold text-text-base">{t(`ai_kind_${analysis.kind}`)}</h3>
            <p className="mt-0.5 text-[13px] text-text-muted">{t('ai_started_by', { time: formatDayTime(analysis.created_at, lang), name: analysis.created_by ?? '–' })} · {analysis.model}</p>
          </div>
          <div className="flex gap-4"><button type="button" className={linkClass} onClick={() => setSent(true)}>{t('ai_sent')}</button>{admin && analysis.status !== 'running' && <button type="button" className="font-medium text-danger hover:underline" onClick={onRemove}>{t('ai_remove')}</button>}</div>
        </div>
        {analysis.status === 'running' && <p role="status" className="text-text-muted">{t('ai_running')} …</p>}
        {analysis.status === 'error' && <p role="alert" className="text-danger">{analysis.error}</p>}
        {result && <p className="text-text-base">{result.summary || t('ai_nothing')}</p>}
        {result && result.dropped > 0 && <p className="text-[13px] text-text-muted">{t('ai_dropped', { count: result.dropped })}</p>}
      </Panel>
      {result?.findings.map((finding, index) => (
        <Panel key={index} className="space-y-3 text-sm">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2"><Badge variant={SEVERITY[finding.severity]}>{t(`ai_severity_${finding.severity}`)}</Badge><h4 className="text-[15px] font-semibold text-text-base">{finding.title}</h4></div>
          {finding.explanation && <p className="whitespace-pre-wrap break-words text-text-base">{finding.explanation}</p>}
          {finding.recommendation && <p className="whitespace-pre-wrap break-words text-text-base"><span className="font-semibold">{t('ai_recommendation')}:</span> {finding.recommendation}</p>}
          <div>
            <p className="font-semibold text-text-base">{t('ai_evidence')}</p>
            <ul className="mt-1 list-disc space-y-0.5 pl-5 text-text-muted">
              {finding.evidence.map((reference) => {
                const item = analysis.evidence?.[reference]
                const text = item ? `${item.time ? `${formatDayTime(item.time, lang)} · ` : ''}${item.label}` : reference
                return <li key={reference} className="break-words">{item?.device_id ? <Link className={linkClass} to={`/devices/${item.device_id}`}>{text}</Link> : text}</li>
              })}
            </ul>
          </div>
          {finding.confidence !== null && <p className="text-[13px] text-text-muted">{t('ai_confidence', { value: Math.round(finding.confidence * 100) })}</p>}
        </Panel>
      ))}
      {sent && <Drawer title={t('ai_sent')} subtitle={formatDayTime(analysis.created_at, lang)} onClose={() => setSent(false)}><Sent {...analysis.sent} /></Drawer>}
    </div>
  )
}

function AiSettings({ config, onClose, onSaved }: { config: AiConfig; onClose: () => void; onSaved: () => void }) {
  const { t } = useI18n()
  const [form, setForm] = useState({ ...config, api_key: '' })
  const [busy, setBusy] = useState<'save' | 'test' | null>(null)
  const external = form.provider === 'openai'
  const ready = Boolean(form.model.trim()) && (!external || form.allow_external)
  async function save(test: boolean) {
    setBusy(test ? 'test' : 'save')
    try {
      const { has_api_key, api_key, ...values } = form
      const saved = await aiApi.save({ ...values, ...(api_key ? { api_key } : {}) })
      setForm({ ...saved, api_key: '' })
      onSaved()
      if (test) { await aiApi.test(); toast.success(t('ai_test_ok')) } else { toast.success(t('in_saved')); onClose() }
    } catch (error) {
      toast.error(errorDetail(error) ?? t('save_failed'))
    } finally {
      setBusy(null)
    }
  }
  return (
    <Drawer title={t('nav_ai_analysis')} subtitle={t('in_settings')} onClose={onClose}
      footer={<div className="flex flex-wrap gap-2"><Button loading={busy === 'save'} disabled={!ready || busy !== null} onClick={() => void save(false)}>{t('save_changes')}</Button><Button variant="outline" loading={busy === 'test'} disabled={!ready || busy !== null} onClick={() => void save(true)}>{t('ai_test')}</Button></div>}>
      <div className="space-y-4">
        <SelectField label={t('ai_provider')} value={form.provider} onChange={(event) => { const provider = event.target.value as AiProvider; setForm({ ...form, provider, base_url: ADDRESSES[provider], has_api_key: false }) }}
          options={(['ollama', 'openai_compatible', 'openai'] as const).map((provider) => [provider, t(`ai_provider_${provider}`)] as const)} />
        {!external && <TextField label={t('ai_url')} hint={t('ai_url_hint')} value={form.base_url} maxLength={500} onChange={(event) => setForm({ ...form, base_url: event.target.value })} />}
        <TextField label={t('ai_model')} hint={t('ai_model_hint')} value={form.model} maxLength={128} placeholder={external ? undefined : 'llama3.1:8b'} onChange={(event) => setForm({ ...form, model: event.target.value })} />
        <TextField label={t('ai_key')} hint={t(form.has_api_key ? 'ai_key_stored' : 'ai_key_hint')} type="password" autoComplete="off" value={form.api_key} maxLength={500} onChange={(event) => setForm({ ...form, api_key: event.target.value })} />
        <TextField label={t('ai_timeout')} type="number" min={5} max={900} value={form.timeout_seconds || ''} onChange={(event) => setForm({ ...form, timeout_seconds: Number(event.target.value) })} />
        <CheckField label={t('ai_external')} hint={t('ai_external_hint')} checked={form.allow_external} onChange={(allow_external) => setForm({ ...form, allow_external })} />
        <CheckField label={t('ai_pseudonymize')} hint={t('ai_pseudonymize_hint')} checked={form.pseudonymize} onChange={(pseudonymize) => setForm({ ...form, pseudonymize })} />
      </div>
    </Drawer>
  )
}
