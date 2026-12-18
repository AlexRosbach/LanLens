import { FormEvent, useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import toast from 'react-hot-toast'
import { useAuthStore } from '../store/authStore'
import Button from '../components/ui/Button'
import Input from '../components/ui/Input'
import { withBasePath } from '../utils/basePath'
import { useI18n } from '../i18n'
import { authApi, type AuthProviders } from '../api/auth'

const SSO_ERROR_KEYS = {
  no_role: 'sso_error_no_role',
  group_overage: 'sso_error_no_role',
  inactive: 'sso_error_inactive',
  username_conflict: 'sso_error_username_conflict',
} as const

export default function Login() {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)
  const { login } = useAuthStore()
  const navigate = useNavigate()
  const { t } = useI18n()
  const [providers, setProviders] = useState<AuthProviders>({ local: true, ldap: false, entra: false })
  const [searchParams, setSearchParams] = useSearchParams()

  useEffect(() => {
    authApi.providers().then(setProviders).catch(() => {})
  }, [])

  useEffect(() => {
    const ssoError = searchParams.get('sso_error')
    if (!ssoError) return
    const key = SSO_ERROR_KEYS[ssoError as keyof typeof SSO_ERROR_KEYS] ?? 'sso_error_generic'
    toast.error(t(key), { id: 'sso-error' })
    const next = new URLSearchParams(searchParams)
    next.delete('sso_error')
    setSearchParams(next, { replace: true })
  }, [searchParams])

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    if (!username || !password) { toast.error(t('please_enter_credentials')); return }
    setLoading(true)
    try {
      await login(username, password)
      navigate('/')
    } catch (err: any) {
      const msg = err?.response?.data?.detail ?? t('login_failed')
      toast.error(msg)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-background flex items-center justify-center p-4">
      {/* Subtle background pattern */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[600px] opacity-5">
          <svg viewBox="0 0 200 200" fill="none" xmlns="http://www.w3.org/2000/svg">
            <circle cx="100" cy="100" r="95" stroke="#6366f1" strokeWidth="0.5"/>
            <circle cx="100" cy="100" r="70" stroke="#6366f1" strokeWidth="0.5"/>
            <circle cx="100" cy="100" r="45" stroke="#6366f1" strokeWidth="0.5"/>
            <circle cx="100" cy="100" r="20" stroke="#6366f1" strokeWidth="0.5"/>
            <line x1="100" y1="5" x2="100" y2="195" stroke="#6366f1" strokeWidth="0.3"/>
            <line x1="5" y1="100" x2="195" y2="100" stroke="#6366f1" strokeWidth="0.3"/>
          </svg>
        </div>
      </div>

      <div className="w-full max-w-sm relative">
        {/* Logo + title */}
        <div className="flex flex-col items-center mb-8">
          <img src={withBasePath('/logo.svg')} alt="LanLens" className="w-16 h-16 mb-4" />
          <h1 className="text-2xl font-bold text-text-base tracking-tight">LanLens</h1>
          <p className="text-sm text-primary mt-1 font-medium">more than just a port scanner</p>
          <p className="text-xs text-text-muted mt-1">{t('network_monitoring_dashboard')}</p>
        </div>

        {/* Login form */}
        <div className="bg-surface border border-border rounded-2xl p-6 shadow-2xl">
          <form onSubmit={handleSubmit} className="flex flex-col gap-4">
            <Input
              label={t('username')}
              type="text"
              placeholder="admin"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              autoFocus
            />
            <Input
              label={t('password')}
              type="password"
              placeholder="••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
            />
            <Button type="submit" loading={loading} className="w-full justify-center mt-1">
              {t('sign_in')}
            </Button>
            {providers.ldap && <p className="text-xs text-text-subtle">{t('login_ldap_hint')}</p>}
          </form>
          {providers.entra && (
            <>
              <div className="my-4 flex items-center gap-3 text-xs text-text-subtle">
                <span className="h-px flex-1 bg-border" />{t('login_or')}<span className="h-px flex-1 bg-border" />
              </div>
              <a
                href={withBasePath('/api/auth/entra/start')}
                className="flex w-full items-center justify-center gap-2 rounded-lg border border-border bg-surface2 px-4 py-2 text-sm font-medium text-text-base transition-colors hover:border-primary/50"
              >
                <svg className="h-4 w-4" viewBox="0 0 21 21" aria-hidden="true">
                  <rect x="1" y="1" width="9" height="9" fill="#f25022" /><rect x="11" y="1" width="9" height="9" fill="#7fba00" />
                  <rect x="1" y="11" width="9" height="9" fill="#00a4ef" /><rect x="11" y="11" width="9" height="9" fill="#ffb900" />
                </svg>
                {t('sign_in_with_microsoft')}
              </a>
            </>
          )}
        </div>

        <p className="text-center text-xs text-text-subtle mt-4">
          {t('default_credentials')} <span className="font-mono text-text-muted">admin / admin</span>
        </p>
      </div>
    </div>
  )
}
