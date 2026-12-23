import type { ReactNode } from 'react'
import { NavLink, useNavigate } from 'react-router-dom'
import { withBasePath } from '../../utils/basePath'
import { useDeviceStore } from '../../store/deviceStore'
import { useNotificationStore } from '../../store/notificationStore'
import { useI18n } from '../../i18n'
import { APP_VERSION, GITHUB_REPO } from '../../version'
import { dismissUpdate, useUpdateCheck } from '../../hooks/useUpdateCheck'
import { useUiSettingsStore, type OptionalFeature } from '../../store/uiSettingsStore'
import { useAuthStore } from '../../store/authStore'

interface Props {
  onClose?: () => void
}

interface NavItem {
  to: string
  label: string
  icon: ReactNode
  badge?: number
}

export default function Sidebar({ onClose }: Props) {
  const { stats } = useDeviceStore()
  const { unreadCount } = useNotificationStore()
  const { t } = useI18n()
  const update = useUpdateCheck()
  const navigate = useNavigate()
  const advancedViewEnabled = useUiSettingsStore((state) => state.advancedViewEnabled)
  const isAdmin = useAuthStore((state) => state.user?.role ?? 'admin') === 'admin'
  const showServicesNav = useUiSettingsStore((state) => state.showServicesNav)
  const showApplicationsNav = useUiSettingsStore((state) => state.showApplicationsNav)
  const showPatchesNav = useUiSettingsStore((state) => state.showPatchesNav)
  const features = useUiSettingsStore((state) => state.features)
  const showDhcpMonitorNav = useUiSettingsStore((state) => state.showDhcpMonitorNav)
  const showNetworkTopologyNav = useUiSettingsStore((state) => state.showNetworkTopologyNav)
  const showCustomDashboards = useUiSettingsStore((state) => state.showCustomDashboards)
  const showBuildInfo = useUiSettingsStore((state) => state.showBuildInfo)
  const appVersion = useUiSettingsStore((state) => state.appVersion)
  const buildCode = useUiSettingsStore((state) => state.buildCode)
  const buildCommit = useUiSettingsStore((state) => state.buildCommit)
  const buildBranch = useUiSettingsStore((state) => state.buildBranch)
  const buildCreated = useUiSettingsStore((state) => state.buildCreated)
  const displayVersion = appVersion || APP_VERSION

  function handleNavClick() {
    onClose?.()
  }

  const dashboardItem: NavItem = {
      to: '/',
      label: t('nav_dashboard'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6" />
        </svg>
      ),
  }
  const notificationsItem: NavItem = {
      to: '/notifications',
      label: t('nav_notifications'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M15 17h5l-1.405-1.405A2.032 2.032 0 0118 14.158V11a6.002 6.002 0 00-4-5.659V5a2 2 0 10-4 0v.341C7.67 6.165 6 8.388 6 11v3.159c0 .538-.214 1.055-.595 1.436L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9" />
        </svg>
      ),
      badge: unreadCount,
  }
  const changesItem: NavItem = {
      to: '/changes',
      label: t('nav_changes'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M7 7h10M7 12h6m-6 5h10M5 4h14a2 2 0 012 2v12a2 2 0 01-2 2H5a2 2 0 01-2-2V6a2 2 0 012-2z" />
        </svg>
      ),
  }
  const serviceItems: NavItem[] = advancedViewEnabled && showServicesNav ? [{
      to: '/services',
      label: t('nav_services'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M13.828 10.172a4 4 0 00-5.656 0l-3 3a4 4 0 105.656 5.656l1-1m-.656-4.656a4 4 0 015.656 0l3 3a4 4 0 01-5.656 5.656l-1-1M14 7h.01M10 7h.01M7 7h.01M17 7h.01" />
        </svg>
      ),
    }] : []
  const applicationItems: NavItem[] = advancedViewEnabled && showApplicationsNav ? [{
    to: '/applications',
    label: t('nav_applications'),
    icon: <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z" /></svg>,
  }] : []
  const patchItems: NavItem[] = advancedViewEnabled && showPatchesNav ? [{
    to: '/patches',
    label: t('nav_patches'),
    icon: <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3zM9 12l2 2 4-4" /></svg>,
  }] : []
  const optional = (feature: OptionalFeature, item: NavItem): NavItem[] => advancedViewEnabled && features[feature] ? [item] : []
  const certificateItems = optional('show_certificates_nav', { to: '/certificates', label: t('nav_certificates'), icon: <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M6 3h12a2 2 0 012 2v9a2 2 0 01-2 2h-2M8 16H6a2 2 0 01-2-2V5a2 2 0 012-2M8 8h8M8 11h4M12 13a3 3 0 100 6 3 3 0 000-6zm-1.500 5.500V22l1.500-1 1.500 1v-3.500" /></svg> })
  const trafficItems = optional('show_traffic_nav', { to: '/traffic', label: t('nav_traffic'), icon: <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M4 8h13m0 0l-4-4m4 4l-4 4M20 16H7m0 0l4-4m-4 4l4 4" /></svg> })
  const aiItems = optional('show_ai_analysis_nav', { to: '/ai-analysis', label: t('nav_ai_analysis'), icon: <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M12 3l1.800 4.700L18.500 9.500l-4.700 1.800L12 16l-1.800-4.700L5.500 9.500l4.700-1.800L12 3zM19 15l.9 2.100L22 18l-2.100.9L19 21l-.9-2.100L16 18l2.100-.9L19 15z" /></svg> })
  const deviceTypeItems = optional('show_device_type_estimates', { to: '/device-types', label: t('nav_device_types'), icon: <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M9 5H5v4h4V5zm0 10H5v4h4v-4zM13 7h7M13 17l2 2 4-4" /></svg> })
  const dhcpItems: NavItem[] = advancedViewEnabled && showDhcpMonitorNav ? [{
      to: '/dhcp-monitor',
      label: t('nav_dhcp_monitor'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M8 9h8M8 13h5m-8 7h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2zm4-4h.01M15 16h.01" />
        </svg>
      ),
    }] : []
  const topologyItems: NavItem[] = advancedViewEnabled && showNetworkTopologyNav ? [{
      to: '/topology',
      label: t('nav_network_topology'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M6 7a2 2 0 100-4 2 2 0 000 4zm12 0a2 2 0 100-4 2 2 0 000 4zM6 21a2 2 0 100-4 2 2 0 000 4zm12 0a2 2 0 100-4 2 2 0 000 4zM8 5h8M6 7v10m12-10v10M8 19h8M8 6.5l8 11m0-11l-8 11" />
        </svg>
      ),
  }] : []
  const dashboardItems: NavItem[] = advancedViewEnabled && showCustomDashboards ? [{
      to: '/dashboards',
      label: 'Custom dashboards',
      icon: <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M4 5a2 2 0 012-2h4v6H4V5zm10-2h4a2 2 0 012 2v4h-6V3zM4 15a2 2 0 012-2h4v6H6a2 2 0 01-2-2v-2zm10-2h6v4a2 2 0 01-2 2h-4v-6z" /></svg>,
    }] : []
  const segmentsItem: NavItem = {
      to: '/segments',
      label: t('nav_segments'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M19 11H5m14 0a2 2 0 012 2v6a2 2 0 01-2 2H5a2 2 0 01-2-2v-6a2 2 0 012-2m14 0V9a2 2 0 00-2-2M5 11V9a2 2 0 012-2m0 0V5a2 2 0 012-2h6a2 2 0 012 2v2M7 7h10" />
        </svg>
      ),
  }
  const deepScanItem: NavItem = {
      to: '/deep-scan-settings',
      label: t('nav_deep_scan'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M9 3H5a2 2 0 00-2 2v4m6-6h10a2 2 0 012 2v4M9 3v18m0 0h10a2 2 0 002-2V9M9 21H5a2 2 0 01-2-2V9m0 0h18" />
        </svg>
      ),
  }
  const settingsItem: NavItem = {
      to: '/settings',
      label: t('nav_settings'),
      icon: (
        <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8}
            d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.8} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
        </svg>
      ),
  }

  const navSections: Array<{ title: string; items: NavItem[] }> = [
    { title: t('nav_group_monitor'), items: [dashboardItem, notificationsItem] },
    { title: t('nav_group_analyze'), items: [changesItem, ...dashboardItems, ...dhcpItems, ...topologyItems, ...trafficItems, ...aiItems] },
    { title: t('nav_group_manage'), items: [...serviceItems, ...applicationItems, ...patchItems, ...certificateItems, ...deviceTypeItems, segmentsItem, ...(isAdmin ? [deepScanItem] : [])] },
    ...(isAdmin ? [{ title: t('nav_group_admin'), items: [settingsItem] }] : []),
  ]

  return (
    <aside className="w-56 bg-surface border-r border-border flex flex-col h-full">
      {/* Logo — click navigates to home */}
      <div className="flex items-center gap-3 px-5 py-5 border-b border-border">
        <button
          onClick={() => { navigate('/'); handleNavClick() }}
          className="flex items-center gap-3 hover:opacity-80 transition-opacity"
        >
          <img src={withBasePath('/logo.svg')} alt="LanLens" className="w-8 h-8" />
          <span className="min-w-0 text-left">
            <span className="block text-lg font-bold text-text-base tracking-tight">LanLens</span>
            <span className="block text-[10px] leading-3 text-text-subtle whitespace-normal">more than just a port scanner</span>
          </span>
        </button>
        {/* Close button on mobile */}
        {onClose && (
          <button onClick={onClose} className="ml-auto text-text-subtle hover:text-text-base transition-colors md:hidden">
            <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        )}
      </div>

      {/* Network summary */}
      <div className="px-4 py-3 border-b border-border">
        <div className="flex justify-between text-xs text-text-subtle mb-1">
          <span>Network</span>
          <span className="text-text-muted">{stats.online}/{stats.total}</span>
        </div>
        <div className="h-1.5 bg-surface2 rounded-full overflow-hidden">
          <div
            className="h-full bg-success rounded-full transition-all"
            style={{ width: stats.total ? `${(stats.online / stats.total) * 100}%` : '0%' }}
          />
        </div>
        <div className="flex justify-between text-xs mt-1.5">
          <span className="text-success">{stats.online} online</span>
          <span className="text-danger">{stats.offline} offline</span>
        </div>
      </div>

      {/* Navigation */}
      <nav className="flex-1 overflow-y-auto px-3 py-3">
        <div className="flex flex-col gap-4">
          {navSections.filter((section) => section.items.length > 0).map((section) => (
            <div key={section.title} className="flex flex-col gap-1">
              <p className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-text-subtle">
                {section.title}
              </p>
              {section.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  onClick={handleNavClick}
                  className={({ isActive }) =>
                    `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors
                    ${isActive
                      ? 'bg-primary-dim text-primary'
                      : 'text-text-muted hover:text-text-base hover:bg-surface2'
                    }`
                  }
                >
                  {item.icon}
                  {item.label}
                  {item.badge != null && item.badge > 0 && (
                    <span className="ml-auto text-xs bg-warning text-background font-bold px-1.5 py-0.5 rounded-full">
                      {item.badge}
                    </span>
                  )}
                </NavLink>
              ))}
            </div>
          ))}
        </div>
      </nav>

      {/* Version + update notification */}
      <div className="px-4 py-4 border-t border-border flex flex-col gap-2">
        {update ? (
          <div className="bg-warning/10 border border-warning/30 rounded-lg px-3 py-2.5 flex flex-col gap-1.5">
            <div className="flex items-center gap-1.5">
              <svg className="w-3.5 h-3.5 text-warning flex-shrink-0" fill="currentColor" viewBox="0 0 20 20">
                <path fillRule="evenodd" d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495zM10 5a.75.75 0 01.75.75v3.5a.75.75 0 01-1.5 0v-3.5A.75.75 0 0110 5zm0 9a1 1 0 100-2 1 1 0 000 2z" clipRule="evenodd" />
              </svg>
              <span className="text-xs font-semibold text-warning">Update available</span>
            </div>
            <p className="text-xs text-text-subtle">v{update.latestVersion} is out</p>
            <div className="flex items-center gap-2 mt-0.5">
              <a
                href={update.releaseUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="text-xs text-warning hover:text-warning/80 font-medium transition-colors"
              >
                View release →
              </a>
              <button
                onClick={() => dismissUpdate(update.latestVersion)}
                className="text-xs text-text-subtle hover:text-text-muted transition-colors ml-auto"
              >
                Dismiss
              </button>
            </div>
          </div>
        ) : null}
        <div className="flex flex-col gap-1 text-xs text-text-subtle">
          <p>
            LanLens{' '}
            <a
              href={`https://github.com/${GITHUB_REPO}/releases/tag/v${displayVersion}`}
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-text-muted transition-colors"
            >
              v{displayVersion}
            </a>
          </p>
          {showBuildInfo && (
            <p className="break-all text-[11px] leading-snug text-text-subtle">
              Build {buildCode || 'dev'} · {buildBranch || 'unknown'} · {(buildCommit || 'unknown').slice(0, 7)} · {buildCreated || 'unknown'}
            </p>
          )}
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <a
              href={`https://github.com/${GITHUB_REPO}`}
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-text-muted transition-colors"
            >
              GitHub
            </a>
            <span aria-hidden="true">/</span>
            <a
              href={`https://github.com/${GITHUB_REPO}/issues`}
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-text-muted transition-colors"
            >
              Report a bug
            </a>
          </div>
        </div>
      </div>
    </aside>
  )
}
