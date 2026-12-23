import { create } from 'zustand'
import { settingsApi } from '../api/settings'

/** Optional pages and functions; all off until an administrator turns them on. */
export const OPTIONAL_FEATURES = ['show_certificates_nav', 'show_traffic_nav', 'show_ai_analysis_nav', 'show_device_type_estimates'] as const
export type OptionalFeature = typeof OPTIONAL_FEATURES[number]
export type FeatureFlags = Record<OptionalFeature, boolean>
export const featureFlags = (source?: Partial<FeatureFlags>, enabled = true) =>
  Object.fromEntries(OPTIONAL_FEATURES.map((name) => [name, Boolean(enabled && source?.[name])])) as FeatureFlags

interface UiSettingsState {
  features: FeatureFlags
  setFeatures: (features: FeatureFlags) => void
  advancedViewEnabled: boolean
  showCmdbIntegrations: boolean
  showServicesNav: boolean
  showApplicationsNav: boolean
  showPatchesNav: boolean
  showDhcpMonitorNav: boolean
  showNetworkTopologyNav: boolean
  showPluginApi: boolean
  showPassiveDiscovery: boolean
  showMdnsDiscovery: boolean
  showSsdpDiscovery: boolean
  showTlsChecks: boolean
  showPingHistory: boolean
  showBuildInfo: boolean
  showDebugTools: boolean
  showCustomDashboards: boolean
  showVsphere: boolean
  debugLogLevel: 'info' | 'warning' | 'error' | 'debug' | 'trace'
  appVersion: string
  buildCode: string
  buildCommit: string
  buildBranch: string
  buildCreated: string
  loading: boolean
  setAdvancedViewEnabled: (advancedViewEnabled: boolean) => void
  setShowCmdbIntegrations: (showCmdbIntegrations: boolean) => void
  setShowServicesNav: (showServicesNav: boolean) => void
  setShowApplicationsNav: (showApplicationsNav: boolean) => void
  setShowPatchesNav: (showPatchesNav: boolean) => void
  setShowDhcpMonitorNav: (showDhcpMonitorNav: boolean) => void
  setShowNetworkTopologyNav: (showNetworkTopologyNav: boolean) => void
  setShowPluginApi: (showPluginApi: boolean) => void
  setShowPassiveDiscovery: (showPassiveDiscovery: boolean) => void
  setShowMdnsDiscovery: (showMdnsDiscovery: boolean) => void
  setShowSsdpDiscovery: (showSsdpDiscovery: boolean) => void
  setShowTlsChecks: (showTlsChecks: boolean) => void
  setShowPingHistory: (showPingHistory: boolean) => void
  setShowBuildInfo: (showBuildInfo: boolean) => void
  setShowDebugTools: (showDebugTools: boolean) => void
  setShowCustomDashboards: (showCustomDashboards: boolean) => void
  setShowVsphere: (showVsphere: boolean) => void
  fetchUiSettings: () => Promise<void>
}

function normalizeFeatureGates(input: {
  advancedViewEnabled: boolean
  showPluginApi: boolean
  showPassiveDiscovery: boolean
  showMdnsDiscovery: boolean
  showSsdpDiscovery: boolean
}) {
  const showPluginApi = input.advancedViewEnabled && input.showPluginApi
  const showPassiveDiscovery = showPluginApi && input.showPassiveDiscovery
  return {
    showPluginApi,
    showPassiveDiscovery,
    showMdnsDiscovery: showPassiveDiscovery && input.showMdnsDiscovery,
    showSsdpDiscovery: showPassiveDiscovery && input.showSsdpDiscovery,
  }
}

export const useUiSettingsStore = create<UiSettingsState>((set) => ({
  features: featureFlags(),
  setFeatures: (features) => set({ features }),
  advancedViewEnabled: false,
  showCmdbIntegrations: false,
  showServicesNav: false,
  showApplicationsNav: false,
  showPatchesNav: false,
  showDhcpMonitorNav: false,
  showNetworkTopologyNav: false,
  showPluginApi: false,
  showPassiveDiscovery: false,
  showMdnsDiscovery: false,
  showSsdpDiscovery: false,
  showTlsChecks: false,
  showPingHistory: false,
  showBuildInfo: false,
  showDebugTools: false,
  showCustomDashboards: false,
  showVsphere: false,
  debugLogLevel: 'warning',
  appVersion: '',
  buildCode: '',
  buildCommit: '',
  buildBranch: '',
  buildCreated: '',
  loading: false,

  setAdvancedViewEnabled: (advancedViewEnabled) => set((state) => ({
    advancedViewEnabled,
    features: featureFlags(state.features, advancedViewEnabled),
    showCmdbIntegrations: advancedViewEnabled && state.showCmdbIntegrations,
    showServicesNav: advancedViewEnabled && state.showServicesNav,
    showApplicationsNav: advancedViewEnabled && state.showApplicationsNav,
    showPatchesNav: advancedViewEnabled && state.showPatchesNav,
    showDhcpMonitorNav: advancedViewEnabled && state.showDhcpMonitorNav,
    showNetworkTopologyNav: advancedViewEnabled && state.showNetworkTopologyNav,
    showTlsChecks: advancedViewEnabled && state.showTlsChecks,
    showPingHistory: advancedViewEnabled && state.showPingHistory,
    showDebugTools: advancedViewEnabled && state.showDebugTools,
    showCustomDashboards: advancedViewEnabled && state.showCustomDashboards,
    showVsphere: advancedViewEnabled && state.showVsphere,
    ...normalizeFeatureGates({
      advancedViewEnabled,
      showPluginApi: state.showPluginApi,
      showPassiveDiscovery: state.showPassiveDiscovery,
      showMdnsDiscovery: state.showMdnsDiscovery,
      showSsdpDiscovery: state.showSsdpDiscovery,
    }),
  })),
  setShowCmdbIntegrations: (showCmdbIntegrations) => set({ showCmdbIntegrations }),
  setShowServicesNav: (showServicesNav) => set({ showServicesNav }),
  setShowApplicationsNav: (showApplicationsNav) => set({ showApplicationsNav }),
  setShowPatchesNav: (showPatchesNav) => set({ showPatchesNav }),
  setShowDhcpMonitorNav: (showDhcpMonitorNav) => set({ showDhcpMonitorNav }),
  setShowNetworkTopologyNav: (showNetworkTopologyNav) => set({ showNetworkTopologyNav }),
  setShowPluginApi: (showPluginApi) => set((state) => normalizeFeatureGates({
    advancedViewEnabled: state.advancedViewEnabled,
    showPluginApi,
    showPassiveDiscovery: state.showPassiveDiscovery,
    showMdnsDiscovery: state.showMdnsDiscovery,
    showSsdpDiscovery: state.showSsdpDiscovery,
  })),
  setShowPassiveDiscovery: (showPassiveDiscovery) => set((state) => normalizeFeatureGates({
    advancedViewEnabled: state.advancedViewEnabled,
    showPluginApi: state.showPluginApi,
    showPassiveDiscovery,
    showMdnsDiscovery: state.showMdnsDiscovery,
    showSsdpDiscovery: state.showSsdpDiscovery,
  })),
  setShowMdnsDiscovery: (showMdnsDiscovery) => set((state) => normalizeFeatureGates({
    advancedViewEnabled: state.advancedViewEnabled,
    showPluginApi: state.showPluginApi,
    showPassiveDiscovery: state.showPassiveDiscovery,
    showMdnsDiscovery,
    showSsdpDiscovery: state.showSsdpDiscovery,
  })),
  setShowSsdpDiscovery: (showSsdpDiscovery) => set((state) => normalizeFeatureGates({
    advancedViewEnabled: state.advancedViewEnabled,
    showPluginApi: state.showPluginApi,
    showPassiveDiscovery: state.showPassiveDiscovery,
    showMdnsDiscovery: state.showMdnsDiscovery,
    showSsdpDiscovery,
  })),
  setShowTlsChecks: (showTlsChecks) => set({ showTlsChecks }),
  setShowPingHistory: (showPingHistory) => set({ showPingHistory }),
  setShowBuildInfo: (showBuildInfo) => set({ showBuildInfo }),
  setShowDebugTools: (showDebugTools) => set({ showDebugTools }),
  setShowCustomDashboards: (showCustomDashboards) => set({ showCustomDashboards }),
  setShowVsphere: (showVsphere) => set(state => ({showVsphere: state.advancedViewEnabled && showVsphere})),

  fetchUiSettings: async () => {
    set({ loading: true })
    try {
      const settings = await settingsApi.get()
      const featureGates = normalizeFeatureGates({
        advancedViewEnabled: settings.advanced_view_enabled,
        showPluginApi: settings.show_plugin_api,
        showPassiveDiscovery: settings.show_passive_discovery,
        showMdnsDiscovery: settings.show_mdns_discovery,
        showSsdpDiscovery: settings.show_ssdp_discovery,
      })
      set({
        advancedViewEnabled: settings.advanced_view_enabled,
        features: featureFlags(settings, settings.advanced_view_enabled),
        showCmdbIntegrations: settings.advanced_view_enabled && settings.show_cmdb_integrations,
        showServicesNav: settings.advanced_view_enabled && settings.show_services_nav,
        showApplicationsNav: settings.advanced_view_enabled && settings.show_applications_nav,
        showPatchesNav: Boolean(settings.advanced_view_enabled && settings.show_patches_nav),
        showDhcpMonitorNav: settings.advanced_view_enabled && settings.show_dhcp_monitor_nav,
        showNetworkTopologyNav: settings.advanced_view_enabled && settings.show_network_topology_nav,
        showPluginApi: featureGates.showPluginApi,
        showPassiveDiscovery: featureGates.showPassiveDiscovery,
        showMdnsDiscovery: featureGates.showMdnsDiscovery,
        showSsdpDiscovery: featureGates.showSsdpDiscovery,
        showTlsChecks: settings.advanced_view_enabled && settings.show_tls_checks,
        showPingHistory: settings.advanced_view_enabled && settings.show_ping_history,
        showBuildInfo: settings.show_build_info,
        showDebugTools: settings.advanced_view_enabled && settings.show_debug_tools,
        showCustomDashboards: settings.advanced_view_enabled && settings.show_custom_dashboards,
        showVsphere: settings.advanced_view_enabled && settings.show_vsphere,
        debugLogLevel: settings.debug_log_level,
        appVersion: settings.app_version,
        buildCode: settings.build_code,
        buildCommit: settings.build_commit,
        buildBranch: settings.build_branch,
        buildCreated: settings.build_created,
      })
    } finally {
      set({ loading: false })
    }
  },
}))
