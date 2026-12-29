from datetime import datetime
from typing import Any, List, Literal, Optional
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator

from .services.text_repair import repair_text


# ── Auth ─────────────────────────────────────────────────────────────────────

class LoginRequest(BaseModel):
    username: str
    password: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    force_password_change: bool


RoleName = Literal["admin", "operator", "viewer"]


class UserResponse(BaseModel):
    id: int
    username: str
    force_password_change: bool
    last_login: Optional[datetime]
    role: RoleName = "admin"
    auth_source: str = "local"
    display_name: Optional[str] = None
    email: Optional[str] = None

    class Config:
        from_attributes = True


class AuthProvidersResponse(BaseModel):
    local: bool = True
    ldap: bool = False
    entra: bool = False


class ManagedUserResponse(BaseModel):
    id: int
    username: str
    display_name: Optional[str] = None
    email: Optional[str] = None
    role: RoleName
    is_active: bool
    auth_source: str
    force_password_change: bool
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    last_login: Optional[datetime] = None
    deactivated_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ManagedUserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=256)
    role: RoleName = "viewer"
    display_name: Optional[str] = Field(default=None, max_length=255)
    email: Optional[str] = Field(default=None, max_length=255)
    force_password_change: bool = True


class ManagedUserUpdate(BaseModel):
    role: Optional[RoleName] = None
    display_name: Optional[str] = Field(default=None, max_length=255)
    email: Optional[str] = Field(default=None, max_length=255)


class UserPasswordReset(BaseModel):
    new_password: str = Field(min_length=8, max_length=256)
    force_password_change: bool = True


class AuthAuditEventResponse(BaseModel):
    id: int
    created_at: datetime
    actor_username: Optional[str] = None
    action: str
    target_type: Optional[str] = None
    target: Optional[str] = None
    details: Optional[dict[str, Any]] = None
    ip_address: Optional[str] = None


class RoleMapping(BaseModel):
    group: str = Field(min_length=1, max_length=512)
    role: RoleName


class ProviderTestState(BaseModel):
    ok: Optional[bool] = None
    message: Optional[str] = None
    tested_user: Optional[str] = None
    mapped_role: Optional[str] = None
    tested_at: Optional[str] = None
    current: bool = False


class LdapConfigBase(BaseModel):
    enabled: bool = False
    server_url: str = Field(default="", max_length=512)
    start_tls: bool = False
    verify_tls: bool = True
    ca_certificate: str = Field(default="", max_length=20000)
    bind_dn: str = Field(default="", max_length=512)
    user_base_dn: str = Field(default="", max_length=512)
    user_filter: str = Field(default="(&(objectClass=person)(sAMAccountName={username}))", max_length=1024)
    display_name_attribute: str = Field(default="displayName", max_length=64)
    email_attribute: str = Field(default="mail", max_length=64)
    group_attribute: str = Field(default="memberOf", max_length=64)
    nested_groups: bool = False
    role_mappings: List[RoleMapping] = Field(default_factory=list)
    default_role: Literal["", "admin", "operator", "viewer"] = ""
    timeout_seconds: int = Field(default=10, ge=1, le=60)


class LdapConfigUpdate(LdapConfigBase):
    # None keeps the stored password, "" clears it. Never returned.
    bind_password: Optional[str] = Field(default=None, max_length=1024)


class LdapTestRequest(LdapConfigUpdate):
    test_username: Optional[str] = Field(default=None, max_length=256)
    test_password: Optional[str] = Field(default=None, max_length=1024)


class LdapConfigResponse(LdapConfigBase):
    bind_password_configured: bool = False
    active: bool = False
    last_test: ProviderTestState = Field(default_factory=ProviderTestState)


class LdapTestResponse(BaseModel):
    ok: bool
    message: Optional[str] = None
    steps: List[dict[str, Any]] = Field(default_factory=list)
    tested_user: Optional[str] = None
    mapped_role: Optional[str] = None
    group_count: Optional[int] = None


class EntraConfigBase(BaseModel):
    enabled: bool = False
    tenant_id: str = Field(default="", max_length=253)
    client_id: str = Field(default="", max_length=64)
    redirect_uri: str = Field(default="", max_length=1024)
    role_mappings: List[RoleMapping] = Field(default_factory=list)
    default_role: Literal["", "admin", "operator", "viewer"] = ""


class EntraConfigUpdate(EntraConfigBase):
    client_secret: Optional[str] = Field(default=None, max_length=1024)
    draft_id: Optional[str] = Field(default=None, min_length=1, max_length=64)


class EntraTestDraft(EntraConfigBase):
    draft_id: str
    client_secret_configured: bool
    last_test: ProviderTestState


class EntraConfigResponse(EntraConfigBase):
    draft: Optional[EntraTestDraft] = None
    client_secret_configured: bool = False
    active: bool = False
    callback_path: str = "/api/auth/entra/callback"
    last_test: ProviderTestState = Field(default_factory=ProviderTestState)


# ── Services ──────────────────────────────────────────────────────────────────

SERVICE_TYPES = ["web", "api", "ssh", "rdp", "database", "monitoring", "storage", "automation", "other"]


class ServiceCreate(BaseModel):
    name: str
    service_type: str = "web"
    icon_key: Optional[str] = None
    icon_url: Optional[str] = None
    service_group_id: Optional[int] = None
    url: Optional[str] = None
    port: Optional[int] = None
    protocol: str = "https"
    description: Optional[str] = None
    version: Optional[str] = None
    username_hint: Optional[str] = None
    password_location: Optional[str] = None
    notes: Optional[str] = None
    sort_order: int = 0


class ServiceUpdate(BaseModel):
    name: Optional[str] = None
    service_type: Optional[str] = None
    icon_key: Optional[str] = None
    icon_url: Optional[str] = None
    service_group_id: Optional[int] = None
    url: Optional[str] = None
    port: Optional[int] = None
    protocol: Optional[str] = None
    description: Optional[str] = None
    version: Optional[str] = None
    username_hint: Optional[str] = None
    password_location: Optional[str] = None
    notes: Optional[str] = None
    sort_order: Optional[int] = None


class ServiceResponse(BaseModel):
    id: int
    device_id: int
    name: str
    service_type: str
    icon_key: Optional[str]
    icon_url: Optional[str] = None
    service_group_id: Optional[int] = None
    url: Optional[str]
    port: Optional[int]
    protocol: str
    description: Optional[str]
    version: Optional[str]
    username_hint: Optional[str]
    password_location: Optional[str]
    notes: Optional[str]
    tls_checked_at: Optional[datetime] = None
    tls_status: Optional[str] = None
    tls_expires_at: Optional[datetime] = None
    tls_issuer: Optional[str] = None
    tls_subject: Optional[str] = None
    tls_sans: Optional[str] = None
    tls_self_signed: Optional[bool] = None
    tls_error: Optional[str] = None
    sort_order: int
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True



class ServiceGroupCreate(BaseModel):
    name: str
    color: str = "#6366f1"
    sort_order: int = 0


class ServiceGroupUpdate(BaseModel):
    name: Optional[str] = None
    color: Optional[str] = None
    sort_order: Optional[int] = None


class ServiceGroupResponse(BaseModel):
    id: int
    name: str
    color: str
    sort_order: int
    created_at: datetime

    class Config:
        from_attributes = True


# ── DHCP Monitor ──────────────────────────────────────────────────────────────

class DhcpObservationResponse(BaseModel):
    id: int
    message_type: Optional[str]
    server_ip: Optional[str]
    server_mac: Optional[str]
    client_mac: Optional[str]
    client_hostname: Optional[str]
    offered_ip: Optional[str]
    requested_ip: Optional[str]
    lease_time: Optional[int]
    options: dict[str, Any]
    is_authorized: bool = True
    authorized_server_id: Optional[int] = None
    authorized_server_name: Optional[str] = None
    observed_at: datetime


class DhcpAuthorizedServerCreate(BaseModel):
    name: str
    server_ip: Optional[str] = None
    server_mac: Optional[str] = None
    enabled: bool = True
    note: Optional[str] = None


class DhcpAuthorizedServerUpdate(BaseModel):
    name: Optional[str] = None
    server_ip: Optional[str] = None
    server_mac: Optional[str] = None
    enabled: Optional[bool] = None
    note: Optional[str] = None


class DhcpAuthorizedServerResponse(BaseModel):
    id: int
    name: str
    server_ip: Optional[str]
    server_mac: Optional[str]
    enabled: bool
    note: Optional[str]
    created_at: datetime
    updated_at: Optional[datetime]

    class Config:
        from_attributes = True


class DhcpMonitorStatusResponse(BaseModel):
    is_capturing: bool


class PluginManifestResponse(BaseModel):
    key: str
    name: str
    category: str
    description: str
    enabled: bool
    status: str
    setting_key: str
    dependencies: List[str] = []
    related_issues: List[int] = []
    config_hint: Optional[str] = None


class PluginToggleRequest(BaseModel):
    enabled: bool


class PassiveDiscoveryStatusResponse(BaseModel):
    is_capturing: bool


class PassiveDiscoveryCaptureReportResponse(BaseModel):
    filter: str
    protocols: List[str]
    packets_seen: int
    packets_parsed: int
    observations_stored: int
    observations_linked: int = 0
    device_classes_updated: int = 0
    hostnames_updated: int = 0
    duplicates_skipped: int
    errors: List[str] = []


class PassiveDiscoveryObservationResponse(BaseModel):
    id: int
    protocol: str
    source_ip: Optional[str]
    source_mac: Optional[str]
    destination_ip: Optional[str]
    service_name: Optional[str]
    service_type: Optional[str]
    summary: Optional[str]
    metadata: dict[str, Any]
    observed_at: datetime
    linked_device_id: Optional[int] = None
    linked_device_label: Optional[str] = None
    inferred_device_class: Optional[str] = None
    inference_confidence: Optional[str] = None
    inference_reasons: List[str] = []


class PassiveDiscoveryHaMemberResponse(BaseModel):
    source_ip: Optional[str] = None
    source_mac: Optional[str] = None
    device_id: Optional[int] = None
    device_label: Optional[str] = None
    observed_at: datetime


class PassiveDiscoveryHaGroupResponse(BaseModel):
    protocol: str
    group_key: str
    destination_ip: Optional[str] = None
    virtual_ip: Optional[str] = None
    active_device_id: Optional[int] = None
    active_device_label: Optional[str] = None
    member_count: int
    observed_at: datetime
    members: List[PassiveDiscoveryHaMemberResponse] = []


# ── Devices ───────────────────────────────────────────────────────────────────

DEVICE_CLASSES = [
    # Servers
    "Server", "Linux Server", "Windows Server",
    # Virtual machines
    "VM", "Linux VM", "Windows VM",
    # Workstations
    "Workstation", "Linux Workstation", "Windows Workstation", "Apple Workstation",
    # Storage & network
    "NAS", "Router", "Switch", "AP", "Firewall",
    # End-user & IoT
    "Mobile", "TV", "VoIP", "IoT", "Printer", "Camera",
    "Unknown",
]


class DeviceUpdate(BaseModel):
    # Identification
    label: Optional[str] = None
    preferred_name: Optional[str] = None
    preferred_name_mode: Optional[str] = None
    device_class: Optional[str] = None
    vendor_override: Optional[str] = Field(default=None, max_length=255)
    is_registered: Optional[bool] = None
    segment_id: Optional[int] = None
    cmdb_id: Optional[str] = None
    idoit_sync_enabled: Optional[bool] = None
    idoit_sysid: Optional[str] = None
    # Documentation
    purpose: Optional[str] = None
    description: Optional[str] = None
    location: Optional[str] = None
    responsible: Optional[str] = None
    password_location: Optional[str] = None
    os_info: Optional[str] = None
    kernel_version: Optional[str] = Field(default=None, max_length=255)
    asset_tag: Optional[str] = None
    notes: Optional[str] = None
    ignored: Optional[bool] = None
    notifications_muted: Optional[bool] = None
    maintenance_until: Optional[datetime] = None
    maintenance_note: Optional[str] = None


class DeviceBulkDeleteRequest(BaseModel):
    device_ids: List[int] = Field(min_length=1, max_length=1000)


class DeviceBulkMarkViewedRequest(BaseModel):
    device_ids: List[int] = Field(min_length=1, max_length=1000)


class DeviceBulkUpdateRequest(BaseModel):
    device_ids: List[int] = Field(min_length=1, max_length=1000)
    device_class: Optional[str] = Field(default=None, max_length=64)
    responsible: Optional[str] = Field(default=None, max_length=255)
    location: Optional[str] = Field(default=None, max_length=255)
    description: Optional[str] = None


class DeviceBulkUpdateResponse(BaseModel):
    updated: int
    message: str


class BulkPortScanRequest(BaseModel):
    device_ids: Optional[List[int]] = Field(default=None, min_length=1)


class BulkPortScanStatus(BaseModel):
    job_id: Optional[str] = None
    status: str = "idle"
    total: int = 0
    completed: int = 0
    succeeded: int = 0
    failed: int = 0
    skipped: int = 0
    cancel_requested: bool = False
    started_at: Optional[datetime] = None
    finished_at: Optional[datetime] = None


CONNECT_PROTOCOLS = {"http", "https", "ssh", "rdp", "vnc", "tcp"}


class ManualConnectEntryCreate(BaseModel):
    label: str = Field(min_length=1, max_length=128)
    url: str = Field(min_length=1, max_length=2048)
    protocol: str = Field(default="https", max_length=16)
    sort_order: int = 0

    @field_validator("label")
    @classmethod
    def validate_label(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Label must not be empty")
        return value

    @field_validator("protocol")
    @classmethod
    def validate_protocol(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in CONNECT_PROTOCOLS:
            raise ValueError("Unsupported connection protocol")
        return value

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        value = value.strip()
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in CONNECT_PROTOCOLS:
            raise ValueError("Connection URL must use http, https, ssh, rdp, vnc, or tcp")
        if not parsed.hostname:
            raise ValueError("Connection URL must include a host")
        return value


class ManualConnectEntryUpdate(ManualConnectEntryCreate):
    pass


class ManualConnectEntryResponse(BaseModel):
    id: int
    device_id: int
    label: str
    url: str
    protocol: str
    sort_order: int
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class DeviceMaintenanceUpdate(BaseModel):
    ignored: Optional[bool] = None
    notifications_muted: Optional[bool] = None
    maintenance_until: Optional[datetime] = None
    maintenance_note: Optional[str] = None


class DeviceChangeEventResponse(BaseModel):
    id: int
    device_id: int
    event_type: str
    field_name: Optional[str]
    old_value: Optional[str]
    new_value: Optional[str]
    source: str
    message: Optional[str]
    created_at: datetime

    @field_validator("old_value", "new_value", "message")
    @classmethod
    def _readable_umlauts(cls, value):
        # Events recorded from older Windows Agents keep their stored text.
        return repair_text(value) if value else value

    class Config:
        from_attributes = True


class NetworkChangeEventResponse(DeviceChangeEventResponse):
    device_label: str
    device_ip: Optional[str] = None
    device_mac: Optional[str] = None
    device_class: Optional[str] = None


class DeviceMergeRequest(BaseModel):
    source_device_id: int
    target_device_id: int
    field_strategy: str = "keep_target"  # keep_target/source_wins/fill_empty


class DeviceMergePreview(BaseModel):
    source_device_id: int
    target_device_id: int
    source_label: str
    target_label: str
    conflicts: dict[str, dict[str, Optional[str]]]
    move_counts: dict[str, int]
    write_performed: bool = False


class PortInfo(BaseModel):
    port: int
    protocol: str
    service: str
    state: str


class DeviceIpHistoryResponse(BaseModel):
    id: int
    device_id: int
    ip_address: str
    first_seen: datetime
    last_seen: datetime
    seen_count: int

    class Config:
        from_attributes = True


class DevicePingSampleResponse(BaseModel):
    id: int
    device_id: int
    checked_at: datetime
    success: bool
    latency_ms: Optional[float] = None
    source: str

    class Config:
        from_attributes = True


class DeviceDnsNameResponse(BaseModel):
    id: int
    device_id: int
    name: str
    record_type: str
    source: str
    canonical_name: Optional[str] = None
    address: Optional[str] = None
    status: str
    first_seen: datetime
    last_seen: datetime

    class Config:
        from_attributes = True


class PreferredDeviceNameUpdate(BaseModel):
    mode: str
    name: Optional[str] = None


class AxfrDnsConfigResponse(BaseModel):
    dns_names_enabled: bool = False
    enabled: bool = False
    server: str = ""
    zones: List[str] = []
    port: int = 53
    timeout_seconds: int = 15
    tsig_key_name: str = ""
    tsig_algorithm: str = "hmac-sha256"
    tsig_configured: bool = False
    interval_minutes: int = 60
    last_sync_at: Optional[datetime] = None
    last_error: str = ""


class AxfrDnsConfigUpdate(BaseModel):
    dns_names_enabled: bool = False
    enabled: bool = False
    server: str = ""
    zones: List[str] = []
    port: int = 53
    timeout_seconds: int = 15
    tsig_key_name: str = ""
    tsig_secret: Optional[str] = None
    clear_tsig_secret: bool = False
    tsig_algorithm: str = "hmac-sha256"
    interval_minutes: int = 60


class PortScanResponse(BaseModel):
    id: int
    scanned_at: datetime
    open_ports: List[PortInfo]
    ssh_available: bool
    rdp_available: bool
    http_available: bool
    https_available: bool

    class Config:
        from_attributes = True


class DeviceResponse(BaseModel):
    discovery_sources: List[str] = Field(default_factory=list)
    vsphere_inventory: List[dict] = Field(default_factory=list)
    id: int
    mac_address: str
    ip_address: Optional[str]
    hostname: Optional[str]
    preferred_name: Optional[str] = None
    preferred_name_mode: str = "automatic"
    display_name: Optional[str] = None
    # Identification
    label: Optional[str]
    device_class: str
    vendor: Optional[str]
    vendor_detected: Optional[str] = None
    vendor_override: Optional[str] = None
    # Segment
    segment_id: Optional[int] = None
    segment_name: Optional[str] = None
    segment_color: Optional[str] = None
    # DHCP
    is_dhcp: bool = False
    # Documentation
    purpose: Optional[str]
    description: Optional[str]
    location: Optional[str]
    responsible: Optional[str]
    password_location: Optional[str]
    os_info: Optional[str]
    effective_os_info: Optional[str] = None
    os_info_source: Optional[Literal["deep_scan", "device", "vmware"]] = None
    kernel_version: Optional[str] = None
    # An estimate with its probability and evidence; device_class stays the documented value.
    device_type_estimate: Optional[dict] = None
    inferred_os_family: Optional[str] = None
    os_inference_confidence: Optional[str] = None
    os_inference_reasons: List[str] = Field(default_factory=list)
    asset_tag: Optional[str]
    notes: Optional[str]
    # State
    is_registered: bool
    is_new: bool = False
    is_online: bool
    # Active reachability evidence (vmware, agent, network); null when not computed (list views).
    reachability_sources: Optional[List[Literal["vmware", "agent", "network"]]] = None
    first_seen: datetime
    last_seen: datetime
    # Deep scan summary (populated when hardware finding available)
    hardware_summary: Optional[str] = None
    # VM host label (populated for VM-class devices)
    host_label: Optional[str] = None
    # CMDB
    cmdb_id: Optional[str] = None
    ignored: bool = False
    notifications_muted: bool = False
    maintenance_until: Optional[datetime] = None
    maintenance_note: Optional[str] = None
    is_archived: bool = False
    archived_at: Optional[datetime] = None
    idoit_enabled: bool = False
    idoit_sync_enabled: bool = False
    idoit_sync_status: Optional[str] = None
    idoit_object_id: Optional[str] = None
    idoit_sysid: Optional[str] = None
    idoit_object_url: Optional[str] = None
    idoit_last_sync_at: Optional[datetime] = None
    idoit_last_validation_at: Optional[datetime] = None
    idoit_last_error: Optional[str] = None
    # Relations
    latest_scan: Optional[PortScanResponse] = None
    services: List[ServiceResponse] = []
    manual_connect_entries: List[ManualConnectEntryResponse] = []
    ip_history: List[DeviceIpHistoryResponse] = []
    # True only when this device itself is an enabled SNMP switch target.
    # Endpoint identities can contain SNMP-derived port counters too, but they
    # must not make the switch-only statistics panel appear on the endpoint.
    snmp_monitoring_enabled: bool = False
    snmp_switch: Optional[str] = None
    snmp_switch_host: Optional[str] = None
    snmp_interface: Optional[str] = None
    snmp_interface_alias: Optional[str] = None
    snmp_vlan: Optional[str] = None
    snmp_last_seen_at: Optional[str] = None
    snmp_interface_speed_bps: Optional[int] = None
    snmp_interface_admin_status: Optional[str] = None
    snmp_interface_oper_status: Optional[str] = None
    snmp_interface_in_unicast_packets: Optional[int] = None
    snmp_interface_in_non_unicast_packets: Optional[int] = None
    snmp_interface_out_unicast_packets: Optional[int] = None
    snmp_interface_out_non_unicast_packets: Optional[int] = None
    snmp_interface_in_discards: Optional[int] = None
    snmp_interface_out_discards: Optional[int] = None
    snmp_interface_in_errors: Optional[int] = None
    snmp_interface_out_errors: Optional[int] = None
    snmp_interface_unknown_protocols: Optional[int] = None
    snmp_interface_crc_errors: Optional[int] = None
    snmp_interface_collision_errors: Optional[int] = None
    snmp_interface_fragment_errors: Optional[int] = None
    snmp_interface_in_packets_per_second: Optional[float] = None
    snmp_interface_out_packets_per_second: Optional[float] = None
    snmp_interface_errors_per_minute: Optional[float] = None
    snmp_interface_discards_per_minute: Optional[float] = None
    snmp_interface_layer1_errors_per_minute: Optional[float] = None

    class Config:
        from_attributes = True


class DeviceListResponse(BaseModel):
    items: List[DeviceResponse]
    total: int
    online: int
    offline: int
    unregistered: int
    archived: int = 0


class DeviceIgnoreRuleBase(BaseModel):
    name: str
    rule_type: str
    pattern: str
    enabled: bool = True
    mute_notifications: bool = True
    ignore_discovery: bool = False
    note: Optional[str] = None


class DeviceIgnoreRuleCreate(DeviceIgnoreRuleBase):
    pass


class DeviceIgnoreRuleUpdate(BaseModel):
    name: Optional[str] = None
    rule_type: Optional[str] = None
    pattern: Optional[str] = None
    enabled: Optional[bool] = None
    mute_notifications: Optional[bool] = None
    ignore_discovery: Optional[bool] = None
    note: Optional[str] = None


class DeviceIgnoreRuleResponse(DeviceIgnoreRuleBase):
    id: int
    created_at: datetime
    updated_at: Optional[datetime]

    class Config:
        from_attributes = True


class TopologyNode(BaseModel):
    id: int
    label: str
    ip_address: Optional[str]
    device_class: str
    is_online: bool
    segment_id: Optional[int]
    segment_name: Optional[str]
    service_count: int
    snmp_switch: Optional[str] = None
    snmp_interface: Optional[str] = None
    snmp_vlan: Optional[str] = None


class TopologyEdge(BaseModel):
    source: int
    target: int
    relationship_type: str
    label: Optional[str] = None
    metadata: Optional[dict] = None


class TopologyResponse(BaseModel):
    nodes: List[TopologyNode]
    edges: List[TopologyEdge]


# ── Scan ──────────────────────────────────────────────────────────────────────

class ScanRunResponse(BaseModel):
    id: int
    started_at: datetime
    finished_at: Optional[datetime]
    scan_type: str
    devices_found: int
    devices_new: int
    devices_offline: int
    status: str
    error_message: Optional[str]

    class Config:
        from_attributes = True


class ScanInventoryStats(BaseModel):
    total: int
    online: int
    offline: int
    new: int
    archived: int
    unread_notifications: int


class ScanStatusResponse(BaseModel):
    is_running: bool
    last_scan: Optional[ScanRunResponse]
    current_stats: ScanInventoryStats


# ── Settings ──────────────────────────────────────────────────────────────────

class DhcpRange(BaseModel):
    start: str
    end: str


class DhcpSettings(BaseModel):
    dhcp_ranges: Optional[List[DhcpRange]] = None
    dhcp_start: Optional[str] = None
    dhcp_end: Optional[str] = None


class ScanRangeSettings(BaseModel):
    scan_start: str
    scan_end: str
    scan_additional_targets: Optional[str] = ""


class ScanScheduleSettings(BaseModel):
    scan_interval_minutes: int


class PassiveDiscoverySettings(BaseModel):
    passive_discovery_background_enabled: bool = False
    passive_discovery_interval_minutes: int = 15
    passive_discovery_capture_seconds: int = 30


class PingMonitorSettings(BaseModel):
    ping_monitor_enabled: bool = False
    ping_monitor_interval_minutes: int = 5


class AgentReportingSettings(BaseModel):
    """Limits for staggered agent reports and gradual agent updates (#196)."""
    enabled: bool = True
    max_overall: int = Field(default=4, ge=1, le=200)
    max_per_location: int = Field(default=2, ge=1, le=200)
    start_delay_seconds: int = Field(default=30, ge=0, le=600)
    lease_minutes: int = Field(default=15, ge=5, le=60)
    max_retry_minutes: int = Field(default=30, ge=5, le=240)
    max_parallel_updates: int = Field(default=10, ge=1, le=200)


class DeviceRetentionSettings(BaseModel):
    device_archive_after_days: int = 0
    device_delete_archived_after_days: int = 0


class TelegramSettings(BaseModel):
    telegram_bot_token: Optional[str] = ""
    telegram_chat_id: str
    telegram_enabled: bool
    notify_telegram_update: bool = False
    notify_on_new_device: bool = True
    notify_on_network_changes: bool = False


class NotificationRulesSettings(BaseModel):
    notify_on_new_device: bool = True
    notify_on_network_changes: bool = False
    notify_on_ip_address_change: bool = True
    notify_on_hostname_change: bool = True
    notify_on_device_online: bool = True
    notify_on_device_offline: bool = True
    notify_on_device_archive_change: bool = True
    notify_on_mac_drift: bool = True
    notify_on_unknown_dhcp_server: bool = True
    telegram_notify_new_device: bool = True
    telegram_notify_network_changes: bool = False
    telegram_notify_ip_address_change: bool = True
    telegram_notify_hostname_change: bool = True
    telegram_notify_device_online: bool = True
    telegram_notify_device_offline: bool = True
    telegram_notify_device_archive_change: bool = True
    telegram_notify_mac_drift: bool = True
    telegram_notify_unknown_dhcp_server: bool = True
    webhook_notify_new_device: bool = True
    webhook_notify_network_changes: bool = False
    webhook_notify_ip_address_change: bool = True
    webhook_notify_hostname_change: bool = True
    webhook_notify_device_online: bool = True
    webhook_notify_device_offline: bool = True
    webhook_notify_device_archive_change: bool = True
    webhook_notify_mac_drift: bool = True
    webhook_notify_unknown_dhcp_server: bool = True
    smtp_notify_new_device: bool = True
    smtp_notify_network_changes: bool = False
    smtp_notify_ip_address_change: bool = True
    smtp_notify_hostname_change: bool = True
    smtp_notify_device_online: bool = True
    smtp_notify_device_offline: bool = True
    smtp_notify_device_archive_change: bool = True
    smtp_notify_mac_drift: bool = True
    smtp_notify_unknown_dhcp_server: bool = True
    notify_on_system_error: bool = False
    telegram_notify_system_error: bool = False
    webhook_notify_system_error: bool = False
    smtp_notify_system_error: bool = False
    notify_on_idoit_incomplete: bool = False
    telegram_notify_idoit_incomplete: bool = False
    webhook_notify_idoit_incomplete: bool = False
    smtp_notify_idoit_incomplete: bool = False


class WebhookSettings(BaseModel):
    webhook_url: str = ""
    webhook_enabled: bool = False


class ServerUrlSettings(BaseModel):
    server_url: str


class UiSettings(BaseModel):
    rest_api_enabled: Optional[bool] = None
    user_management_enabled: Optional[bool] = None
    ldap_enabled: Optional[bool] = None
    entra_enabled: Optional[bool] = None
    show_vsphere: Optional[bool] = None
    show_applications_nav: Optional[bool] = None
    show_patches_nav: Optional[bool] = None
    show_certificates_nav: Optional[bool] = None
    show_traffic_nav: Optional[bool] = None
    show_ai_analysis_nav: Optional[bool] = None
    show_device_type_estimates: Optional[bool] = None
    advanced_view_enabled: bool = False
    show_cmdb_integrations: bool = False
    show_services_nav: bool = False
    show_dhcp_monitor_nav: bool = False
    show_network_topology_nav: bool = False
    show_plugin_api: bool = False
    show_passive_discovery: bool = False
    show_mdns_discovery: bool = False
    show_ssdp_discovery: bool = False
    show_tls_checks: bool = False
    show_ping_history: bool = False
    show_os_inference: bool = False
    show_build_info: bool = False
    show_debug_tools: bool = False
    show_custom_dashboards: bool = False
    debug_log_level: str = "warning"


class PortScanSettings(BaseModel):
    port_scan_range: str  # e.g. "top:1000", "1-65535", "22,80,443", "1-1024,8080,8443"
    port_scan_background_enabled: bool = False
    port_scan_interval_minutes: int = 60


class SnmpPollSettings(BaseModel):
    snmp_poll_enabled: bool = False
    snmp_poll_interval_minutes: int = 60


class SinglePortScanRequest(BaseModel):
    port: int


class PortRangeScanRequest(BaseModel):
    port_range: str


class AllSettings(BaseModel):
    rest_api_enabled: bool = False
    user_management_enabled: bool = False
    ldap_enabled: bool = False
    entra_enabled: bool = False
    show_vsphere: bool = False
    show_applications_nav: bool = False
    show_patches_nav: bool = False
    show_certificates_nav: bool = False
    show_traffic_nav: bool = False
    show_ai_analysis_nav: bool = False
    show_device_type_estimates: bool = False
    dhcp_start: Optional[str] = "192.168.1.1"
    dhcp_end: Optional[str] = "192.168.1.254"
    dhcp_ranges: List[DhcpRange] = Field(default_factory=list)
    scan_start: Optional[str] = "192.168.1.1"
    scan_end: Optional[str] = "192.168.1.254"
    scan_additional_targets: Optional[str] = ""
    scan_interval_minutes: int = 5
    passive_discovery_background_enabled: bool = False
    passive_discovery_interval_minutes: int = 15
    passive_discovery_capture_seconds: int = 30
    ping_monitor_enabled: bool = False
    ping_monitor_interval_minutes: int = 5
    device_archive_after_days: int = 0
    device_delete_archived_after_days: int = 0
    port_scan_range: str = "top:1000"
    port_scan_background_enabled: bool = False
    port_scan_interval_minutes: int = 60
    snmp_poll_enabled: bool = False
    snmp_poll_interval_minutes: int = 60
    telegram_bot_token: Optional[str] = ""
    telegram_chat_id: Optional[str] = ""
    telegram_enabled: bool = False
    notify_telegram_update: bool = False
    network_interface: Optional[str] = ""
    notify_on_device_online: bool = True
    notify_on_device_offline: bool = True
    notify_on_new_device: bool = True
    notify_on_network_changes: bool = False
    notify_on_ip_address_change: bool = True
    notify_on_hostname_change: bool = True
    notify_on_device_archive_change: bool = True
    notify_on_mac_drift: bool = True
    notify_on_unknown_dhcp_server: bool = True
    telegram_notify_new_device: bool = True
    telegram_notify_network_changes: bool = False
    telegram_notify_ip_address_change: bool = True
    telegram_notify_hostname_change: bool = True
    telegram_notify_device_online: bool = True
    telegram_notify_device_offline: bool = True
    telegram_notify_device_archive_change: bool = True
    telegram_notify_mac_drift: bool = True
    telegram_notify_unknown_dhcp_server: bool = True
    webhook_notify_new_device: bool = True
    webhook_notify_network_changes: bool = False
    webhook_notify_ip_address_change: bool = True
    webhook_notify_hostname_change: bool = True
    webhook_notify_device_online: bool = True
    webhook_notify_device_offline: bool = True
    webhook_notify_device_archive_change: bool = True
    webhook_notify_mac_drift: bool = True
    webhook_notify_unknown_dhcp_server: bool = True
    smtp_notify_new_device: bool = True
    smtp_notify_network_changes: bool = False
    smtp_notify_ip_address_change: bool = True
    smtp_notify_hostname_change: bool = True
    smtp_notify_device_online: bool = True
    smtp_notify_device_offline: bool = True
    smtp_notify_device_archive_change: bool = True
    smtp_notify_mac_drift: bool = True
    smtp_notify_unknown_dhcp_server: bool = True
    notify_on_system_error: bool = False
    telegram_notify_system_error: bool = False
    webhook_notify_system_error: bool = False
    smtp_notify_system_error: bool = False
    notify_on_idoit_incomplete: bool = False
    telegram_notify_idoit_incomplete: bool = False
    webhook_notify_idoit_incomplete: bool = False
    smtp_notify_idoit_incomplete: bool = False
    server_url: Optional[str] = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_to_email: str = ""
    smtp_enabled: bool = False
    smtp_use_tls: bool = True
    webhook_url: str = ""
    webhook_url_configured: bool = False
    webhook_enabled: bool = False
    cmdb_id_prefix: str = "DEV"
    cmdb_id_digits: int = 4
    advanced_view_enabled: bool = False
    show_cmdb_integrations: bool = False
    show_services_nav: bool = False
    show_dhcp_monitor_nav: bool = False
    show_network_topology_nav: bool = False
    show_plugin_api: bool = False
    show_passive_discovery: bool = False
    show_mdns_discovery: bool = False
    show_ssdp_discovery: bool = False
    show_tls_checks: bool = False
    show_ping_history: bool = False
    show_os_inference: bool = False
    show_build_info: bool = False
    show_debug_tools: bool = False
    show_custom_dashboards: bool = False
    debug_log_level: str = "warning"
    app_version: str = ""
    build_code: str = ""
    build_commit: str = ""
    build_branch: str = ""
    build_created: str = ""
    https_enabled: bool = False
    https_configured: bool = False
    https_port: int = 7765
    https_redirect_http: bool = False


# ── Custom dashboards ────────────────────────────────────────────────────────

class DeviceFilterRule(BaseModel):
    """One safe, declarative predicate used by saved queries and dashboards."""
    field: str = Field(min_length=1, max_length=64)
    operator: str = Field(default="contains", min_length=1, max_length=32)
    value: Any = None


class SavedDeviceQueryCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    filters: List[DeviceFilterRule] = Field(default_factory=list, max_length=30)


class SavedDeviceQueryUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=2000)
    filters: List[DeviceFilterRule] | None = Field(default=None, max_length=30)


class SavedDeviceQueryResponse(SavedDeviceQueryCreate):
    id: int
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class CustomDashboardCreate(SavedDeviceQueryCreate):
    columns: List[str] = Field(default_factory=list, max_length=20)


class CustomDashboardUpdate(SavedDeviceQueryUpdate):
    columns: List[str] | None = Field(default=None, max_length=20)


class CustomDashboardResponse(CustomDashboardCreate):
    id: int
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class DashboardDeviceResponse(BaseModel):
    id: int
    name: str
    ip_address: str | None = None
    mac_address: str
    device_class: str
    vendor: str | None = None
    location: str | None = None
    responsible: str | None = None
    segment_id: int | None = None
    is_online: bool
    is_registered: bool
    is_archived: bool
    last_seen: datetime | None = None
    values: dict[str, Any] = Field(default_factory=dict)


class DashboardPreviewResponse(BaseModel):
    total: int
    online: int
    offline: int
    registered: int
    devices: List[DashboardDeviceResponse]
    columns: List[str] = Field(default_factory=list)


class SmtpSettings(BaseModel):
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_to_email: str = ""
    smtp_enabled: bool = False
    smtp_use_tls: bool = True


# ── Notifications ─────────────────────────────────────────────────────────────

class NotificationResponse(BaseModel):
    id: int
    device_id: Optional[int]
    device_path: Optional[str] = None
    device_url: Optional[str] = None
    event_type: str
    event_subtype: Optional[str] = None
    message: str
    is_read: bool
    telegram_sent: bool
    webhook_sent: bool = False
    smtp_sent: bool = False
    created_at: datetime

    class Config:
        from_attributes = True


class MessageResponse(BaseModel):
    message: str
    success: bool = True


# ── Segments ──────────────────────────────────────────────────────────────────

class SegmentCreate(BaseModel):
    name: str
    color: str = "#6366f1"
    ip_start: str
    ip_end: str
    description: Optional[str] = None
    agent_report_limit: Optional[int] = Field(default=None, ge=1, le=200)


class SegmentUpdate(BaseModel):
    name: Optional[str] = None
    color: Optional[str] = None
    ip_start: Optional[str] = None
    ip_end: Optional[str] = None
    description: Optional[str] = None
    agent_report_limit: Optional[int] = Field(default=None, ge=1, le=200)


class SegmentResponse(BaseModel):
    id: int
    name: str
    color: str
    ip_start: str
    ip_end: str
    description: Optional[str]
    agent_report_limit: Optional[int] = None
    created_at: datetime

    class Config:
        from_attributes = True


# ── Deep Scan ─────────────────────────────────────────────────────────────────

SCAN_PROFILES = [
    "hardware_only",
    "os_services",
    "linux_container_host",
    "windows_audit",
    "hypervisor_inventory",
    "full",
]

CREDENTIAL_TYPES = ["linux_ssh", "windows_winrm"]


class CredentialCreate(BaseModel):
    name: str
    credential_type: str          # linux_ssh / windows_winrm
    auth_method: str = "password"  # password / key
    username: str
    secret: str
    description: Optional[str] = None


class CredentialUpdate(BaseModel):
    name: Optional[str] = None
    credential_type: Optional[str] = None
    auth_method: Optional[str] = None  # password / key
    username: Optional[str] = None
    secret: Optional[str] = None  # only re-encrypted when provided and non-empty
    description: Optional[str] = None


class CredentialResponse(BaseModel):
    id: int
    name: str
    credential_type: str
    auth_method: str
    username: str
    description: Optional[str]
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True


class CredentialTestRequest(BaseModel):
    target_ip: str


class CredentialTestResponse(BaseModel):
    success: bool
    message: str
    latency_ms: Optional[float] = None


class DeepScanConfigUpdate(BaseModel):
    enabled: Optional[bool] = None
    credential_id: Optional[int] = None
    scan_profile: Optional[str] = None
    auto_scan_enabled: Optional[bool] = None
    interval_minutes: Optional[int] = None


class DeepScanConfigResponse(BaseModel):
    device_id: int
    enabled: bool
    credential_id: Optional[int]
    scan_profile: str
    auto_scan_enabled: bool
    interval_minutes: int
    last_scan_at: Optional[datetime]

    class Config:
        from_attributes = True


class DeepScanRunResponse(BaseModel):
    id: int
    device_id: int
    credential_id: Optional[int]
    profile: str
    status: str
    started_at: datetime
    finished_at: Optional[datetime]
    summary: Optional[Any] = None   # parsed from summary_json
    error_message: Optional[str]
    triggered_by: str

    class Config:
        from_attributes = True


class DeepScanFindingResponse(BaseModel):
    id: int
    device_id: int
    run_id: int
    finding_type: str
    key: str
    value: Optional[Any] = None    # parsed from value_json
    source: Optional[str]
    collection_source: Optional[str] = None
    observed_at: datetime

    class Config:
        from_attributes = True


class AgentEnrollmentTokenCreate(BaseModel):
    name: str
    expires_in_minutes: Optional[int] = None  # null is deliberately unlimited
    reusable: bool = False


class AgentEnrollmentTokenResponse(BaseModel):
    id: int
    name: str
    expires_at: Optional[datetime]
    reusable: bool
    usage_count: int
    revoked_at: Optional[datetime]
    created_at: datetime
    last_used_at: Optional[datetime]

    class Config:
        from_attributes = True


class AgentEnrollmentTokenCreated(AgentEnrollmentTokenResponse):
    token: str


class DeviceHostRelationshipResponse(BaseModel):
    id: int
    child_device_id: int
    host_device_id: int
    relationship_type: str
    match_source: Optional[str]
    vm_identifier: Optional[str]
    observed_at: datetime
    last_confirmed_at: datetime

    class Config:
        from_attributes = True


class ManualRelationshipCreate(BaseModel):
    host_device_id: int
    vm_identifier: Optional[str] = None


# ── Auto-scan rules ───────────────────────────────────────────────────────────

class AutoScanRuleCreate(BaseModel):
    name: str
    device_class: Optional[str] = None   # None = all device classes
    credential_id: int
    scan_profile: str = "os_services"
    interval_minutes: int = 720
    enabled: bool = True


class AutoScanRuleUpdate(BaseModel):
    name: Optional[str] = None
    device_class: Optional[str] = None
    credential_id: Optional[int] = None
    scan_profile: Optional[str] = None
    interval_minutes: Optional[int] = None
    enabled: Optional[bool] = None


class AutoScanRuleResponse(BaseModel):
    id: int
    name: str
    device_class: Optional[str]
    credential_id: int
    scan_profile: str
    interval_minutes: int
    enabled: bool
    created_at: datetime
    updated_at: datetime

    class Config:
        from_attributes = True
