from datetime import datetime
from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Index,
    false,
)
from sqlalchemy.dialects.mysql import MEDIUMTEXT
from sqlalchemy.orm import relationship
from .database import Base

# MariaDB/MySQL limit TEXT to 64 KB; a single agent finding may have 160 KB.
LongText = Text().with_variant(MEDIUMTEXT(), "mysql", "mariadb")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), nullable=False, unique=True)
    password_hash = Column(String(256), nullable=False)
    force_password_change = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)
    # Access control (#166). Existing single-user installations migrate to an
    # active local administrator.
    role = Column(String(16), nullable=False, default="admin", server_default="admin")
    is_active = Column(Boolean, nullable=False, default=True, server_default="1")
    auth_source = Column(String(16), nullable=False, default="local", server_default="local")
    external_id = Column(String(512), nullable=True, index=True)
    display_name = Column(String(255), nullable=True)
    email = Column(String(255), nullable=True)
    updated_at = Column(DateTime, nullable=True)
    deactivated_at = Column(DateTime, nullable=True)

    device_views = relationship("DeviceView", back_populates="user", cascade="all, delete-orphan")


class AuthAuditEvent(Base):
    """User lifecycle and authentication-configuration audit trail.

    details_json never contains secrets; secret changes are recorded as flags.
    """
    __tablename__ = "auth_audit_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    actor_user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_username = Column(String(64), nullable=True)
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(32), nullable=True)
    target = Column(String(255), nullable=True)
    details_json = Column(Text, nullable=True)
    ip_address = Column(String(64), nullable=True)


class RestApiToken(Base):
    __tablename__ = "rest_api_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(128), nullable=False)
    token_prefix = Column(String(32), nullable=False)
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    scopes_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, autoincrement=True)
    mac_address = Column(String(17), nullable=False, unique=True)
    ip_address = Column(String(45), nullable=True)
    hostname = Column(String(255), nullable=True)
    preferred_name = Column(String(255), nullable=True)
    preferred_name_mode = Column(String(16), default="automatic", nullable=False, server_default="automatic")

    # ── Identification ─────────────────────────────────────────────────────────
    label = Column(String(255), nullable=True)           # short display name
    device_class = Column(String(64), default="Unknown") # Server/VM/IoT/…
    vendor = Column(String(255), nullable=True)          # from OUI lookup
    vendor_override = Column(String(255), nullable=True) # operator-maintained manufacturer

    # ── Documentation fields ───────────────────────────────────────────────────
    purpose = Column(String(512), nullable=True)         # Zweck / Funktion
    description = Column(Text, nullable=True)            # ausführliche Beschreibung
    location = Column(String(255), nullable=True)        # physischer Standort
    responsible = Column(String(255), nullable=True)     # Verantwortlicher / Owner
    password_location = Column(String(512), nullable=True) # wo die Zugangsdaten liegen
    os_info = Column(String(255), nullable=True)         # Betriebssystem / Version
    kernel_version = Column(String(255), nullable=True)  # Linux kernel release (manual or Deep Scan)
    asset_tag = Column(String(128), nullable=True)       # Inventarnummer / Asset-Tag
    notes = Column(Text, nullable=True)                  # freie Notizen

    # ── Discovery state ────────────────────────────────────────────────────────
    is_registered = Column(Boolean, default=False)
    cmdb_id = Column(String(64), nullable=True, unique=True, index=True)
    idoit_sync_enabled = Column(Boolean, default=False, nullable=False, server_default="0")
    ignored = Column(Boolean, default=False, nullable=False, server_default=false())
    notifications_muted = Column(Boolean, default=False, nullable=False, server_default=false())
    maintenance_until = Column(DateTime, nullable=True)
    maintenance_note = Column(Text, nullable=True)
    is_archived = Column(Boolean, default=False, nullable=False, server_default=false())
    archived_at = Column(DateTime, nullable=True)
    is_online = Column(Boolean, default=False)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)

    segment_id = Column(Integer, ForeignKey("segments.id", ondelete="SET NULL"), nullable=True)

    port_scans = relationship("PortScan", back_populates="device", cascade="all, delete-orphan")
    ping_samples = relationship("DevicePingSample", back_populates="device", cascade="all, delete-orphan",
                                order_by="DevicePingSample.checked_at.desc()")
    notifications = relationship("Notification", back_populates="device")
    services = relationship("Service", back_populates="device", cascade="all, delete-orphan",
                            order_by="Service.sort_order")
    segment = relationship("Segment", back_populates="devices", foreign_keys=[segment_id])
    device_views = relationship("DeviceView", back_populates="device", cascade="all, delete-orphan")
    ip_history = relationship("DeviceIpHistory", back_populates="device", cascade="all, delete-orphan", order_by="DeviceIpHistory.last_seen.desc()")
    deep_scan_config = relationship("DeviceDeepScanConfig", back_populates="device",
                                    uselist=False, cascade="all, delete-orphan")
    deep_scan_runs = relationship("DeepScanRun", back_populates="device", cascade="all, delete-orphan")
    deep_scan_findings = relationship("DeepScanFinding", back_populates="device",
                                      cascade="all, delete-orphan")
    inventory_agent = relationship("WindowsAgent", back_populates="device", uselist=False,
                                   cascade="all, delete-orphan")
    idoit_sync = relationship("IdoitDeviceSync", back_populates="device", uselist=False,
                              cascade="all, delete-orphan")
    idoit_sync_logs = relationship("IdoitSyncLog", back_populates="device", passive_deletes=True)
    cmdb_sync_logs = relationship("CmdbSyncLog", back_populates="device", passive_deletes=True)
    snmp_switch = relationship("SnmpSwitch", back_populates="device", uselist=False)
    change_events = relationship("DeviceChangeEvent", back_populates="device", cascade="all, delete-orphan")
    host_relationships = relationship(
        "DeviceHostRelationship",
        foreign_keys="DeviceHostRelationship.host_device_id",
        back_populates="host_device",
        cascade="all, delete",
        passive_deletes=True,
    )
    child_relationships = relationship(
        "DeviceHostRelationship",
        foreign_keys="DeviceHostRelationship.child_device_id",
        back_populates="child_device",
        cascade="all, delete",
        passive_deletes=True,
    )
    dns_names = relationship(
        "DeviceDnsName",
        back_populates="device",
        cascade="all, delete-orphan",
        order_by="DeviceDnsName.name",
    )
    manual_connect_entries = relationship(
        "ManualConnectEntry",
        back_populates="device",
        cascade="all, delete-orphan",
        order_by="ManualConnectEntry.sort_order, ManualConnectEntry.id",
    )

    @property
    def effective_vendor(self):
        return self.vendor_override or self.vendor


class ManualConnectEntry(Base):
    """Operator-maintained connection link kept separate from scan results."""
    __tablename__ = "manual_connect_entries"
    __table_args__ = (
        Index("ix_manual_connect_entries_device", "device_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    label = Column(String(128), nullable=False)
    url = Column(String(2048), nullable=False)
    protocol = Column(String(16), nullable=False, default="https")
    sort_order = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)

    device = relationship("Device", back_populates="manual_connect_entries")


class DeviceDnsName(Base):
    """A DNS or discovery name observed for a device."""
    __tablename__ = "device_dns_names"
    __table_args__ = (
        UniqueConstraint("device_id", "name", "record_type", "source", "address", name="uq_device_dns_name_source_address"),
        Index("ix_device_dns_names_name", "name"),
        Index("ix_device_dns_names_device", "device_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    name = Column(String(255), nullable=False)
    record_type = Column(String(16), nullable=False, default="HOSTNAME")
    source = Column(String(64), nullable=False, default="scanner")
    canonical_name = Column(String(255), nullable=True)
    address = Column(String(45), nullable=True)
    status = Column(String(16), nullable=False, default="active")
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)

    device = relationship("Device", back_populates="dns_names")


class Service(Base):
    """A service or application running on a device (e.g. Guacamole, N8N, Grafana)."""
    __tablename__ = "services"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)

    # ── Identity ───────────────────────────────────────────────────────────────
    name = Column(String(255), nullable=False)           # display name
    service_type = Column(String(64), default="web")     # web/api/ssh/db/monitoring/other
    icon_key = Column(String(64), nullable=True)         # icon identifier for frontend
    icon_url = Column(String(2048), nullable=True)        # optional custom icon URL
    service_group_id = Column(Integer, ForeignKey("service_groups.id", ondelete="SET NULL"), nullable=True)

    # ── Connection ─────────────────────────────────────────────────────────────
    url = Column(String(2048), nullable=True)            # full URL or base URL
    port = Column(Integer, nullable=True)                # port override
    protocol = Column(String(16), default="https")       # http/https/ssh/tcp

    # ── Documentation ──────────────────────────────────────────────────────────
    description = Column(Text, nullable=True)
    version = Column(String(64), nullable=True)
    username_hint = Column(String(255), nullable=True)   # login username hint
    password_location = Column(String(512), nullable=True)
    notes = Column(Text, nullable=True)
    tls_checked_at = Column(DateTime, nullable=True)
    tls_status = Column(String(32), nullable=True)
    tls_expires_at = Column(DateTime, nullable=True)
    tls_issuer = Column(Text, nullable=True)
    tls_subject = Column(Text, nullable=True)
    tls_sans = Column(Text, nullable=True)
    tls_self_signed = Column(Boolean, nullable=True)
    tls_error = Column(Text, nullable=True)
    # Parsed certificate plus negotiated protocol and cipher of the last check.
    tls_details_json = Column(Text, nullable=True)

    # ── Meta ───────────────────────────────────────────────────────────────────
    sort_order = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    device = relationship("Device", back_populates="services")
    service_group = relationship("ServiceGroup", back_populates="services")


class ServiceGroup(Base):
    __tablename__ = "service_groups"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, unique=True)
    color = Column(String(16), default="#6366f1")
    sort_order = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)

    services = relationship("Service", back_populates="service_group")


class DeviceIpHistory(Base):
    __tablename__ = "device_ip_history"
    __table_args__ = (
        UniqueConstraint("device_id", "ip_address", name="uq_device_ip_history_device_ip"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    ip_address = Column(String(45), nullable=False)
    first_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen = Column(DateTime, default=datetime.utcnow, nullable=False)
    seen_count = Column(Integer, default=1, nullable=False)

    device = relationship("Device", back_populates="ip_history")


class PortScan(Base):
    __tablename__ = "port_scans"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    scanned_at = Column(DateTime, default=datetime.utcnow)
    open_ports = Column(Text, default="[]")
    ssh_available = Column(Boolean, default=False)
    rdp_available = Column(Boolean, default=False)
    http_available = Column(Boolean, default=False)
    https_available = Column(Boolean, default=False)

    device = relationship("Device", back_populates="port_scans")


class DevicePingSample(Base):
    """Lightweight reachability history captured during discovery/status checks."""
    __tablename__ = "device_ping_samples"
    __table_args__ = (
        Index("ix_device_ping_samples_device_time", "device_id", "checked_at"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    checked_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    success = Column(Boolean, default=False, nullable=False)
    latency_ms = Column(Float, nullable=True)
    source = Column(String(32), default="scan", nullable=False)

    device = relationship("Device", back_populates="ping_samples")


class ScanRun(Base):
    __tablename__ = "scan_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)
    scan_type = Column(String(32), default="arp")
    devices_found = Column(Integer, default=0)
    devices_new = Column(Integer, default=0)
    devices_offline = Column(Integer, default=0)
    status = Column(String(16), default="running")
    error_message = Column(Text, nullable=True)


class ScanNode(Base):
    """Remote scanner that reports local VLAN/site discoveries to Central."""
    __tablename__ = "scan_nodes"
    __table_args__ = (
        Index("ix_scan_nodes_token_hash", "token_hash"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, unique=True)
    site = Column(String(128), nullable=True)
    segment_label = Column(String(128), nullable=True)
    token_hash = Column(String(64), nullable=False, unique=True)
    enabled = Column(Boolean, default=True, nullable=False, server_default="1")
    status = Column(String(32), default="pending", nullable=False)
    last_seen = Column(DateTime, nullable=True)
    last_ip = Column(String(45), nullable=True)
    version = Column(String(64), nullable=True)
    last_error = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class SnmpProfile(Base):
    """SNMP access profile for lightweight switch polling."""
    __tablename__ = "snmp_profiles"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, unique=True)
    version = Column(String(8), default="2c", nullable=False)
    community = Column(String(255), nullable=False)
    username = Column(String(255), nullable=True)
    security_level = Column(String(32), nullable=True)
    auth_protocol = Column(String(32), nullable=True)
    auth_password = Column(String(255), nullable=True)
    privacy_protocol = Column(String(32), nullable=True)
    privacy_password = Column(String(255), nullable=True)
    port = Column(Integer, default=161, nullable=False)
    enabled = Column(Boolean, default=True, nullable=False, server_default="1")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    switches = relationship("SnmpSwitch", back_populates="profile")


class SnmpSwitch(Base):
    """Switch or network device polled through SNMP."""
    __tablename__ = "snmp_switches"
    __table_args__ = (
        Index("ix_snmp_switches_device_id_unique", "device_id", unique=True),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    profile_id = Column(Integer, ForeignKey("snmp_profiles.id", ondelete="SET NULL"), nullable=True)
    name = Column(String(128), nullable=False)
    host = Column(String(255), nullable=False, unique=True)
    enabled = Column(Boolean, default=True, nullable=False, server_default="1")
    sys_name = Column(String(255), nullable=True)
    sys_descr = Column(Text, nullable=True)
    sys_object_id = Column(String(255), nullable=True)
    last_poll_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    last_diagnostics = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    device = relationship("Device", back_populates="snmp_switch")
    profile = relationship("SnmpProfile", back_populates="switches")
    interfaces = relationship("SnmpInterface", back_populates="switch", cascade="all, delete-orphan")
    mac_entries = relationship("SnmpMacTableEntry", back_populates="switch", cascade="all, delete-orphan")
    custom_results = relationship("SnmpCustomResult", back_populates="switch", cascade="all, delete-orphan")


class SnmpInterface(Base):
    __tablename__ = "snmp_interfaces"
    __table_args__ = (
        UniqueConstraint("switch_id", "if_index", name="uq_snmp_interfaces_switch_index"),
        Index("ix_snmp_interfaces_switch_index", "switch_id", "if_index"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    switch_id = Column(Integer, ForeignKey("snmp_switches.id", ondelete="CASCADE"), nullable=False)
    if_index = Column(Integer, nullable=False)
    name = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    alias = Column(String(255), nullable=True)
    if_type = Column(Integer, nullable=True)
    admin_status = Column(String(32), nullable=True)
    oper_status = Column(String(32), nullable=True)
    speed_bps = Column(Integer, nullable=True)
    phys_address = Column(String(64), nullable=True)
    in_unicast_packets = Column(Integer, nullable=True)
    in_non_unicast_packets = Column(Integer, nullable=True)
    out_unicast_packets = Column(Integer, nullable=True)
    out_non_unicast_packets = Column(Integer, nullable=True)
    in_discards = Column(Integer, nullable=True)
    out_discards = Column(Integer, nullable=True)
    in_errors = Column(Integer, nullable=True)
    out_errors = Column(Integer, nullable=True)
    unknown_protocols = Column(Integer, nullable=True)
    crc_errors = Column(Integer, nullable=True)
    collision_errors = Column(Integer, nullable=True)
    fragment_errors = Column(Integer, nullable=True)
    in_packets_per_second = Column(Float, nullable=True)
    out_packets_per_second = Column(Float, nullable=True)
    errors_per_minute = Column(Float, nullable=True)
    discards_per_minute = Column(Float, nullable=True)
    layer1_errors_per_minute = Column(Float, nullable=True)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    switch = relationship("SnmpSwitch", back_populates="interfaces")


class SnmpMacTableEntry(Base):
    __tablename__ = "snmp_mac_table"
    __table_args__ = (
        UniqueConstraint("switch_id", "mac_address", "vlan", name="uq_snmp_mac_switch_mac_vlan"),
        Index("ix_snmp_mac_table_mac", "mac_address"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    switch_id = Column(Integer, ForeignKey("snmp_switches.id", ondelete="CASCADE"), nullable=False)
    mac_address = Column(String(17), nullable=False)
    if_index = Column(Integer, nullable=True)
    vlan = Column(String(64), nullable=True)
    learned_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_seen_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    switch = relationship("SnmpSwitch", back_populates="mac_entries")


class SnmpCustomQuery(Base):
    """User-defined SNMP OID or table poll scoped by device class/tag."""
    __tablename__ = "snmp_custom_queries"
    __table_args__ = (
        Index("ix_snmp_custom_queries_target_tag", "target_tag"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, unique=True)
    target_tag = Column(String(64), nullable=True)
    oid = Column(String(255), nullable=False)
    query_type = Column(String(16), default="scalar", nullable=False)
    value_type = Column(String(32), default="text", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False, server_default="1")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    results = relationship("SnmpCustomResult", back_populates="query", cascade="all, delete-orphan")


class SnmpCustomResult(Base):
    """Latest value returned by a custom SNMP query for one target."""
    __tablename__ = "snmp_custom_results"
    __table_args__ = (
        UniqueConstraint("query_id", "switch_id", "oid_suffix", name="uq_snmp_custom_result_query_switch_suffix"),
        Index("ix_snmp_custom_results_switch", "switch_id"),
        Index("ix_snmp_custom_results_device", "device_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    query_id = Column(Integer, ForeignKey("snmp_custom_queries.id", ondelete="CASCADE"), nullable=False)
    switch_id = Column(Integer, ForeignKey("snmp_switches.id", ondelete="CASCADE"), nullable=False)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    oid = Column(String(255), nullable=False)
    oid_suffix = Column(String(255), nullable=False, default="")
    value = Column(Text, nullable=True)
    numeric_value = Column(Float, nullable=True)
    status = Column(String(16), default="ok", nullable=False)
    error = Column(Text, nullable=True)
    polled_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    query = relationship("SnmpCustomQuery", back_populates="results")
    switch = relationship("SnmpSwitch", back_populates="custom_results")
    device = relationship("Device")


class Setting(Base):
    __tablename__ = "settings"

    key = Column(String(128), primary_key=True)
    value = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    event_type = Column(String(32), nullable=False)
    event_subtype = Column(String(64), nullable=True)
    message = Column(Text, nullable=False)
    is_read = Column(Boolean, default=False)
    telegram_sent = Column(Boolean, default=False)
    webhook_sent = Column(Boolean, nullable=False, default=False, server_default=false())
    smtp_sent = Column(Boolean, nullable=False, default=False, server_default=false())
    created_at = Column(DateTime, default=datetime.utcnow)

    device = relationship("Device", back_populates="notifications")


class IdoitDeviceSync(Base):
    """Per-device i-doit one-way sync state."""
    __tablename__ = "idoit_device_sync"

    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    status = Column(String(32), default="never_synced", nullable=False)
    idoit_object_id = Column(String(64), nullable=True)
    idoit_sysid = Column(String(128), nullable=True)
    last_sync_at = Column(DateTime, nullable=True)
    last_success_at = Column(DateTime, nullable=True)
    last_validation_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    last_mode = Column(String(16), nullable=True)
    payload_hash = Column(String(64), nullable=True)
    # JSON {"object_id", "cursor": [installed_at, entry_id]} of the newest patch
    # history entry written to this object's i-doit logbook.
    patch_logbook_state = Column(Text, nullable=True)
    vmware_os_assignment = Column(Text, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    device = relationship("Device", back_populates="idoit_sync")


class IdoitApplicationCatalog(Base):
    """Last observed, target-scoped catalog match for an installed product title."""
    __tablename__ = "idoit_application_catalog"

    name_key = Column(String(64), primary_key=True)
    name = Column(String(255), nullable=False)
    source_fingerprint = Column(String(64), nullable=False)
    status = Column(String(16), nullable=False, default="unknown")
    object_id = Column(String(64), nullable=True)
    checked_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class IdoitApplicationAssignment(Base):
    """An individual application/version outcome, never the device-wide result."""
    __tablename__ = "idoit_application_assignments"

    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    application_key = Column(String(64), primary_key=True)
    version_key = Column(String(64), primary_key=True)
    source_fingerprint = Column(String(64), nullable=False)
    device_object_id = Column(String(64), nullable=False)
    application_object_id = Column(String(64), nullable=True)
    status = Column(String(16), nullable=False, default="unknown")
    checked_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class IdoitSyncLog(Base):
    """Audit log for i-doit dry-runs and sync attempts."""
    __tablename__ = "idoit_sync_logs"
    __table_args__ = (Index("ix_idoit_sync_logs_device_id", "device_id"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    mode = Column(String(16), nullable=False)  # dry_run/manual/bulk/auto/test
    result = Column(String(16), nullable=False)  # success/failure/skipped
    idoit_object_id = Column(String(64), nullable=True)
    message = Column(Text, nullable=True)
    details_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    device = relationship("Device", back_populates="idoit_sync_logs")


class CmdbSyncLog(Base):
    """Audit log for generic CMDB REST dry-runs, pushes and import previews."""
    __tablename__ = "cmdb_sync_logs"
    __table_args__ = (Index("ix_cmdb_sync_logs_device_id", "device_id"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    mode = Column(String(16), nullable=False)  # dry_run/push/import/test
    result = Column(String(16), nullable=False)  # success/failure/skipped
    message = Column(Text, nullable=True)
    details_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    device = relationship("Device", back_populates="cmdb_sync_logs")


class DeviceChangeEvent(Base):
    """Structured per-device change timeline entries."""
    __tablename__ = "device_change_events"
    __table_args__ = (Index("ix_device_change_events_device_time", "device_id", "created_at"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    event_type = Column(String(64), nullable=False)
    field_name = Column(String(128), nullable=True)
    old_value = Column(Text, nullable=True)
    new_value = Column(Text, nullable=True)
    source = Column(String(64), nullable=False, default="system")
    message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    device = relationship("Device", back_populates="change_events")


class DeviceIgnoreRule(Base):
    """Discovery/notification ignore rule for noisy lab devices or ranges."""
    __tablename__ = "device_ignore_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    rule_type = Column(String(32), nullable=False)  # mac/ip/hostname/segment/device_class
    pattern = Column(String(255), nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    mute_notifications = Column(Boolean, default=True, nullable=False, server_default=false())
    ignore_discovery = Column(Boolean, default=False, nullable=False, server_default=false())
    note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class DhcpObservation(Base):
    """Observed DHCP server response and option snapshot."""
    __tablename__ = "dhcp_observations"
    __table_args__ = (
        Index("ix_dhcp_observations_observed_at", "observed_at"),
        Index("ix_dhcp_observations_server_ip", "server_ip"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    message_type = Column(String(32), nullable=True)
    server_ip = Column(String(45), nullable=True)
    server_mac = Column(String(17), nullable=True)
    client_mac = Column(String(17), nullable=True)
    client_hostname = Column(String(255), nullable=True)
    offered_ip = Column(String(45), nullable=True)
    requested_ip = Column(String(45), nullable=True)
    lease_time = Column(Integer, nullable=True)
    options_json = Column(Text, nullable=False, default="{}")
    observed_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class DhcpAuthorizedServer(Base):
    """Allowed DHCP server identity for rogue-server checks."""
    __tablename__ = "dhcp_authorized_servers"
    __table_args__ = (
        Index("ix_dhcp_authorized_servers_ip", "server_ip"),
        Index("ix_dhcp_authorized_servers_mac", "server_mac"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    server_ip = Column(String(45), nullable=True)
    server_mac = Column(String(17), nullable=True)
    enabled = Column(Boolean, default=True, nullable=False, server_default="1")
    note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class PassiveDiscoveryObservation(Base):
    """Observed optional multicast/service-discovery packet metadata."""
    __tablename__ = "passive_discovery_observations"
    __table_args__ = (
        Index("ix_passive_discovery_protocol_time", "protocol", "observed_at"),
        Index("ix_passive_discovery_source_ip", "source_ip"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    protocol = Column(String(32), nullable=False)
    source_ip = Column(String(45), nullable=True)
    source_mac = Column(String(17), nullable=True)
    destination_ip = Column(String(45), nullable=True)
    service_name = Column(String(255), nullable=True)
    service_type = Column(String(128), nullable=True)
    summary = Column(Text, nullable=True)
    metadata_json = Column(Text, nullable=False, default="{}")
    observed_at = Column(DateTime, default=datetime.utcnow, nullable=False)


class TokenBlacklist(Base):
    __tablename__ = "token_blacklist"

    id = Column(Integer, primary_key=True, autoincrement=True)
    jti = Column(String(64), unique=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)


class DeviceView(Base):
    __tablename__ = "device_views"
    __table_args__ = (
        UniqueConstraint("user_id", "device_id", name="uq_device_views_user_device"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    viewed_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    user = relationship("User", back_populates="device_views")
    device = relationship("Device", back_populates="device_views")


class SavedDeviceQuery(Base):
    """A reusable, operator-defined filter over the device inventory."""
    __tablename__ = "saved_device_queries"
    __table_args__ = (Index("ix_saved_device_queries_name", "name"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    filters_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class CustomDashboard(Base):
    """A saved dashboard backed by a device-filter query."""
    __tablename__ = "custom_dashboards"
    __table_args__ = (Index("ix_custom_dashboards_name", "name"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False, unique=True)
    description = Column(Text, nullable=True)
    filters_json = Column(Text, nullable=False, default="[]")
    columns_json = Column(Text, nullable=False, default="[]")
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)


class Segment(Base):
    __tablename__ = "segments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    color = Column(String(16), default="#6366f1")
    ip_start = Column(String(45), nullable=False)
    ip_end = Column(String(45), nullable=False)
    description = Column(Text, nullable=True)
    # Simultaneous agent reports from this location; null uses the general limit.
    agent_report_limit = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    devices = relationship("Device", back_populates="segment", foreign_keys="Device.segment_id")


# ── Deep Scan ─────────────────────────────────────────────────────────────────

class Credential(Base):
    """Encrypted credential for SSH or WinRM deep scan access."""
    __tablename__ = "credentials"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    credential_type = Column(String(32), nullable=False)   # linux_ssh / windows_winrm
    auth_method = Column(String(16), default="password", nullable=False)  # password / key
    username = Column(String(128), nullable=False)
    encrypted_secret = Column(Text, nullable=False)         # Fernet token, never plaintext
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    deep_scan_configs = relationship("DeviceDeepScanConfig", back_populates="credential")
    deep_scan_runs = relationship("DeepScanRun", back_populates="credential")
    auto_scan_rules = relationship("AutoScanRule", back_populates="credential", cascade="all, delete-orphan")


class DeviceDeepScanConfig(Base):
    """Per-device deep scan configuration (one row per device)."""
    __tablename__ = "device_deep_scan_config"

    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    enabled = Column(Boolean, default=False, nullable=False)
    credential_id = Column(Integer, ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True)
    scan_profile = Column(String(64), default="os_services", nullable=False)
    auto_scan_enabled = Column(Boolean, default=False, nullable=False)
    interval_minutes = Column(Integer, default=60, nullable=False)
    last_scan_at = Column(DateTime, nullable=True)

    device = relationship("Device", back_populates="deep_scan_config")
    credential = relationship("Credential", back_populates="deep_scan_configs")


class DeepScanRun(Base):
    """Audit trail of every deep scan execution."""
    __tablename__ = "deep_scan_runs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    credential_id = Column(Integer, ForeignKey("credentials.id", ondelete="SET NULL"), nullable=True)
    profile = Column(String(64), nullable=False)
    status = Column(String(16), default="running", nullable=False)  # running/done/error/skipped
    started_at = Column(DateTime, default=datetime.utcnow)
    finished_at = Column(DateTime, nullable=True)
    summary_json = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    triggered_by = Column(String(16), default="manual", nullable=False)  # manual/scheduled

    device = relationship("Device", back_populates="deep_scan_runs")
    credential = relationship("Credential", back_populates="deep_scan_runs")
    findings = relationship("DeepScanFinding", back_populates="run", cascade="all, delete-orphan")


class DeepScanFinding(Base):
    """Single structured finding from a deep scan run."""
    __tablename__ = "deep_scan_findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    run_id = Column(Integer, ForeignKey("deep_scan_runs.id", ondelete="CASCADE"), nullable=False)
    finding_type = Column(String(32), nullable=False)  # hardware/os/service/container/hypervisor/vm_guest/audit
    key = Column(String(256), nullable=False)
    value_json = Column(LongText, nullable=True)
    source = Column(String(64), nullable=True)          # e.g. "lscpu", "virsh list"
    observed_at = Column(DateTime, default=datetime.utcnow)

    device = relationship("Device", back_populates="deep_scan_findings")
    run = relationship("DeepScanRun", back_populates="findings")


class AgentEnrollmentToken(Base):
    """Revocable installation token for outbound Windows and Linux inventory agents."""
    __tablename__ = "agent_enrollment_tokens"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    token_hash = Column(String(64), nullable=False, unique=True)
    expires_at = Column(DateTime, nullable=True)  # null intentionally means no expiry
    reusable = Column(Boolean, default=False, nullable=False, server_default=false())
    usage_count = Column(Integer, default=0, nullable=False, server_default="0")
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_used_at = Column(DateTime, nullable=True)

    agents = relationship("WindowsAgent", back_populates="enrollment_token")


class WindowsAgent(Base):
    """One outbound-only Windows agent identity bound to a LanLens device."""
    __tablename__ = "windows_agents"
    __table_args__ = (
        UniqueConstraint("agent_id", name="uq_windows_agents_agent_id"),
        Index("ix_windows_agents_device", "device_id"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_id = Column(String(64), nullable=False, unique=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, unique=True)
    enrollment_token_id = Column(Integer, ForeignKey("agent_enrollment_tokens.id", ondelete="SET NULL"), nullable=True)
    secret_hash = Column(String(64), nullable=False)
    platform = Column(String(16), nullable=True)  # legacy identities bind on their next valid report
    desired_report_interval_minutes = Column(Integer, default=60, nullable=False, server_default="60")
    # interval: every N minutes; weekly: selected local weekdays at a local time.
    desired_schedule_mode = Column(String(16), default="interval", nullable=False, server_default="interval")
    desired_schedule_days = Column(String(32), nullable=True)
    desired_schedule_time = Column(String(5), nullable=True)
    # Last schedule reported by the endpoint. Null means a legacy agent has not
    # advertised local control yet; desired_* remains the central schedule.
    schedule_owner = Column(String(16), nullable=True)
    effective_report_interval_minutes = Column(Integer, nullable=True)
    effective_schedule_mode = Column(String(16), nullable=True)
    effective_schedule_days = Column(String(32), nullable=True)
    effective_schedule_time = Column(String(5), nullable=True)
    schedule_timezone = Column(String(128), nullable=True)
    agent_version = Column(String(64), nullable=True)
    agent_build = Column(String(128), nullable=True)
    agent_release_id = Column(String(64), nullable=True)
    update_capable = Column(Boolean, default=False, nullable=False, server_default=false())
    update_request_id = Column(String(32), nullable=True)
    update_release_id = Column(String(64), nullable=True)
    update_version = Column(String(64), nullable=True)
    update_build = Column(String(128), nullable=True)
    update_status = Column(String(16), nullable=True)
    update_error_code = Column(String(32), nullable=True)
    update_requested_at = Column(DateTime, nullable=True)
    update_updated_at = Column(DateTime, nullable=True)
    update_offered_at = Column(DateTime, nullable=True)  # gradual rollout: handed to the endpoint
    # Staggered reporting (#196)
    slot_capable = Column(Boolean, default=False, nullable=False, server_default=false())
    last_report_seconds = Column(Integer, nullable=True)
    last_slot_result = Column(String(16), nullable=True)  # succeeded/failed/cancelled/expired
    last_slot_result_at = Column(DateTime, nullable=True)
    last_sequence = Column(Integer, default=0, nullable=False)
    last_seen_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    device = relationship("Device", back_populates="inventory_agent")
    enrollment_token = relationship("AgentEnrollmentToken", back_populates="agents")


class AgentReportSlot(Base):
    """One waiting or running report per agent (#196)."""
    __tablename__ = "agent_report_slots"
    __table_args__ = (Index("ix_agent_report_slots_state", "state", "segment_id"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    agent_row_id = Column(Integer, ForeignKey("windows_agents.id", ondelete="CASCADE"), nullable=False, unique=True)
    state = Column(String(16), nullable=False)  # waiting/running
    reason = Column(String(16), nullable=True)
    priority = Column(Integer, nullable=False, default=0, server_default="0")
    segment_id = Column(Integer, nullable=True)  # location when requested; intentionally no foreign key
    requested_at = Column(DateTime, nullable=False)
    next_poll_at = Column(DateTime, nullable=True)
    lease_id = Column(String(32), nullable=True)
    granted_at = Column(DateTime, nullable=True)
    lease_expires_at = Column(DateTime, nullable=True)


class AutoScanRule(Base):
    """Global rule: auto-scan all devices of a given class with a specific credential/profile."""
    __tablename__ = "auto_scan_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(128), nullable=False)
    device_class = Column(String(64), nullable=True)        # None = all classes
    credential_id = Column(Integer, ForeignKey("credentials.id", ondelete="CASCADE"), nullable=False)
    scan_profile = Column(String(64), default="os_services", nullable=False)
    interval_minutes = Column(Integer, default=720, nullable=False)  # default 12 h
    enabled = Column(Boolean, default=True, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    credential = relationship("Credential", back_populates="auto_scan_rules")


class DeviceHostRelationship(Base):
    """VM-to-host relationship discovered via hypervisor scan."""
    __tablename__ = "device_host_relationships"

    id = Column(Integer, primary_key=True, autoincrement=True)
    child_device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    host_device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    relationship_type = Column(String(32), default="vm_on_host", nullable=False)
    match_source = Column(String(16), nullable=True)    # mac / ip / hypervisor_id
    vm_identifier = Column(String(256), nullable=True)  # VM name or UUID from hypervisor
    observed_at = Column(DateTime, default=datetime.utcnow)
    last_confirmed_at = Column(DateTime, default=datetime.utcnow)

    child_device = relationship("Device", foreign_keys=[child_device_id], back_populates="child_relationships")
    host_device = relationship("Device", foreign_keys=[host_device_id], back_populates="host_relationships")


class VsphereConnection(Base):
    """Single optional vCenter integration, separate from exported settings."""
    __tablename__ = "vsphere_connections"

    id = Column(Integer, primary_key=True)
    enabled = Column(Boolean, nullable=False, default=False)
    endpoint = Column(String(512), nullable=False, default="")
    username = Column(String(255), nullable=False, default="")
    encrypted_secret = Column(Text, nullable=False, default="")
    revision = Column(Integer, nullable=False, default=0)
    verify_tls = Column(Boolean, nullable=False, default=True, server_default="1")
    writeback_sysid = Column(Boolean, nullable=False, default=False, server_default="0")
    sysid_field_key = Column(Integer, nullable=True)
    read_sysid = Column(Boolean, nullable=False, default=False, server_default="0")
    custom_attribute_read_method = Column(String(16), nullable=False, default="vi_json", server_default="vi_json")
    attribute_mappings_json = Column(Text, nullable=True)
    device_field_mappings_json = Column(Text, nullable=True)
    visible_fields_json = Column(Text, nullable=True)
    auto_scan_enabled = Column(Boolean, nullable=False, default=False, server_default="0")
    scan_interval_minutes = Column(Integer, nullable=False, default=60, server_default="60")
    scan_schedule_mode = Column(String(16), nullable=False, default="interval", server_default="interval")
    scan_schedule_days = Column(String(32), nullable=True)
    scan_schedule_time = Column(String(5), nullable=True)
    scan_schedule_anchor_at = Column(DateTime, nullable=True)
    last_scan_attempt_at = Column(DateTime, nullable=True)
    last_discovery_at = Column(DateTime, nullable=True)


class VsphereInventoryObject(Base):
    """Last observed vCenter inventory; never represents a synthetic device."""
    __tablename__ = "vsphere_inventory_objects"
    __table_args__ = (UniqueConstraint("connection_id", "kind", "external_id"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    connection_id = Column(Integer, ForeignKey("vsphere_connections.id", ondelete="CASCADE"), nullable=False)
    kind = Column(String(16), nullable=False)
    external_id = Column(String(128), nullable=False)
    instance_uuid = Column(String(64), nullable=True)
    name = Column(String(255), nullable=False)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    metadata_json = Column(Text, nullable=False, default="{}")
    match_status = Column(String(32), nullable=False)
    observed_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class VsphereDebugLog(Base):
    """Bounded, credential-free VMware operation diagnostics."""
    __tablename__ = "vsphere_debug_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    mode = Column(String(32), nullable=False)
    level = Column(String(16), nullable=False)
    message = Column(String(512), nullable=False)
    details_json = Column(Text, nullable=False, default="{}")


class TlsEndpoint(Base):
    """Last TLS handshake with an open port of a device (#191)."""
    __tablename__ = "tls_endpoints"
    __table_args__ = (UniqueConstraint("device_id", "port", name="uq_tls_endpoint_device_port"),)

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    port = Column(Integer, nullable=False)
    status = Column(String(16), nullable=False)  # ok/unavailable
    protocol = Column(String(16), nullable=True)
    cipher = Column(String(128), nullable=True)
    details_json = Column(Text, nullable=True)
    error = Column(String(500), nullable=True)
    checked_at = Column(DateTime, nullable=False, default=datetime.utcnow)
    last_success_at = Column(DateTime, nullable=True)


class DeviceTypeInference(Base):
    """Latest estimate of a device type; never the documented class (#131)."""
    __tablename__ = "device_type_inferences"

    device_id = Column(Integer, ForeignKey("devices.id", ondelete="CASCADE"), primary_key=True)
    predicted_class = Column(String(64), nullable=False)
    confidence = Column(Float, nullable=False)
    distribution_json = Column(Text, nullable=False)
    evidence_json = Column(Text, nullable=False)
    provider = Column(String(32), nullable=False)
    model_version = Column(String(64), nullable=False)
    # pending, unknown, accepted, rejected or applied (automatically)
    review_status = Column(String(16), nullable=False, default="pending", index=True)
    reviewed_by = Column(String(64), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    evaluated_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class DeviceTypeReview(Base):
    """Audit trail of decisions on estimates; accepted ones are local examples."""
    __tablename__ = "device_type_reviews"

    id = Column(Integer, primary_key=True, autoincrement=True)
    device_id = Column(Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True)
    decision = Column(String(16), nullable=False)  # accepted/rejected/applied/cleared
    predicted_class = Column(String(64), nullable=False)
    confidence = Column(Float, nullable=False)
    previous_class = Column(String(64), nullable=True)
    provider = Column(String(32), nullable=False)
    model_version = Column(String(64), nullable=False)
    features_json = Column(Text, nullable=False)
    username = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class FlowExporter(Base):
    """A switch or firewall allowed to send NetFlow, IPFIX or sFlow (#85)."""
    __tablename__ = "flow_exporters"

    id = Column(Integer, primary_key=True, autoincrement=True)
    address = Column(String(45), nullable=False, unique=True)
    name = Column(String(128), nullable=True)
    enabled = Column(Boolean, nullable=False, default=True)
    sampling_rate = Column(Integer, nullable=True)  # only if the exporter does not report it
    protocol = Column(String(16), nullable=True)
    last_seen_at = Column(DateTime, nullable=True)
    packets = Column(BigInteger, nullable=False, default=0)
    flows = Column(BigInteger, nullable=False, default=0)
    errors = Column(BigInteger, nullable=False, default=0)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow)


class FlowRelation(Base):
    """Client, server and port that were seen talking to each other."""
    __tablename__ = "flow_relations"
    __table_args__ = (
        UniqueConstraint("client_ip", "server_ip", "protocol", "port", name="uq_flow_relation"),
        Index("ix_flow_relations_server", "server_ip"),
        Index("ix_flow_relations_last_seen", "last_seen"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    client_ip = Column(String(45), nullable=False)
    server_ip = Column(String(45), nullable=False)
    protocol = Column(Integer, nullable=False)
    port = Column(Integer, nullable=False)
    first_seen = Column(DateTime, nullable=False)
    last_seen = Column(DateTime, nullable=False)


class FlowBucket(Base):
    """Traffic of one relation in one hour, as one exporter saw it.

    Two exporters on the same path report the same traffic, therefore they are
    kept apart and never added up.
    """
    __tablename__ = "flow_buckets"
    __table_args__ = (
        UniqueConstraint("relation_id", "bucket_start", "exporter_id", name="uq_flow_bucket"),
        Index("ix_flow_buckets_start", "bucket_start"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    relation_id = Column(Integer, ForeignKey("flow_relations.id", ondelete="CASCADE"), nullable=False)
    bucket_start = Column(DateTime, nullable=False)
    exporter_id = Column(Integer, ForeignKey("flow_exporters.id", ondelete="CASCADE"), nullable=False)
    bytes = Column(BigInteger, nullable=False, default=0)
    packets = Column(BigInteger, nullable=False, default=0)
    flows = Column(BigInteger, nullable=False, default=0)


class AiAnalysis(Base):
    """Result of an optional language model analysis; a recommendation, not a fact (#96)."""
    __tablename__ = "ai_analyses"

    id = Column(Integer, primary_key=True, autoincrement=True)
    kind = Column(String(32), nullable=False)  # anomalies/topology
    provider = Column(String(32), nullable=False)
    model = Column(String(128), nullable=False)
    status = Column(String(16), nullable=False, default="running")  # running/done/error
    payload_json = Column(LongText, nullable=False)  # exactly what was sent
    result_json = Column(LongText, nullable=True)
    error = Column(String(500), nullable=True)
    created_by = Column(String(64), nullable=True)
    created_at = Column(DateTime, nullable=False, default=datetime.utcnow, index=True)
    finished_at = Column(DateTime, nullable=True)
