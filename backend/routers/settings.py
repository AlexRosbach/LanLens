import json
import re
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from ..auth.dependencies import get_current_user
from ..database import get_db
from ..models import Setting, User, VsphereConnection
from ..version import APP_VERSION, BUILD_BRANCH, BUILD_CODE, BUILD_COMMIT, BUILD_CREATED
from ..schemas import (
    AgentReportingSettings,
    AllSettings,
    DeviceRetentionSettings,
    DhcpSettings,
    MessageResponse,
    NotificationRulesSettings,
    PassiveDiscoverySettings,
    PingMonitorSettings,
    PortScanSettings,
    ScanRangeSettings,
    ScanScheduleSettings,
    ServerUrlSettings,
    SnmpPollSettings,
    SmtpSettings,
    TelegramSettings,
    UiSettings,
    WebhookSettings,
)
from ..services.notification import send_test_message, send_update_notification, send_webhook_test_message, validate_webhook_url
from ..services.https_config import apply_nginx_config, load_https_config, save_https_config
from ..services import agent_queue
from ..services.passive_discovery_scheduler import update_passive_discovery_schedule
from ..services.device_retention import get_device_retention_settings
from ..services.scheduler import update_interval, update_ping_monitor_schedule, update_port_scan_schedule, update_snmp_poll_schedule
from ..services import flow_collector
from ..services.scanner import _detect_host_network, _network_host_bounds
from ..services.scan_targets import parse_additional_scan_targets
from ..services.settings_helpers import get_scan_interval_minutes
from ..services.api_tokens import rest_api_enabled
from ..services.access_control import (
    FEATURE_ENTRA, FEATURE_LDAP, FEATURE_USER_MANAGEMENT, audit, feature_enabled, is_admin, set_feature,
)

router = APIRouter(prefix="/api/settings", tags=["settings"])

TOKEN_MASK = "••••••••"
# Optional parts of the Advanced View that are off until someone turns them on.
OPTIONAL_FEATURES = ("show_certificates_nav", "show_traffic_nav", "show_ai_analysis_nav", "show_device_type_estimates")

NETWORK_CHANGE_TYPE_RULES = [
    ("notify_on_ip_address_change", "notify_ip_address_change"),
    ("notify_on_hostname_change", "notify_hostname_change"),
    ("notify_on_device_online", "notify_device_online"),
    ("notify_on_device_offline", "notify_device_offline"),
    ("notify_on_device_archive_change", "notify_device_archive_change"),
    ("notify_on_mac_drift", "notify_mac_drift"),
    ("notify_on_unknown_dhcp_server", "notify_unknown_dhcp_server"),
]

SETTING_KEYS = [
    "dhcp_start", "dhcp_end", "dhcp_ranges", "scan_start", "scan_end", "scan_additional_targets", "scan_interval_minutes",
    "passive_discovery_background_enabled", "passive_discovery_interval_minutes", "passive_discovery_capture_seconds",
    "ping_monitor_enabled", "ping_monitor_interval_minutes",
    "device_archive_after_days", "device_delete_archived_after_days",
    "port_scan_range", "port_scan_background_enabled", "port_scan_interval_minutes",
    "snmp_poll_enabled", "snmp_poll_interval_minutes",
    "telegram_bot_token", "telegram_chat_id", "telegram_enabled", "notify_telegram_update",
    "network_interface", "notify_on_device_online", "notify_on_device_offline", "notify_on_new_device",
    "notify_on_network_changes",
    "notify_on_ip_address_change", "notify_on_hostname_change", "notify_on_device_archive_change",
    "notify_on_mac_drift", "notify_on_unknown_dhcp_server",
    "telegram_notify_new_device", "telegram_notify_network_changes",
    "telegram_notify_ip_address_change", "telegram_notify_hostname_change", "telegram_notify_device_online",
    "telegram_notify_device_offline", "telegram_notify_device_archive_change", "telegram_notify_mac_drift",
    "telegram_notify_unknown_dhcp_server",
    "webhook_notify_new_device", "webhook_notify_network_changes",
    "webhook_notify_ip_address_change", "webhook_notify_hostname_change", "webhook_notify_device_online",
    "webhook_notify_device_offline", "webhook_notify_device_archive_change", "webhook_notify_mac_drift",
    "webhook_notify_unknown_dhcp_server",
    "smtp_notify_new_device", "smtp_notify_network_changes",
    "smtp_notify_ip_address_change", "smtp_notify_hostname_change", "smtp_notify_device_online",
    "smtp_notify_device_offline", "smtp_notify_device_archive_change", "smtp_notify_mac_drift",
    "smtp_notify_unknown_dhcp_server",
    "notify_on_system_error",
    "telegram_notify_system_error",
    "webhook_notify_system_error",
    "smtp_notify_system_error",
    "notify_on_idoit_incomplete",
    "telegram_notify_idoit_incomplete",
    "webhook_notify_idoit_incomplete",
    "smtp_notify_idoit_incomplete",
    "webhook_url", "webhook_enabled",
    "smtp_host", "smtp_port", "smtp_username", "smtp_password", "smtp_from_email", "smtp_to_email", "smtp_enabled", "smtp_use_tls",
    "server_url",
    "cmdb_id_prefix", "cmdb_id_digits",
    "advanced_view_enabled", "show_cmdb_integrations", "show_services_nav", "show_applications_nav", "show_patches_nav", *OPTIONAL_FEATURES, "show_dhcp_monitor_nav", "show_network_topology_nav",
    "show_plugin_api", "show_passive_discovery", "show_mdns_discovery", "show_ssdp_discovery",
    "show_tls_checks", "show_ping_history", "show_os_inference", "show_build_info", "show_debug_tools", "debug_log_level",
    "show_custom_dashboards", "rest_api_enabled",
]


def _get(db: Session, key: str, default: Any = None) -> Any:
    row = db.query(Setting).filter(Setting.key == key).first()
    return row.value if row else default


def _mask_secret(value: str) -> str:
    return TOKEN_MASK if value else ""


def _parse_version_tuple(version: str) -> tuple[int, ...] | None:
    match = re.match(r"^v?(\d+(?:\.\d+)*)", (version or "").strip())
    if not match:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _is_newer_version(latest_version: str, current_version: str) -> bool:
    latest = _parse_version_tuple(latest_version)
    current = _parse_version_tuple(current_version)
    if latest is None or current is None:
        return bool(latest_version) and latest_version != current_version

    max_len = max(len(latest), len(current))
    latest_padded = latest + (0,) * (max_len - len(latest))
    current_padded = current + (0,) * (max_len - len(current))
    return latest_padded > current_padded


def _set(db: Session, key: str, value: str):
    row = db.query(Setting).filter(Setting.key == key).first()
    if row:
        row.value = value
        row.updated_at = datetime.utcnow()
    else:
        db.add(Setting(key=key, value=value, updated_at=datetime.utcnow()))


def _channel_rule_value(db: Session, channel: str, suffix: str, fallback_key: str) -> bool:
    inherited = _get(db, f"{channel}_notify_network_changes", _get(db, "notify_on_network_changes", "false"))
    value = _get(db, f"{channel}_{suffix}", inherited)
    if value == "":
        value = _get(db, fallback_key, "true")
    return value != "false"


async def _fetch_latest_release_info() -> tuple[str, str]:
    import httpx

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            res = await client.get(
                "https://api.github.com/repos/AlexRosbach/LanLens/releases/latest",
                headers={
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "lanlens-update-check",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
        if res.status_code != 200:
            raise HTTPException(status_code=502, detail="Could not fetch release info")
        data = res.json()
        latest = data.get("tag_name", "").lstrip("v")
        release_url = data.get("html_url", "https://github.com/AlexRosbach/LanLens/releases/latest")
        return latest, release_url
    except httpx.RequestError as e:
        raise HTTPException(status_code=502, detail=f"GitHub API error: {e}")


@router.get("", response_model=AllSettings)
def get_settings(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    interval_minutes = get_scan_interval_minutes(db)
    https_config = load_https_config()

    dhcp_start = _get(db, "dhcp_start", "192.168.1.1")
    dhcp_end = _get(db, "dhcp_end", "192.168.1.254")
    try:
        stored_dhcp_ranges = json.loads(_get(db, "dhcp_ranges", "") or "[]")
        dhcp_ranges = [
            {"start": item["start"], "end": item["end"]}
            for item in stored_dhcp_ranges
            if isinstance(item, dict) and item.get("start") and item.get("end")
        ]
    except (TypeError, ValueError, KeyError):
        dhcp_ranges = []
    if not dhcp_ranges:
        dhcp_ranges = [{"start": dhcp_start, "end": dhcp_end}]

    scan_start_row = db.query(Setting).filter(Setting.key == "scan_start").first()
    scan_end_row = db.query(Setting).filter(Setting.key == "scan_end").first()

    if scan_start_row and scan_end_row and scan_start_row.value and scan_end_row.value:
        effective_scan_start = scan_start_row.value
        effective_scan_end = scan_end_row.value
    else:
        detected_network = _detect_host_network()
        if detected_network:
            effective_scan_start, effective_scan_end = _network_host_bounds(detected_network)
        else:
            effective_scan_start = "192.168.1.1"
            effective_scan_end = "192.168.1.254"

    return AllSettings(
        dhcp_start=dhcp_start,
        dhcp_end=dhcp_end,
        dhcp_ranges=dhcp_ranges,
        scan_start=effective_scan_start,
        scan_end=effective_scan_end,
        scan_additional_targets=_get(db, "scan_additional_targets", "") or "",
        scan_interval_minutes=interval_minutes,
        passive_discovery_background_enabled=_get(db, "passive_discovery_background_enabled", "false") == "true",
        passive_discovery_interval_minutes=int(_get(db, "passive_discovery_interval_minutes", "15") or "15"),
        passive_discovery_capture_seconds=int(_get(db, "passive_discovery_capture_seconds", "30") or "30"),
        ping_monitor_enabled=_get(db, "ping_monitor_enabled", "false") == "true",
        ping_monitor_interval_minutes=int(_get(db, "ping_monitor_interval_minutes", "5") or "5"),
        **get_device_retention_settings(db),
        port_scan_range=_get(db, "port_scan_range", "top:1000") or "top:1000",
        port_scan_background_enabled=_get(db, "port_scan_background_enabled", "false") == "true",
        port_scan_interval_minutes=int(_get(db, "port_scan_interval_minutes", "60") or "60"),
        snmp_poll_enabled=_get(db, "snmp_poll_enabled", "false") == "true",
        snmp_poll_interval_minutes=int(_get(db, "snmp_poll_interval_minutes", "60") or "60"),
        telegram_bot_token=_mask_secret(_get(db, "telegram_bot_token", "")),
        telegram_chat_id=_get(db, "telegram_chat_id", ""),
        telegram_enabled=_get(db, "telegram_enabled", "false") == "true",
        notify_telegram_update=_get(db, "notify_telegram_update", "false") == "true",
        network_interface=_get(db, "network_interface", ""),
        notify_on_device_online=_get(db, "notify_on_device_online", "true") != "false",
        notify_on_device_offline=_get(db, "notify_on_device_offline", "true") != "false",
        notify_on_new_device=_get(db, "notify_on_new_device", "true") != "false",
        notify_on_network_changes=_get(db, "notify_on_network_changes", "false") == "true",
        notify_on_ip_address_change=_get(db, "notify_on_ip_address_change", "true") != "false",
        notify_on_hostname_change=_get(db, "notify_on_hostname_change", "true") != "false",
        notify_on_device_archive_change=_get(db, "notify_on_device_archive_change", "true") != "false",
        notify_on_mac_drift=_get(db, "notify_on_mac_drift", "true") != "false",
        notify_on_unknown_dhcp_server=_get(db, "notify_on_unknown_dhcp_server", "true") != "false",
        telegram_notify_new_device=_get(db, "telegram_notify_new_device", _get(db, "notify_on_new_device", "true")) != "false",
        telegram_notify_network_changes=_get(db, "telegram_notify_network_changes", _get(db, "notify_on_network_changes", "false")) == "true",
        telegram_notify_ip_address_change=_channel_rule_value(db, "telegram", "notify_ip_address_change", "notify_on_ip_address_change"),
        telegram_notify_hostname_change=_channel_rule_value(db, "telegram", "notify_hostname_change", "notify_on_hostname_change"),
        telegram_notify_device_online=_channel_rule_value(db, "telegram", "notify_device_online", "notify_on_device_online"),
        telegram_notify_device_offline=_channel_rule_value(db, "telegram", "notify_device_offline", "notify_on_device_offline"),
        telegram_notify_device_archive_change=_channel_rule_value(db, "telegram", "notify_device_archive_change", "notify_on_device_archive_change"),
        telegram_notify_mac_drift=_channel_rule_value(db, "telegram", "notify_mac_drift", "notify_on_mac_drift"),
        telegram_notify_unknown_dhcp_server=_channel_rule_value(db, "telegram", "notify_unknown_dhcp_server", "notify_on_unknown_dhcp_server"),
        webhook_notify_new_device=_get(db, "webhook_notify_new_device", _get(db, "notify_on_new_device", "true")) != "false",
        webhook_notify_network_changes=_get(db, "webhook_notify_network_changes", _get(db, "notify_on_network_changes", "false")) == "true",
        webhook_notify_ip_address_change=_channel_rule_value(db, "webhook", "notify_ip_address_change", "notify_on_ip_address_change"),
        webhook_notify_hostname_change=_channel_rule_value(db, "webhook", "notify_hostname_change", "notify_on_hostname_change"),
        webhook_notify_device_online=_channel_rule_value(db, "webhook", "notify_device_online", "notify_on_device_online"),
        webhook_notify_device_offline=_channel_rule_value(db, "webhook", "notify_device_offline", "notify_on_device_offline"),
        webhook_notify_device_archive_change=_channel_rule_value(db, "webhook", "notify_device_archive_change", "notify_on_device_archive_change"),
        webhook_notify_mac_drift=_channel_rule_value(db, "webhook", "notify_mac_drift", "notify_on_mac_drift"),
        webhook_notify_unknown_dhcp_server=_channel_rule_value(db, "webhook", "notify_unknown_dhcp_server", "notify_on_unknown_dhcp_server"),
        smtp_notify_new_device=_get(db, "smtp_notify_new_device", _get(db, "notify_on_new_device", "true")) != "false",
        smtp_notify_network_changes=_get(db, "smtp_notify_network_changes", _get(db, "notify_on_network_changes", "false")) == "true",
        smtp_notify_ip_address_change=_channel_rule_value(db, "smtp", "notify_ip_address_change", "notify_on_ip_address_change"),
        smtp_notify_hostname_change=_channel_rule_value(db, "smtp", "notify_hostname_change", "notify_on_hostname_change"),
        smtp_notify_device_online=_channel_rule_value(db, "smtp", "notify_device_online", "notify_on_device_online"),
        smtp_notify_device_offline=_channel_rule_value(db, "smtp", "notify_device_offline", "notify_on_device_offline"),
        smtp_notify_device_archive_change=_channel_rule_value(db, "smtp", "notify_device_archive_change", "notify_on_device_archive_change"),
        smtp_notify_mac_drift=_channel_rule_value(db, "smtp", "notify_mac_drift", "notify_on_mac_drift"),
        smtp_notify_unknown_dhcp_server=_channel_rule_value(db, "smtp", "notify_unknown_dhcp_server", "notify_on_unknown_dhcp_server"),
        notify_on_system_error=_get(db, "notify_on_system_error", "false") == "true",
        telegram_notify_system_error=_get(db, "telegram_notify_system_error", "false") == "true",
        webhook_notify_system_error=_get(db, "webhook_notify_system_error", "false") == "true",
        smtp_notify_system_error=_get(db, "smtp_notify_system_error", "false") == "true",
        notify_on_idoit_incomplete=_get(db, "notify_on_idoit_incomplete", "false") == "true",
        telegram_notify_idoit_incomplete=_get(db, "telegram_notify_idoit_incomplete", "false") == "true",
        webhook_notify_idoit_incomplete=_get(db, "webhook_notify_idoit_incomplete", "false") == "true",
        smtp_notify_idoit_incomplete=_get(db, "smtp_notify_idoit_incomplete", "false") == "true",
        server_url=_get(db, "server_url", ""),
        smtp_host=_get(db, "smtp_host", ""),
        smtp_port=int(_get(db, "smtp_port", "587") or "587"),
        smtp_username=_get(db, "smtp_username", ""),
        # Only administrators edit (and therefore see) the stored SMTP password.
        smtp_password=_get(db, "smtp_password", "") if is_admin(_) else _mask_secret(_get(db, "smtp_password", "")),
        smtp_from_email=_get(db, "smtp_from_email", ""),
        smtp_to_email=_get(db, "smtp_to_email", ""),
        smtp_enabled=_get(db, "smtp_enabled", "false") == "true",
        smtp_use_tls=_get(db, "smtp_use_tls", "true") != "false",
        webhook_url=_mask_secret(_get(db, "webhook_url", "")),
        webhook_url_configured=bool(_get(db, "webhook_url", "")),
        webhook_enabled=_get(db, "webhook_enabled", "false") == "true",
        cmdb_id_prefix=_get(db, "cmdb_id_prefix", "DEV") or "DEV",
        cmdb_id_digits=int(_get(db, "cmdb_id_digits", "4") or "4"),
        advanced_view_enabled=_get(db, "advanced_view_enabled", "false") == "true",
        show_cmdb_integrations=_get(db, "show_cmdb_integrations", "false") == "true",
        show_services_nav=_get(db, "show_services_nav", "false") == "true",
        show_applications_nav=_get(db, "show_applications_nav", "false") == "true",
        show_patches_nav=_get(db, "show_patches_nav", "false") == "true",
        **{name: _get(db, name, "false") == "true" for name in OPTIONAL_FEATURES},
        rest_api_enabled=rest_api_enabled(db),
        user_management_enabled=feature_enabled(db, FEATURE_USER_MANAGEMENT),
        ldap_enabled=feature_enabled(db, FEATURE_LDAP),
        entra_enabled=feature_enabled(db, FEATURE_ENTRA),
        show_vsphere=bool((vsphere := db.get(VsphereConnection, 1)) and vsphere.enabled),
        show_dhcp_monitor_nav=_get(db, "show_dhcp_monitor_nav", "false") == "true",
        show_network_topology_nav=_get(db, "show_network_topology_nav", "false") == "true",
        show_plugin_api=_get(db, "show_plugin_api", "false") == "true",
        show_passive_discovery=_get(db, "show_passive_discovery", "false") == "true",
        show_mdns_discovery=_get(db, "show_mdns_discovery", "false") == "true",
        show_ssdp_discovery=_get(db, "show_ssdp_discovery", "false") == "true",
        show_tls_checks=_get(db, "show_tls_checks", "false") == "true",
        show_ping_history=_get(db, "show_ping_history", "false") == "true",
        show_os_inference=_get(db, "show_os_inference", "false") == "true",
        show_build_info=_get(db, "show_build_info", "false") == "true",
        show_debug_tools=_get(db, "show_debug_tools", "false") == "true",
        show_custom_dashboards=_get(db, "show_custom_dashboards", "false") == "true",
        debug_log_level=_get(db, "debug_log_level", "warning") if _get(db, "debug_log_level", "warning") in {"info", "warning", "error", "debug", "trace"} else "warning",
        app_version=APP_VERSION,
        build_code=BUILD_CODE,
        build_commit=BUILD_COMMIT,
        build_branch=BUILD_BRANCH,
        build_created=BUILD_CREATED,
        https_enabled=https_config["enabled"] is True,
        https_configured=https_config["configured"] is True,
        https_port=int(https_config["port"] or 7765),
        https_redirect_http=https_config["redirect_http"] is True,
    )


@router.put("/dhcp", response_model=MessageResponse)
def update_dhcp(
    data: DhcpSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    import ipaddress

    raw_ranges = data.dhcp_ranges
    if raw_ranges is None and data.dhcp_start and data.dhcp_end:
        raw_ranges = [{"start": data.dhcp_start, "end": data.dhcp_end}]
    if not raw_ranges:
        raise HTTPException(status_code=400, detail="At least one DHCP range is required")

    validated = []
    for index, item in enumerate(raw_ranges, start=1):
        start_value = item.start if hasattr(item, "start") else item["start"]
        end_value = item.end if hasattr(item, "end") else item["end"]
        try:
            start_ip = ipaddress.IPv4Address(start_value)
            end_ip = ipaddress.IPv4Address(end_value)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=f"Invalid IP address in DHCP range {index}: {e}")
        if int(start_ip) > int(end_ip):
            raise HTTPException(
                status_code=400,
                detail=f"DHCP range {index} start must be less than or equal to its end",
            )
        validated.append({"start": str(start_ip), "end": str(end_ip)})

    ordered = sorted(
        ((int(ipaddress.IPv4Address(item["start"])), int(ipaddress.IPv4Address(item["end"]))) for item in validated),
        key=lambda item: item[0],
    )
    for previous, current in zip(ordered, ordered[1:]):
        if current[0] <= previous[1]:
            raise HTTPException(status_code=400, detail="DHCP ranges must not overlap")

    # Keep the legacy keys aligned with the first range for old clients.
    _set(db, "dhcp_start", validated[0]["start"])
    _set(db, "dhcp_end", validated[0]["end"])
    _set(db, "dhcp_ranges", json.dumps(validated))
    db.commit()
    return MessageResponse(message="DHCP ranges updated")


@router.put("/scan-range", response_model=MessageResponse)
def update_scan_range(
    data: ScanRangeSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    import ipaddress
    try:
        start_ip = ipaddress.IPv4Address(data.scan_start)
        end_ip = ipaddress.IPv4Address(data.scan_end)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=f"Invalid IP address: {e}")

    if int(start_ip) > int(end_ip):
        raise HTTPException(status_code=400, detail="Scan start must be less than or equal to scan end")

    try:
        additional_targets = "\n".join(parse_additional_scan_targets(data.scan_additional_targets or ""))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    _set(db, "scan_start", data.scan_start)
    _set(db, "scan_end", data.scan_end)
    _set(db, "scan_additional_targets", additional_targets)
    db.commit()
    return MessageResponse(message="Scan range updated")


@router.put("/scan-schedule", response_model=MessageResponse)
def update_scan_schedule(
    data: ScanScheduleSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    if data.scan_interval_minutes < 1:
        raise HTTPException(status_code=400, detail="Interval must be at least 1 minute")
    _set(db, "scan_interval_minutes", str(data.scan_interval_minutes))
    db.commit()
    update_interval(data.scan_interval_minutes)
    return MessageResponse(message="Scan schedule updated")


@router.put("/passive-discovery", response_model=MessageResponse)
def update_passive_discovery(
    data: PassiveDiscoverySettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    interval = max(1, min(1440, int(data.passive_discovery_interval_minutes or 15)))
    seconds = max(3, min(120, int(data.passive_discovery_capture_seconds or 30)))
    _set(db, "passive_discovery_background_enabled", "true" if data.passive_discovery_background_enabled else "false")
    _set(db, "passive_discovery_interval_minutes", str(interval))
    _set(db, "passive_discovery_capture_seconds", str(seconds))
    db.commit()
    update_passive_discovery_schedule()
    return MessageResponse(message="Passive discovery schedule updated")


@router.put("/ping-monitor", response_model=MessageResponse)
def update_ping_monitor(
    data: PingMonitorSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    interval = max(1, min(1440, int(data.ping_monitor_interval_minutes or 5)))
    _set(db, "ping_monitor_enabled", "true" if data.ping_monitor_enabled else "false")
    _set(db, "ping_monitor_interval_minutes", str(interval))
    db.commit()
    update_ping_monitor_schedule()
    return MessageResponse(message="Ping monitor schedule updated")


@router.get("/database")
def get_database_info(db: Session = Depends(get_db), _: User = Depends(get_current_user)) -> dict[str, str]:
    """Type and version only; the connection string contains credentials."""
    names = {"sqlite": "SQLite", "postgresql": "PostgreSQL", "mysql": "MySQL", "mariadb": "MariaDB"}
    dialect = db.get_bind().dialect
    name = "MariaDB" if getattr(dialect, "is_mariadb", False) else names.get(dialect.name, dialect.name)
    return {"type": name, "version": ".".join(str(part) for part in getattr(dialect, "server_version_info", None) or ())}


@router.get("/agent-reporting", response_model=AgentReportingSettings)
def get_agent_reporting(db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    return AgentReportingSettings(**agent_queue.load_settings(db).__dict__)


@router.put("/agent-reporting", response_model=AgentReportingSettings)
def update_agent_reporting(
    data: AgentReportingSettings, db: Session = Depends(get_db), _: User = Depends(get_current_user),
):
    """Takes effect with the next slot request; running reports are not aborted."""
    agent_queue.save_settings(db, agent_queue.ReportingSettings(**data.model_dump()))
    db.commit()
    return AgentReportingSettings(**agent_queue.load_settings(db).__dict__)


@router.put("/device-retention", response_model=MessageResponse)
def update_device_retention(
    data: DeviceRetentionSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    archive_days = max(0, min(3650, int(data.device_archive_after_days or 0)))
    delete_days = max(0, min(3650, int(data.device_delete_archived_after_days or 0)))
    _set(db, "device_archive_after_days", str(archive_days))
    _set(db, "device_delete_archived_after_days", str(delete_days))
    db.commit()
    return MessageResponse(message="Device retention settings updated")


@router.put("/port-scan", response_model=MessageResponse)
def update_port_scan_settings(
    data: PortScanSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Update the global port scan range and optional background cadence."""
    spec = data.port_scan_range.strip()
    if not spec:
        raise HTTPException(status_code=400, detail="port_scan_range must not be empty")

    # Validate format: "top:N" (N must be a positive integer) or digit/comma/hyphen list
    if spec.startswith("top:"):
        top_n = spec[4:]
        if not top_n.isdigit() or int(top_n) < 1:
            raise HTTPException(
                status_code=400,
                detail="Invalid port_scan_range: 'top:N' requires N to be a positive integer (e.g. 'top:1000').",
            )
    else:
        sanitised = "".join(c for c in spec if c.isdigit() or c in ",-")
        if not sanitised:
            raise HTTPException(
                status_code=400,
                detail="Invalid port_scan_range. Use 'top:N', a range like '1-65535', or a list like '22,80,443'.",
            )

        for chunk in sanitised.split(","):
            if not chunk:
                raise HTTPException(
                    status_code=400,
                    detail="Invalid port_scan_range. Empty list items are not allowed.",
                )
            if "-" in chunk:
                parts = chunk.split("-")
                if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                    raise HTTPException(
                        status_code=400,
                        detail="Invalid port_scan_range. Ranges must look like 'start-end'.",
                    )
                start, end = int(parts[0]), int(parts[1])
                if start < 1 or end > 65535 or start > end:
                    raise HTTPException(
                        status_code=400,
                        detail="Invalid port_scan_range. Ports must be between 1 and 65535.",
                    )
            else:
                if not chunk.isdigit() or not 1 <= int(chunk) <= 65535:
                    raise HTTPException(
                        status_code=400,
                        detail="Invalid port_scan_range. Ports must be between 1 and 65535.",
                    )

        # Store the sanitised value so what's saved matches what gets scanned
        spec = sanitised

    interval = max(1, min(1440, int(data.port_scan_interval_minutes or 60)))
    _set(db, "port_scan_range", spec)
    _set(db, "port_scan_background_enabled", "true" if data.port_scan_background_enabled else "false")
    _set(db, "port_scan_interval_minutes", str(interval))
    db.commit()
    update_port_scan_schedule()
    return MessageResponse(message="Port scan settings updated")


@router.put("/snmp-poll", response_model=MessageResponse)
def update_snmp_poll_settings(
    data: SnmpPollSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    interval = max(1, min(1440, int(data.snmp_poll_interval_minutes or 60)))
    _set(db, "snmp_poll_enabled", "true" if data.snmp_poll_enabled else "false")
    _set(db, "snmp_poll_interval_minutes", str(interval))
    db.commit()
    update_snmp_poll_schedule()
    return MessageResponse(message="SNMP poll settings updated")


@router.put("/telegram", response_model=MessageResponse)
def update_telegram(
    data: TelegramSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    incoming_token = (data.telegram_bot_token or "").strip()
    if incoming_token == "":
        _set(db, "telegram_bot_token", "")
    elif incoming_token != TOKEN_MASK:
        _set(db, "telegram_bot_token", incoming_token)

    _set(db, "telegram_chat_id", data.telegram_chat_id)
    _set(db, "telegram_enabled", "true" if data.telegram_enabled else "false")
    _set(db, "notify_telegram_update", "true" if data.notify_telegram_update else "false")
    db.commit()
    return MessageResponse(message="Telegram settings updated")


@router.put("/notification-rules", response_model=MessageResponse)
def update_notification_rules(
    data: NotificationRulesSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _set(db, "notify_on_new_device", "true" if data.notify_on_new_device else "false")
    _set(db, "notify_on_network_changes", "true" if data.notify_on_network_changes else "false")
    _set(db, "notify_on_ip_address_change", "true" if data.notify_on_ip_address_change else "false")
    _set(db, "notify_on_hostname_change", "true" if data.notify_on_hostname_change else "false")
    _set(db, "notify_on_device_online", "true" if data.notify_on_device_online else "false")
    _set(db, "notify_on_device_offline", "true" if data.notify_on_device_offline else "false")
    _set(db, "notify_on_device_archive_change", "true" if data.notify_on_device_archive_change else "false")
    _set(db, "notify_on_mac_drift", "true" if data.notify_on_mac_drift else "false")
    _set(db, "notify_on_unknown_dhcp_server", "true" if data.notify_on_unknown_dhcp_server else "false")
    _set(db, "telegram_notify_new_device", "true" if data.telegram_notify_new_device else "false")
    _set(db, "telegram_notify_network_changes", "true" if data.telegram_notify_network_changes else "false")
    for _, suffix in NETWORK_CHANGE_TYPE_RULES:
        _set(db, f"telegram_{suffix}", "true" if getattr(data, f"telegram_{suffix}") else "false")
    _set(db, "webhook_notify_new_device", "true" if data.webhook_notify_new_device else "false")
    _set(db, "webhook_notify_network_changes", "true" if data.webhook_notify_network_changes else "false")
    for _, suffix in NETWORK_CHANGE_TYPE_RULES:
        _set(db, f"webhook_{suffix}", "true" if getattr(data, f"webhook_{suffix}") else "false")
    _set(db, "smtp_notify_new_device", "true" if data.smtp_notify_new_device else "false")
    _set(db, "smtp_notify_network_changes", "true" if data.smtp_notify_network_changes else "false")
    for _, suffix in NETWORK_CHANGE_TYPE_RULES:
        _set(db, f"smtp_{suffix}", "true" if getattr(data, f"smtp_{suffix}") else "false")
    for key in ["notify_on_system_error","telegram_notify_system_error","webhook_notify_system_error","smtp_notify_system_error","notify_on_idoit_incomplete","telegram_notify_idoit_incomplete","webhook_notify_idoit_incomplete","smtp_notify_idoit_incomplete"]:
        if key in data.model_fields_set:
            _set(db, key, "true" if getattr(data, key) else "false")
    db.commit()
    return MessageResponse(message="Notification rules updated")


@router.put("/ui", response_model=MessageResponse)
async def update_ui_settings(
    data: UiSettings,
    request: Request = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    from .vsphere import _discovery_lock, _set_feature_enabled
    if data.show_vsphere is not None or not data.advanced_view_enabled:
        if _discovery_lock.locked():
            raise HTTPException(409, "A vSphere operation is already running")
        # No await between checking the lock and committing the feature change.
        _set_feature_enabled(db, bool(data.advanced_view_enabled and data.show_vsphere))
    _set(db, "advanced_view_enabled", "true" if data.advanced_view_enabled else "false")
    _set(db, "show_cmdb_integrations", "true" if data.show_cmdb_integrations else "false")
    _set(db, "show_services_nav", "true" if data.show_services_nav else "false")
    if data.show_applications_nav is not None:
        _set(db, "show_applications_nav", "true" if data.show_applications_nav else "false")
    if data.show_patches_nav is not None:
        _set(db, "show_patches_nav", "true" if data.show_patches_nav else "false")
    for feature in OPTIONAL_FEATURES:
        if getattr(data, feature) is not None:
            _set(db, feature, "true" if getattr(data, feature) else "false")
    if data.rest_api_enabled is not None:
        _set(db, "rest_api_enabled", "true" if data.rest_api_enabled else "false")
    for feature in (FEATURE_USER_MANAGEMENT, FEATURE_LDAP, FEATURE_ENTRA):
        requested = getattr(data, feature)
        if requested is not None and set_feature(db, feature, requested):
            audit(db, "feature.enabled" if requested else "feature.disabled", actor=_,
                  target_type="feature", target=feature, request=request)
    _set(db, "show_dhcp_monitor_nav", "true" if data.show_dhcp_monitor_nav else "false")
    _set(db, "show_network_topology_nav", "true" if data.show_network_topology_nav else "false")
    _set(db, "show_plugin_api", "true" if data.show_plugin_api else "false")
    _set(db, "show_passive_discovery", "true" if data.show_passive_discovery else "false")
    _set(db, "show_mdns_discovery", "true" if data.show_mdns_discovery else "false")
    _set(db, "show_ssdp_discovery", "true" if data.show_ssdp_discovery else "false")
    _set(db, "show_tls_checks", "true" if data.show_tls_checks else "false")
    _set(db, "show_ping_history", "true" if data.show_ping_history else "false")
    _set(db, "show_os_inference", "true" if data.show_os_inference else "false")
    _set(db, "show_build_info", "true" if data.show_build_info else "false")
    _set(db, "show_debug_tools", "true" if data.show_debug_tools else "false")
    _set(db, "show_custom_dashboards", "true" if data.show_custom_dashboards else "false")
    _set(db, "debug_log_level", data.debug_log_level if data.debug_log_level in {"info", "warning", "error", "debug", "trace"} else "warning")
    db.commit()
    update_passive_discovery_schedule()
    update_ping_monitor_schedule()
    update_port_scan_schedule()
    update_snmp_poll_schedule()
    flow_collector.service.restart()
    return MessageResponse(message="UI settings updated")


@router.put("/server-url", response_model=MessageResponse)
def update_server_url(
    data: ServerUrlSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    url = data.server_url.rstrip("/")
    _set(db, "server_url", url)
    db.commit()
    return MessageResponse(message="Server URL updated")


@router.put("/https", response_model=MessageResponse)
async def update_https_settings(
    enabled: bool = Form(False),
    https_port: int = Form(7765),
    redirect_http: bool = Form(False),
    certificate: UploadFile | None = File(None),
    private_key: UploadFile | None = File(None),
    ca_chain: UploadFile | None = File(None),
    _: User = Depends(get_current_user),
):
    cert_bytes = await certificate.read() if certificate else None
    key_bytes = await private_key.read() if private_key else None
    chain_bytes = await ca_chain.read() if ca_chain else None

    try:
        save_https_config(
            enabled=enabled,
            port=https_port,
            redirect_http=redirect_http,
            certificate=cert_bytes,
            private_key=key_bytes,
            chain=chain_bytes,
        )
        apply_nginx_config()
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"HTTPS settings saved, but nginx reload failed: {e}")
    return MessageResponse(message="HTTPS settings updated")


@router.post("/telegram/test", response_model=MessageResponse)
async def test_telegram(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    token = _get(db, "telegram_bot_token", "")
    chat_id = _get(db, "telegram_chat_id", "")
    if not token or not chat_id:
        raise HTTPException(status_code=400, detail="Telegram not configured")

    success = await send_test_message(token, chat_id)
    if success:
        return MessageResponse(message="Test message sent successfully")
    raise HTTPException(status_code=502, detail="Failed to send test message — check token and chat ID")


@router.put("/smtp", response_model=MessageResponse)
def update_smtp(
    data: SmtpSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    _set(db, "smtp_host", data.smtp_host)
    _set(db, "smtp_port", str(data.smtp_port))
    _set(db, "smtp_username", data.smtp_username)
    _set(db, "smtp_password", data.smtp_password)
    _set(db, "smtp_from_email", data.smtp_from_email)
    _set(db, "smtp_to_email", data.smtp_to_email)
    _set(db, "smtp_enabled", "true" if data.smtp_enabled else "false")
    _set(db, "smtp_use_tls", "true" if data.smtp_use_tls else "false")
    db.commit()
    return MessageResponse(message="SMTP settings updated")


@router.put("/webhook", response_model=MessageResponse)
async def update_webhook(
    data: WebhookSettings,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    current_url = _get(db, "webhook_url", "") or ""
    url = data.webhook_url.strip()
    if url == TOKEN_MASK:
        url = current_url
    if data.webhook_enabled and not url:
        raise HTTPException(status_code=400, detail="Webhook URL is required when webhook notifications are enabled")
    if url:
        valid, reason = await validate_webhook_url(url)
        if not valid:
            raise HTTPException(status_code=400, detail=reason)
    _set(db, "webhook_url", url)
    _set(db, "webhook_enabled", "true" if data.webhook_enabled else "false")
    db.commit()
    return MessageResponse(message="Webhook settings updated")


@router.post("/webhook/test", response_model=MessageResponse)
async def test_webhook(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    webhook_url = _get(db, "webhook_url", "")
    if not webhook_url:
        raise HTTPException(status_code=400, detail="Webhook not configured")

    success = await send_webhook_test_message(webhook_url)
    if success:
        return MessageResponse(message="Test webhook sent successfully")
    raise HTTPException(status_code=502, detail="Failed to send test webhook — check the URL")


@router.post("/smtp/test", response_model=MessageResponse)
async def test_smtp(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    from ..services.notification import send_smtp_test_message
    host = _get(db, "smtp_host", "")
    port = int(_get(db, "smtp_port", "587") or "587")
    username = _get(db, "smtp_username", "")
    password = _get(db, "smtp_password", "")
    from_email = _get(db, "smtp_from_email", "")
    to_email = _get(db, "smtp_to_email", "")
    use_tls = _get(db, "smtp_use_tls", "true") != "false"

    if not host or not from_email or not to_email:
        raise HTTPException(status_code=400, detail="SMTP not fully configured")

    success = await send_smtp_test_message(host, port, username, password, from_email, to_email, use_tls)
    if success:
        return MessageResponse(message="Test email sent successfully")
    raise HTTPException(status_code=502, detail="Failed to send test email — check SMTP settings")


@router.put("/cmdb", response_model=MessageResponse)
def update_cmdb_settings(
    prefix: str,
    digits: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    prefix = prefix.strip().upper()[:20] or "DEV"
    digits = max(1, min(digits, 10))
    _set(db, "cmdb_id_prefix", prefix)
    _set(db, "cmdb_id_digits", str(digits))
    db.commit()
    return MessageResponse(message="CMDB settings updated")


@router.get("/update/check")
async def check_update(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):

    latest, release_url = await _fetch_latest_release_info()
    update_available = _is_newer_version(latest, APP_VERSION)
    return {
        "current_version": APP_VERSION,
        "latest_version": latest,
        "release_url": release_url,
        "update_available": update_available,
    }


@router.post("/telegram/notify-update", response_model=MessageResponse)
async def notify_update_available(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    """Called when a new GitHub release is detected — sends a Telegram message if enabled."""

    latest, release_url = await _fetch_latest_release_info()

    if not _is_newer_version(latest, APP_VERSION):
        return MessageResponse(message="Notification skipped (no newer update available)", success=False)

    already_notified_version = _get(db, "last_update_notified_version", "")
    if already_notified_version == latest:
        return MessageResponse(message="Notification skipped (already sent for this version)", success=False)

    sent = await send_update_notification(db, APP_VERSION, latest, release_url)
    if sent:
        _set(db, "last_update_notified_version", latest)
        db.commit()
        return MessageResponse(message="Update notification sent")
    return MessageResponse(message="Notification skipped (disabled or not configured)", success=False)
