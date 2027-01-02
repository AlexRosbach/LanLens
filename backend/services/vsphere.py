"""vCenter/ESXi inventory and opt-in custom-field writeback over pinned TLS."""
from __future__ import annotations

import asyncio
import base64
from collections import Counter, defaultdict
from datetime import datetime
import ipaddress
import json
import re
from urllib.parse import quote, urlencode, urlsplit
from uuid import UUID
from defusedxml import ElementTree
from defusedxml.common import DefusedXmlException
from xml.sax.saxutils import escape as _xml_escape

from sqlalchemy import func
from sqlalchemy.orm import Session

from ..models import Device, DeviceHostRelationship, DeviceIgnoreRule, Segment, VsphereConnection, VsphereInventoryObject, IdoitDeviceSync, DeviceChangeEvent
from .mac_vendor import normalize_mac
from .notification import request_json_via_validated_url, request_text_via_validated_url
from .scanner import _matching_ignore_rules
from .hardware_inventory import hardware_summary
from .operating_system import vmware_os_title
from .hostname_authority import apply_hostname
from .vsphere_hardware import (
    HOST_DISK_PROPERTIES, HOST_PROPERTIES, VM_PROPERTIES, guest_os_name, hardware_changes, host_disks, host_hardware,
    lower_keys, number as _number, same_disks, vm_hardware,
)

MAX_HOSTS = 100
MAX_VMS = 5000
MAX_NETWORKS = 2000
MAX_DISKS = 128
MAX_TAGS = 2048
MAX_TAG_CATEGORIES = 512
VI_PATH = "/sdk/vim25/8.0.1.0"
IDOIT_VSPHERE_FIELDS = {"vsphere_" + name for name in (
    "instance_uuid", "bios_uuid", "vcenter_uuid", "host", "cluster", "datacenter",
    "power_state", "disk_uuids", "disk_inventory", "tags",
    "guest_os", "cpu_topology", "firmware", "hardware_version", "tools_version", "network_adapters", "controllers")}

VISIBLE_FIELDS = ("host_id", "cluster_id", "datacenter_id", "power_state", "macs", "ips",
                  "guest_os", "instance_uuid", "bios_uuid", "cpu_count", "memory_size_mib", "disks", "hardware", "tags")
# Saved selections from before the "hardware" field existed do not contain
# this marker; the new field starts switched on for them.
FIELDS_MARKER = "fields:2"


def parse_visible_fields(raw):
    try:
        values = json.loads(raw) if raw else None
    except (ValueError, TypeError):
        values = None
    if not isinstance(values, list):
        return list(VISIBLE_FIELDS)
    if values and FIELDS_MARKER not in values:
        values = [*values, "hardware"]
    return [key for key in VISIBLE_FIELDS if key in values]


def dump_visible_fields(selected):
    return json.dumps([key for key in VISIBLE_FIELDS if key in selected] + [FIELDS_MARKER])


def valid_mapping_source(key):
    return isinstance(key, str) and bool(re.fullmatch(r"(?:-?\d{1,10}|tag:[A-Za-z0-9_.:-]{1,256})", key))


def _vm_identity(item):
    # Standalone ESXi may not assign a vCenter instance UUID. Its BIOS UUID is
    # a fallback only inside the same endpoint scope, never a global key.
    if instance := _uuid(item.get("instance_uuid")):
        return instance
    if item.get("endpoint_type") == "HostAgent" and _uuid(item.get("endpoint_uuid")):
        return _uuid(item.get("bios_uuid"))
    return None


def attribute_mappings(row):
    try:
        raw = json.loads(row.attribute_mappings_json or "{}") if row else {}
        return {str(k): v for k, v in raw.items() if valid_mapping_source(str(k)) and isinstance(v, str) and v.strip()} if isinstance(raw, dict) else {}
    except (ValueError, TypeError):
        return {}


DEVICE_ATTRIBUTE_TARGETS = {
    "label": 255, "purpose": 512, "description": 2048, "location": 255,
    "responsible": 255, "asset_tag": 128, "notes": 2048, "os_info": 255,
}


def device_field_mappings(row):
    try:
        raw = json.loads(row.device_field_mappings_json or "{}") if row else {}
        if not isinstance(raw, dict):
            return {}
        valid = {key: rule for key, rule in raw.items()
                 if valid_mapping_source(key) and isinstance(rule, dict)
                 and isinstance(rule.get("target"), str) and rule["target"] in DEVICE_ATTRIBUTE_TARGETS
                 and type(rule.get("overwrite", False)) is bool}
        counts = Counter(rule["target"] for rule in valid.values())
        return {key: rule for key, rule in valid.items() if counts[rule["target"]] == 1}
    except (ValueError, TypeError):
        return {}


def _vmware_change(db, device_id, field, old, new, now, message=None):
    if old == new:
        return
    def stringify(value):
        return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True) if value is not None else None
    db.add(DeviceChangeEvent(device_id=device_id, event_type="device_updated",
        field_name=field, old_value=stringify(old), new_value=stringify(new),
        source="vsphere", message=message, created_at=now))


def apply_device_attribute_mappings(db, connection, objects, counts, now):
    mappings = device_field_mappings(connection)
    if not mappings:
        return
    uuid_counts = Counter(_vm_identity(item) for item in objects if item["kind"] == "vm")
    for row in db.query(VsphereInventoryObject).filter_by(connection_id=connection.id, kind="vm").filter(
        VsphereInventoryObject.match_status.in_(("existing", "created")),
        VsphereInventoryObject.device_id.is_not(None),
    ):
        metadata = json.loads(row.metadata_json)
        attrs = metadata.get("attributes", {})
        device = db.get(Device, row.device_id)
        if not device or device.ignored or device.is_archived:
            continue
        for key, rule in mappings.items():
            target = rule["target"]
            value = attrs.get(key)
            if not isinstance(value, str) or not value.strip():
                counts["attribute_missing"] += 1
                continue
            value = value.strip()
            if (not row.instance_uuid or uuid_counts[row.instance_uuid] != 1
                    or _mac(device.mac_address) not in metadata.get("macs", [])
                    or len(value) > DEVICE_ATTRIBUTE_TARGETS[target]
                    or any(ord(c) < 32 and c not in "\n\r\t" for c in value)):
                counts["attribute_conflict"] += 1
                continue
            current = getattr(device, target)
            if current == value:
                counts["attribute_unchanged"] += 1
                continue
            if current and str(current).strip() and not rule.get("overwrite", False):
                counts["attribute_conflict"] += 1
                continue
            setattr(device, target, value)
            _vmware_change(db, device.id, target, current, value, now, "Imported from mapped VMware custom attribute")
            counts["attribute_updated" if current else "attribute_imported"] += 1


def visible_fields(row):
    return parse_visible_fields(row.visible_fields_json if row else None)


ID_PATTERN = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class VsphereError(RuntimeError):
    pass


class VsphereHttpError(VsphereError):
    def __init__(self, status_code):
        self.status_code = status_code
        super().__init__(f"VMware API returned HTTP {status_code}; check permissions and API version")


def validate_endpoint(value: str) -> str:
    try:
        p = urlsplit(value.strip())
        if (p.scheme != "https" or not p.hostname or p.username or p.password
                or p.path not in ("", "/") or p.query or p.fragment):
            raise ValueError
        _ = p.port
        return "https://" + p.netloc
    except ValueError:
        raise VsphereError("Use a valid vCenter HTTPS origin without credentials, path, query or fragment") from None


def _resource_id(value):
    if isinstance(value, str) and ID_PATTERN.fullmatch(value):
        return value
    raise VsphereError("vCenter returned an invalid inventory identifier")


def _text(value, maximum=255):
    return value.strip()[:maximum] if isinstance(value, str) else ""


def _guest_os_fields(facts, configured=None, identity=None):
    """Keep configured names for display, but never present them as guest evidence."""
    reported = _text(facts.get("guest.guestFullName"))
    if not vmware_os_title(reported) and isinstance(identity, dict):
        full = identity.get("full_name")
        if isinstance(full, dict):
            full = full.get("default_message") or full.get("localized")
        if vmware_os_title(full):
            reported = _text(full)
    if reported:
        return {"guest_os": reported, "guest_os_source": "guest"}
    return {"guest_os": guest_os_name(facts) or _text(configured), "guest_os_source": "configured"}


def _mac(value):
    if not isinstance(value, str):
        return None
    mac = normalize_mac(value.strip())
    if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", mac):
        return None
    if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
        return None
    return mac


def _ip(value):
    try:
        address = ipaddress.ip_address(value)
        if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
            return None
        return str(address)
    except (ValueError, TypeError):
        return None


def _uuid(value):
    try:
        return str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None


def _disk_uuid(value):
    # VMware also returns spaced hexadecimal VMDK UUIDs.
    if isinstance(value, str):
        return _uuid(value.replace(" ", ""))
    return None


def disk_inventory(rest_disks, vi_config):
    """Match disk devices by VM-scoped hardware key, never by UUID alone."""
    if not isinstance(rest_disks, dict):
        rest_disks = {}
    hardware = vi_config.get("hardware", {}) if isinstance(vi_config, dict) else {}
    devices = hardware.get("device", []) if isinstance(hardware, dict) else []
    vi_disks = {}
    for device in devices if isinstance(devices, list) else []:
        if isinstance(device, dict) and device.get("_typeName") == "VirtualDisk":
            key = str(device.get("key", ""))
            if ID_PATTERN.fullmatch(key):
                vi_disks[key] = device
    result = []
    for key in list(dict.fromkeys([*rest_disks, *vi_disks]))[:MAX_DISKS]:
        if not isinstance(key, str) or not ID_PATTERN.fullmatch(key):
            continue
        rest = rest_disks.get(key, {})
        vi = vi_disks.get(key, {})
        if not isinstance(rest, dict):
            rest = {}
        rb = rest.get("backing") or {}
        vb = vi.get("backing") or {}
        if not isinstance(rb, dict):
            rb = {}
        if not isinstance(vb, dict):
            vb = {}
        info = vi.get("deviceInfo") or {}
        capacity = rest.get("capacity", vi.get("capacityInBytes"))
        if capacity is None and type(vi.get("capacityInKB")) is int:
            capacity = vi["capacityInKB"] * 1024
        filename = _text(rb.get("vmdk_file") or vb.get("fileName"), 1024)
        result.append({"disk_id": key, "uuid": _disk_uuid(vb.get("uuid") or rb.get("uuid")),
                       "label": _text(rest.get("label") or (info.get("label") if isinstance(info, dict) else None)),
                       "capacity_bytes": capacity if type(capacity) is int and capacity >= 0 else None,
                       "backing_file": filename,
                       "provisioning": {True: "thin", "true": "thin", False: "thick", "false": "thick"}.get(vb.get("thinProvisioned")),
                       "datastore": filename[1:].split("]", 1)[0] if filename.startswith("[") and "]" in filename else None})
    return result


class VsphereClient:
    def __init__(self, endpoint, username, password, verify_tls=True, fields=None, attribute_keys=None,
                 custom_attribute_read_method="vi_json"):
        self.endpoint = validate_endpoint(endpoint)
        self.username = username
        self.password = password
        self.verify_tls = verify_tls
        self.session = None
        self.fields = set(VISIBLE_FIELDS if fields is None else fields)
        self.attribute_keys = {int(key) for key in (attribute_keys or []) if re.fullmatch(r"-?\d{1,10}", str(key))}
        self.tag_categories = {key[4:] for key in (attribute_keys or [])
                               if isinstance(key, str) and key.startswith("tag:") and valid_mapping_source(key)}
        if custom_attribute_read_method not in ("vi_json", "soap"):
            raise VsphereError("Unsupported custom attribute read method")
        self.custom_attribute_read_method = custom_attribute_read_method
        self.vi_session = None
        self.vi_manager = None
        self.custom_fields_manager = None
        self.soap_cookie = None
        self.soap_manager = None
        self.soap_custom_fields_manager = None
        self.soap_property_collector = None
        self.soap_view_manager = None
        self.soap_root_folder = None
        self.api_type = None
        self.vcenter_uuid = None
        self.diagnostic = None

    @staticmethod
    def _xml_local_name(element):
        return element.tag.rsplit("}", 1)[-1]

    @classmethod
    def _xml_child_text(cls, element, name):
        for child in element:
            if cls._xml_local_name(child) == name:
                return (child.text or "").strip()
        return ""

    @staticmethod
    def _soap_envelope(body):
        return ('<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
                'xmlns:vim25="urn:vim25" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                '<soapenv:Body>' + body + '</soapenv:Body></soapenv:Envelope>')

    async def _soap_request(self, body, *, login=False):
        headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": '"urn:vim25/7.0"'}
        if self.soap_cookie:
            headers["Cookie"] = self.soap_cookie
        try:
            response = await asyncio.wait_for(request_text_via_validated_url(
                self.endpoint + "/sdk", method="POST", payload=self._soap_envelope(body), headers=headers,
                timeout_seconds=12, label="vCenter SOAP API", verify_tls=self.verify_tls), timeout=18)
        except Exception:
            raise VsphereError("vCenter SOAP connection failed. Check DNS, HTTPS certificate trust and connectivity.") from None
        if not 200 <= response.status_code < 300:
            raise VsphereError("vCenter SOAP API rejected the request; check permissions and API version")
        try:
            root = ElementTree.fromstring(response.text)
        except (ElementTree.ParseError, DefusedXmlException):
            raise VsphereError("vCenter SOAP API returned invalid XML") from None
        if any(self._xml_local_name(node) == "Fault" for node in root.iter()):
            raise VsphereError("vCenter SOAP API returned a fault; check permissions and API version")
        if login:
            cookie = (response.set_cookie or "").split(";", 1)[0].strip()
            if not cookie.startswith("vmware_soap_session="):
                raise VsphereError("vCenter SOAP login did not return a session cookie")
            self.soap_cookie = cookie
        return root

    async def _soap_service_content(self):
        content = await self._soap_request(
            '<vim25:RetrieveServiceContent><vim25:_this type="ServiceInstance">ServiceInstance</vim25:_this>'
            '</vim25:RetrieveServiceContent>')
        refs = {}
        for node in content.iter():
            name = self._xml_local_name(node)
            if name in ("sessionManager", "customFieldsManager", "propertyCollector", "viewManager", "rootFolder") and (node.text or "").strip():
                refs[name] = _resource_id((node.text or "").strip())
            elif name == "about":
                self.api_type = self._xml_child_text(node, "apiType")
                self.vcenter_uuid = _uuid(self._xml_child_text(node, "instanceUuid")) if self.api_type == "VirtualCenter" else None
        if not all(key in refs for key in ("sessionManager", "propertyCollector")):
            raise VsphereError("VMware SOAP service content is incomplete")
        self.soap_manager = refs["sessionManager"]
        self.soap_custom_fields_manager = refs.get("customFieldsManager")
        self.soap_property_collector = refs["propertyCollector"]
        self.soap_view_manager = refs.get("viewManager")
        self.soap_root_folder = refs.get("rootFolder")

    async def soap_login(self):
        if self.soap_cookie:
            return
        if not self.soap_manager:
            await self._soap_service_content()
        await self._soap_request(
            '<vim25:Login><vim25:_this type="SessionManager">' + self.soap_manager + '</vim25:_this>'
            '<vim25:userName>' + _xml_escape(self.username) + '</vim25:userName>'
            '<vim25:password>' + _xml_escape(self.password) + '</vim25:password></vim25:Login>', login=True)

    async def soap_logout(self):
        if self.soap_cookie and self.soap_manager:
            try:
                await self._soap_request('<vim25:Logout><vim25:_this type="SessionManager">' + self.soap_manager +
                                         '</vim25:_this></vim25:Logout>')
            except VsphereError:
                pass
        self.soap_cookie = None

    async def _soap_property(self, object_type, object_id, path):
        root = await self._soap_request(
            '<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">' + self.soap_property_collector +
            '</vim25:_this><vim25:specSet><vim25:propSet><vim25:type>' + object_type + '</vim25:type><vim25:pathSet>' +
            path + '</vim25:pathSet></vim25:propSet><vim25:objectSet><vim25:obj type="' + object_type + '">' +
            object_id + '</vim25:obj></vim25:objectSet></vim25:specSet><vim25:options/></vim25:RetrievePropertiesEx>')
        values = []
        for prop in root.iter():
            if self._xml_local_name(prop) != "propSet" or self._xml_child_text(prop, "name") != path:
                continue
            values.extend(child for child in prop if self._xml_local_name(child) == "val")
        return values

    @classmethod
    def _soap_value_items(cls, values):
        """Unwrap SOAP array values while accepting single-value responses."""
        for value in values:
            if cls._xml_child_text(value, "key"):
                yield value
                continue
            for child in value:
                if cls._xml_child_text(child, "key"):
                    yield child

    async def _soap_custom_fields(self):
        if not self.soap_custom_fields_manager:
            return []
        fields = await self._soap_property("CustomFieldsManager", self.soap_custom_fields_manager, "field")
        result = []
        for field in self._soap_value_items(fields):
            key, name, managed_type = self._xml_child_text(field, "key"), self._xml_child_text(field, "name"), self._xml_child_text(field, "managedObjectType")
            if re.fullmatch(r"-?\d{1,10}", key) and name and managed_type in ("", "VirtualMachine"):
                result.append({"key": int(key), "name": name})
        return result

    async def _read_vm_attributes_soap(self, vm_id, selected):
        values = await self._soap_property("VirtualMachine", _resource_id(vm_id), "customValue")
        groups = defaultdict(list)
        for value in self._soap_value_items(values):
            key, text = self._xml_child_text(value, "key"), self._xml_child_text(value, "value")
            if re.fullmatch(r"-?\d{1,10}", key) and int(key) in selected:
                groups[int(key)].append(text[:2048])
        return {str(key): entries[0] for key, entries in groups.items() if len(entries) == 1}

    @classmethod
    def _soap_value(cls, element):
        """Decode only returned inventory XML, retaining explicit VM device types."""
        xsi_type = element.get("{http://www.w3.org/2001/XMLSchema-instance}type", "").split(":")[-1]
        children = list(element)
        if not children:
            value = (element.text or "").strip()
            if element.get("type"):
                return {"type": element.get("type"), "value": value}
            if xsi_type in ("int", "long", "short"):
                try:
                    return int(value)
                except ValueError:
                    return None
            if xsi_type == "boolean":
                return value == "true"
            return value
        if xsi_type.startswith("ArrayOf"):
            return [cls._soap_value(child) for child in children]
        result = {"_typeName": xsi_type} if xsi_type and xsi_type not in ("anyType",) else {}
        groups = defaultdict(list)
        for child in children:
            groups[cls._xml_local_name(child)].append(cls._soap_value(child))
        result.update({key: values[0] if len(values) == 1 else values for key, values in groups.items()})
        return result

    async def _soap_objects(self, properties, page_size=100):
        """Bounded PropertyCollector traversal with pagination and view cleanup."""
        if not self.soap_view_manager or not self.soap_root_folder:
            raise VsphereError("VMware SOAP inventory managers are unavailable")
        created = await self._soap_request(
            '<vim25:CreateContainerView><vim25:_this type="ViewManager">' + self.soap_view_manager +
            '</vim25:_this><vim25:container type="Folder">' + self.soap_root_folder + '</vim25:container>' +
            ''.join('<vim25:type>' + kind + '</vim25:type>' for kind in properties) +
            '<vim25:recursive>true</vim25:recursive></vim25:CreateContainerView>')
        refs = [node for node in created.iter() if self._xml_local_name(node) == "returnval"]
        if len(refs) != 1 or refs[0].get("type") != "ContainerView":
            raise VsphereError("VMware did not return an inventory view")
        view = _resource_id((refs[0].text or "").strip())
        token = None
        try:
            prop_sets = ''.join('<vim25:propSet><vim25:type>' + kind + '</vim25:type><vim25:all>false</vim25:all>' +
                ''.join('<vim25:pathSet>' + path + '</vim25:pathSet>' for path in paths) + '</vim25:propSet>'
                for kind, paths in properties.items())
            response = await self._soap_request(
                '<vim25:RetrievePropertiesEx><vim25:_this type="PropertyCollector">' + self.soap_property_collector +
                '</vim25:_this><vim25:specSet>' + prop_sets +
                '<vim25:objectSet><vim25:obj type="ContainerView">' + view + '</vim25:obj><vim25:skip>true</vim25:skip>'
                '<vim25:selectSet xsi:type="vim25:TraversalSpec"><vim25:name>inventoryView</vim25:name>'
                '<vim25:type>ContainerView</vim25:type><vim25:path>view</vim25:path><vim25:skip>false</vim25:skip>'
                '</vim25:selectSet></vim25:objectSet></vim25:specSet>'
                f'<vim25:options><vim25:maxObjects>{int(page_size)}</vim25:maxObjects></vim25:options></vim25:RetrievePropertiesEx>')
            objects, seen_tokens = {}, set()
            limit = MAX_VMS + MAX_HOSTS + MAX_NETWORKS + 1000
            while True:
                pages = [node for node in response.iter() if self._xml_local_name(node) == "returnval"]
                if len(pages) > 1:
                    raise VsphereError("Invalid VMware property collector response")
                page = pages[0] if pages else None
                token = self._xml_child_text(page, "token") if page is not None else ""
                for node in list(page) if page is not None else []:
                    if self._xml_local_name(node) != "objects":
                        continue
                    refs = [child for child in node if self._xml_local_name(child) == "obj"]
                    if len(refs) != 1:
                        raise VsphereError("Invalid VMware inventory object")
                    kind = refs[0].get("type")
                    if kind not in properties:
                        continue
                    identifier = _resource_id((refs[0].text or "").strip())
                    key = (kind, identifier)
                    if key in objects:
                        raise VsphereError("Duplicate VMware inventory object in paginated response")
                    values = {}
                    for prop in node:
                        if self._xml_local_name(prop) != "propSet":
                            continue
                        name = self._xml_child_text(prop, "name")
                        val = next((child for child in prop if self._xml_local_name(child) == "val"), None)
                        if name in properties[kind] and val is not None:
                            values[name] = self._soap_value(val)
                    objects[key] = values
                    if len(objects) > limit:
                        raise VsphereError("VMware SOAP inventory exceeds the configured safety limit")
                if not token:
                    return objects
                if len(token) > 4096 or token in seen_tokens or len(seen_tokens) > limit:
                    raise VsphereError("Invalid VMware property collector pagination token")
                seen_tokens.add(token)
                response = await self._soap_request(
                    '<vim25:ContinueRetrievePropertiesEx><vim25:_this type="PropertyCollector">' + self.soap_property_collector +
                    '</vim25:_this><vim25:token>' + _xml_escape(token) + '</vim25:token></vim25:ContinueRetrievePropertiesEx>')
        finally:
            if token:
                try:
                    await self._soap_request('<vim25:CancelRetrievePropertiesEx><vim25:_this type="PropertyCollector">' +
                        self.soap_property_collector + '</vim25:_this><vim25:token>' + _xml_escape(token) +
                        '</vim25:token></vim25:CancelRetrievePropertiesEx>')
                except VsphereError:
                    pass
            try:
                await self._soap_request('<vim25:DestroyView><vim25:_this type="ContainerView">' + view + '</vim25:_this></vim25:DestroyView>')
            except VsphereError:
                pass

    @staticmethod
    def _soap_devices(value):
        devices = value if isinstance(value, list) else [value] if isinstance(value, dict) else []
        result = []
        for item in devices:
            if not isinstance(item, dict):
                continue
            item = dict(item)
            for key in ("key", "capacityInKB", "capacityInBytes"):
                if isinstance(item.get(key), str) and re.fullmatch(r"\d{1,20}", item[key]):
                    item[key] = int(item[key])
            result.append(item)
        return result

    async def _collect_hardware(self, host_ids, warnings, vi_ready=False):
        """Hardware properties of hosts and VMs. Failures only cost these values."""
        hosts, disks, vms = {}, {}, {}
        try:
            await self.soap_login()
            objects = await self._soap_objects({"HostSystem": HOST_PROPERTIES}, page_size=10)
            hosts = {identifier: value for (_, identifier), value in objects.items()}
        except VsphereError:
            for identifier in host_ids if vi_ready else ():
                path = "/HostSystem/" + quote(identifier, safe="")
                summary, _ = await self._vi_request("GET", path + "/summary")
                hardware, _ = await self._vi_request("GET", path + "/hardware")
                summary, hardware = (item if isinstance(item, dict) else {} for item in (summary, hardware))
                config = summary.get("config") if isinstance(summary.get("config"), dict) else {}
                hosts[identifier] = {"summary.hardware": summary.get("hardware"), "config.product": config.get("product"),
                                     "hardware.systemInfo": hardware.get("systemInfo"), "hardware.biosInfo": hardware.get("biosInfo")}
        if host_ids and not any(host_hardware(value) for value in hosts.values()):
            warnings.append("Hardware of the ESXi hosts unavailable; check System.Read on the hosts")
        if self.soap_cookie:
            if "disks" in self.fields:
                try:
                    objects = await self._soap_objects({"HostSystem": HOST_DISK_PROPERTIES}, page_size=1)
                    disks = {identifier: host_disks(value.get(HOST_DISK_PROPERTIES[0])) for (_, identifier), value in objects.items()}
                except VsphereError:
                    warnings.append("Local disks of the ESXi hosts unavailable")
            try:
                objects = await self._soap_objects({"VirtualMachine": VM_PROPERTIES})
                vms = {identifier: value for (_, identifier), value in objects.items()}
            except VsphereError:
                warnings.append("VMware Tools version and full guest OS names unavailable")
        result = {}
        for identifier in host_ids:
            result[identifier] = host_hardware(hosts.get(identifier, {}))
            if disks.get(identifier):
                result[identifier]["disks"] = disks[identifier]
        return result, vms

    async def collect_soap(self):
        """Read standalone ESXi through the same inventory model as vCenter."""
        properties = {
            "HostSystem": ("name", "parent", "hardware.systemInfo.uuid", "runtime.connectionState", "runtime.powerState"),
            "VirtualMachine": ("name", "config.instanceUuid", "config.uuid", "config.hardware.numCPU", "config.hardware.memoryMB",
                "config.hardware.device", "runtime.host", "runtime.powerState", "config.guestFullName", "guest.net") +
                (("customValue",) if self.attribute_keys else ()),
            "Datacenter": ("name", "parent"), "ComputeResource": ("name", "parent"),
            "ClusterComputeResource": ("name", "parent"), "Folder": ("name", "parent"), "Network": ("name",),
        }
        raw = await self._soap_objects(properties)
        warnings = []
        hosts = {identifier: value for (kind, identifier), value in raw.items() if kind == "HostSystem"}
        vms = {identifier: value for (kind, identifier), value in raw.items() if kind == "VirtualMachine"}
        networks = [key for key in raw if key[0] == "Network"]
        if len(hosts) > MAX_HOSTS or len(vms) > MAX_VMS or len(networks) > MAX_NETWORKS:
            raise VsphereError("VMware SOAP inventory exceeds host, VM or network limits")
        scope = next((_uuid(item.get("hardware.systemInfo.uuid")) for item in hosts.values()
                      if _uuid(item.get("hardware.systemInfo.uuid"))), None)
        if self.api_type == "HostAgent" and len(hosts) != 1:
            raise VsphereError("Standalone ESXi must return exactly one accessible host")
        if self.api_type == "HostAgent" and not scope:
            warnings.append("ESXi host UUID unavailable; BIOS-UUID association and SYSID writeback are disabled")

        def parent_of(value):
            reference = value.get("parent")
            return (reference.get("type"), reference.get("value")) if isinstance(reference, dict) else None

        def topology(value):
            cluster, datacenter, seen = None, None, set()
            parent = parent_of(value)
            while parent and parent not in seen and len(seen) < 64:
                seen.add(parent)
                if parent[0] == "ClusterComputeResource":
                    cluster = parent[1]
                if parent[0] == "Datacenter":
                    datacenter = parent[1]
                    break
                parent = parent_of(raw.get(parent, {}))
            return cluster, datacenter

        host_facts, vm_facts = await self._collect_hardware(list(hosts), warnings)
        result, host_data = [], {}
        for identifier, value in hosts.items():
            cluster, datacenter = topology(value)
            item = {"kind": "host", "external_id": identifier, "name": _text(value.get("name")) or identifier,
                    "connection_state": _text(value.get("runtime.connectionState")).upper(),
                    "power_state": {"poweredOn": "POWERED_ON", "poweredOff": "POWERED_OFF", "standBy": "STANDBY"}.get(value.get("runtime.powerState"), "UNKNOWN"),
                    "cluster_id": cluster, "datacenter_id": datacenter, "endpoint_uuid": scope, "endpoint_type": self.api_type,
                    **host_facts.get(identifier, {})}
            host_data[identifier] = item
            result.append(item)
        for identifier, value in vms.items():
            devices = self._soap_devices(value.get("config.hardware.device"))
            macs = sorted({mac for device in devices if (mac := _mac(device.get("macAddress")))})
            ips = set()
            guest_nets = value.get("guest.net", [])
            for nic in guest_nets if isinstance(guest_nets, list) else [guest_nets]:
                if not isinstance(nic, dict) or _mac(nic.get("macAddress")) not in macs:
                    continue
                addresses = nic.get("ipAddress", [])
                for address in addresses if isinstance(addresses, list) else [addresses]:
                    if ip := _ip(address):
                        ips.add(ip)
            host_ref = value.get("runtime.host")
            host_id = host_ref.get("value") if isinstance(host_ref, dict) and host_ref.get("type") == "HostSystem" else None
            host = host_data.get(host_id, {})
            attrs = defaultdict(list)
            custom = value.get("customValue", [])
            for attr in custom if isinstance(custom, list) else [custom]:
                if isinstance(attr, dict) and re.fullmatch(r"-?\d{1,10}", str(attr.get("key", ""))):
                    key = int(attr["key"])
                    if key in self.attribute_keys and isinstance(attr.get("value"), str):
                        attrs[str(key)].append(attr["value"][:2048])
            def number(key):
                val = value.get(key)
                return int(val) if isinstance(val, (str, int)) and not isinstance(val, bool) and re.fullmatch(r"\d{1,12}", str(val)) else None
            result.append({"kind": "vm", "external_id": identifier, "name": _text(value.get("name")) or identifier,
                "instance_uuid": _uuid(value.get("config.instanceUuid")), "bios_uuid": _uuid(value.get("config.uuid")),
                "vcenter_uuid": self.vcenter_uuid, "endpoint_uuid": scope, "endpoint_type": self.api_type,
                "host_id": host_id, "cluster_id": host.get("cluster_id"), "datacenter_id": host.get("datacenter_id"),
                "power_state": {"poweredOn": "POWERED_ON", "poweredOff": "POWERED_OFF", "suspended": "SUSPENDED"}.get(value.get("runtime.powerState"), "UNKNOWN"),
                **_guest_os_fields(vm_facts.get(identifier, {}), value.get("config.guestFullName")),
                "hardware": vm_hardware({}, devices, {**vm_facts.get(identifier, {}), "config.hardware.numCPU": number("config.hardware.numCPU")}, {}), "macs": macs, "ips": sorted(ips, key=lambda val: (":" in val, val)),
                "cpu_count": number("config.hardware.numCPU"), "memory_size_mib": number("config.hardware.memoryMB"),
                "disks": disk_inventory({}, {"hardware": {"device": devices}}) if "disks" in self.fields else [],
                "attributes": {key: values[0] for key, values in attrs.items() if len(values) == 1}})
        for (kind, identifier), value in raw.items():
            mapped = {"Datacenter": "datacenter", "ClusterComputeResource": "cluster", "Network": "network"}.get(kind)
            if mapped:
                item = {"kind": mapped, "external_id": identifier, "name": _text(value.get("name")) or identifier}
                if mapped == "cluster":
                    item["datacenter_id"] = topology(value)[1]
                result.append(item)
        if self.tag_categories:
            warnings.append("Tag category mappings apply to vCenter; standalone ESXi has no CIS tagging service")
        self._diagnose("info", "Standalone ESXi inventory collected", hosts=len(hosts), vms=len(vms))
        return result, warnings

    @staticmethod
    def _tag_id(value):
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", value):
            raise VsphereError("vCenter returned an invalid tag identifier")
        return value

    async def _tag_category(self, identifier):
        identifier = self._tag_id(identifier)
        value = await self._request("GET", "/api/cis/tagging/category/" + quote(identifier, safe=""))
        if not isinstance(value, dict) or not isinstance(value.get("name"), str) or not value["name"].strip():
            raise VsphereError("vCenter returned invalid tag category metadata")
        if value.get("cardinality") not in ("SINGLE", "MULTIPLE"):
            raise VsphereError("vCenter returned an invalid tag category cardinality")
        return {"id": identifier, "name": _text(value["name"]), "cardinality": value["cardinality"]}

    async def list_tag_categories(self):
        await self.login()
        try:
            if self.api_type == "HostAgent":
                return []
            identifiers = await self._request("GET", "/api/cis/tagging/category")
            if not isinstance(identifiers, list) or len(identifiers) > MAX_TAG_CATEGORIES:
                raise VsphereError("Invalid or oversized tag category inventory")
            semaphore = asyncio.Semaphore(10)
            async def get(identifier):
                async with semaphore:
                    return await self._tag_category(identifier)
            categories = []
            # Batches keep every child awaited before session cleanup, even
            # when a permission/error response interrupts a later category.
            for start in range(0, len(identifiers), 10):
                results = await asyncio.gather(*(get(identifier) for identifier in identifiers[start:start + 10]), return_exceptions=True)
                failure = next((value for value in results if isinstance(value, BaseException)), None)
                if failure:
                    raise failure
                categories.extend(results)
            return [{"key": "tag:" + item["id"], "name": item["name"], "cardinality": item["cardinality"]}
                    for item in sorted(categories, key=lambda value: (value["name"].casefold(), value["id"]))]
        finally:
            await self.logout()

    async def _collect_tags(self, vm_ids):
        """Use read-only batch association queries, then resolve stable IDs."""
        attached = {identifier: [] for identifier in vm_ids}
        for start in range(0, len(vm_ids), 100):
            batch = vm_ids[start:start + 100]
            response = await self._request("POST", "/api/cis/tagging/tag-association?action=list-attached-tags-on-objects",
                payload={"object_ids": [{"type": "VirtualMachine", "id": identifier} for identifier in batch]})
            if not isinstance(response, list) or len(response) > len(batch):
                raise VsphereError("Invalid tag association response")
            seen = set()
            for item in response:
                reference = item.get("object_id") if isinstance(item, dict) else None
                identifier = reference.get("id") if isinstance(reference, dict) else None
                if not isinstance(reference, dict) or reference.get("type") != "VirtualMachine" or identifier not in batch or identifier in seen:
                    raise VsphereError("Conflicting tag association identity")
                tags = item.get("tag_ids")
                if not isinstance(tags, list) or len(tags) > MAX_TAGS:
                    raise VsphereError("Invalid or oversized VM tag list")
                attached[identifier] = list(dict.fromkeys(self._tag_id(tag) for tag in tags))
                seen.add(identifier)
            if seen != set(batch):
                raise VsphereError("Incomplete tag association snapshot")
        tag_ids = sorted({tag for tags in attached.values() for tag in tags})
        if len(tag_ids) > MAX_TAGS:
            raise VsphereError("vCenter tag inventory exceeds the safety limit")
        tags = {}
        async def get_tag(identifier):
            value = await self._request("GET", "/api/cis/tagging/tag/" + quote(identifier, safe=""))
            if not isinstance(value, dict) or not isinstance(value.get("name"), str) or not value["name"].strip():
                raise VsphereError("Invalid tag metadata")
            return identifier, {"id": identifier, "name": _text(value["name"]), "category_id": self._tag_id(value.get("category_id"))}
        for start in range(0, len(tag_ids), 10):
            results = await asyncio.gather(*(get_tag(identifier) for identifier in tag_ids[start:start + 10]), return_exceptions=True)
            failure = next((value for value in results if isinstance(value, BaseException)), None)
            if failure:
                raise failure
            tags.update(results)
        category_ids = sorted({tag["category_id"] for tag in tags.values()})
        if len(category_ids) > MAX_TAG_CATEGORIES:
            raise VsphereError("vCenter tag category inventory exceeds the safety limit")
        categories = {}
        for start in range(0, len(category_ids), 10):
            results = await asyncio.gather(*(self._tag_category(identifier) for identifier in category_ids[start:start + 10]), return_exceptions=True)
            failure = next((value for value in results if isinstance(value, BaseException)), None)
            if failure:
                raise failure
            categories.update({value["id"]: value for value in results})
        result = {}
        for identifier, ids in attached.items():
            records = [{**tags[tag], "category": categories[tags[tag]["category_id"]]["name"]} for tag in ids]
            records.sort(key=lambda tag: (tag["category"].casefold(), tag["name"].casefold(), tag["id"]))
            attrs = {}
            for category in self.tag_categories:
                values = [tag["name"] for tag in records if tag["category_id"] == category]
                # Do not silently flatten a violated SINGLE category or clear
                # a device field on a missing/unreadable upstream value.
                if values and (categories[category]["cardinality"] != "SINGLE" or len(values) == 1):
                    attrs["tag:" + category] = "; ".join(values)
            result[identifier] = (records if "tags" in self.fields else [], attrs)
        return result

    def _diagnose(self, level, message, **details):
        if self.diagnostic:
            self.diagnostic(level, message, details)

    async def _request(self, method, path, login=False, optional=False, payload=None):
        headers = {}
        if login:
            headers["Content-Length"] = "0"
            credentials = f"{self.username}:{self.password}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(credentials).decode("ascii")
        elif self.session:
            headers["vmware-api-session-id"] = self.session
        try:
            response = await asyncio.wait_for(
                request_json_via_validated_url(self.endpoint + path, method=method,
                    payload=payload, headers=headers, timeout_seconds=12, label="vCenter HTTPS API", verify_tls=self.verify_tls),
                timeout=18,
            )
        except Exception:
            self._diagnose("error", "vCenter HTTPS request failed", method=method, operation="session" if login else "inventory")
            # Never pass exception text or HTTP response bodies containing credentials.
            raise VsphereError("vCenter connection failed. Check DNS, HTTPS certificate trust and connectivity.") from None
        if optional and response.status_code in (403, 404, 503):
            return None
        if not 200 <= response.status_code < 300:
            self._diagnose("error", "vCenter API request rejected", method=method, status_code=response.status_code,
                           operation="session" if login else "inventory")
            raise VsphereHttpError(response.status_code)
        if not response.text.strip():
            return None
        try:
            return json.loads(response.text)
        except ValueError:
            raise VsphereError("vCenter returned invalid JSON") from None

    async def login(self):
        try:
            token = await self._request("POST", "/api/session", login=True)
        except VsphereHttpError as exc:
            if exc.status_code not in (404, 405, 501):
                raise
            await self._soap_service_content()
            if self.api_type != "HostAgent":
                raise exc
            await self.soap_login()
            self._diagnose("info", "Standalone ESXi SOAP session established")
            return
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,512}", token):
            raise VsphereError("vCenter did not return a valid session token")
        self.session = token
        self.api_type = "VirtualCenter"
        self._diagnose("info", "vCenter REST session established")

    async def logout(self):
        await self.soap_logout()
        if self.session:
            try:
                await self._request("DELETE", "/api/session")
            except VsphereError:
                pass
            finally:
                self.session = None

    async def _vi_request(self, method, path, payload=None):
        headers = {"vmware-api-session-id": self.vi_session} if self.vi_session else {}
        try:
            response = await asyncio.wait_for(
                request_json_via_validated_url(self.endpoint + VI_PATH + path, method=method,
                    payload=payload, headers=headers, timeout_seconds=12, label="vCenter VI/JSON API",
                    verify_tls=self.verify_tls), timeout=18)
            if not 200 <= response.status_code < 300:
                return None, None
            data = json.loads(response.text) if response.text.strip() else None
            return data, response.vmware_session_id
        except Exception:
            return None, None

    async def vi_login(self):
        content, _ = await self._vi_request("GET", "/ServiceInstance/ServiceInstance/content")
        if not isinstance(content, dict):
            return False
        manager = content.get("sessionManager") or {}
        custom_manager = content.get("customFieldsManager") or {}
        if isinstance(custom_manager, dict) and isinstance(custom_manager.get("value"), str) and ID_PATTERN.fullmatch(custom_manager["value"]):
            self.custom_fields_manager = custom_manager["value"]
        about = content.get("about") or {}
        if isinstance(about, dict):
            self.vcenter_uuid = _uuid(about.get("instanceUuid"))
            if about.get("apiType") in ("VirtualCenter", "HostAgent"):
                self.api_type = about["apiType"]
        try:
            self.vi_manager = _resource_id(manager.get("value") if isinstance(manager, dict) else None)
        except VsphereError:
            return False
        _, token = await self._vi_request("POST", "/SessionManager/" + quote(self.vi_manager, safe="") + "/Login",
                                          {"userName": self.username, "password": self.password})
        if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,512}", token):
            return False
        self.vi_session = token
        return True

    async def vi_logout(self):
        if self.vi_session and self.vi_manager:
            try:
                await self._vi_request("POST", "/SessionManager/" + quote(self.vi_manager, safe="") + "/Logout", {})
            finally:
                self.vi_session = None

    async def _custom_fields(self):
        if not self.custom_fields_manager:
            raise VsphereError("CustomFieldsManager unavailable")
        path = "/CustomFieldsManager/" + quote(_resource_id(self.custom_fields_manager), safe="")
        fields, _ = await self._vi_request("GET", path + "/field")
        if not isinstance(fields, list):
            raise VsphereError("Could not read vCenter custom attributes; check permissions")
        return [{"key": f["key"], "name": f["name"]} for f in fields
                if isinstance(f, dict) and type(f.get("key")) is int
                and isinstance(f.get("name"), str) and f["name"]
                and f.get("managedObjectType") in (None, "", "VirtualMachine")]

    async def _read_vm_attributes_vi(self, vm_id, selected):
        path = "/VirtualMachine/" + quote(_resource_id(vm_id), safe="")
        raw, _ = await self._vi_request("GET", path + "/customValue")
        if not isinstance(raw, list):
            raw, _ = await self._vi_request("GET", path + "/value")
        if not isinstance(raw, list):
            summary, _ = await self._vi_request("GET", path + "/summary")
            raw = summary.get("customValue") if isinstance(summary, dict) else None
        if not isinstance(raw, list):
            return None
        groups = defaultdict(list)
        for item in raw:
            if isinstance(item, dict) and type(item.get("key")) is int and item["key"] in selected and isinstance(item.get("value"), str):
                groups[item["key"]].append(item["value"][:2048])
        return {str(key): values[0] for key, values in groups.items() if len(values) == 1}

    async def _read_vm_attributes(self, vm_id, selected):
        if self.custom_attribute_read_method == "soap":
            return await self._read_vm_attributes_soap(vm_id, selected)
        return await self._read_vm_attributes_vi(vm_id, selected)

    async def list_custom_fields(self):
        if self.custom_attribute_read_method == "soap":
            try:
                await self.soap_login()
                return await self._soap_custom_fields()
            finally:
                await self.soap_logout()
        try:
            if not await self.vi_login():
                await self.soap_login()
                return await self._soap_custom_fields()
            return await self._custom_fields()
        finally:
            await self.vi_logout()
            await self.soap_logout()

    async def write_sysid_custom_field(self, vm_id, instance_uuid, sysid, key, vcenter_uuid=None, identity_kind="instance", endpoint_uuid=None):
        if not _uuid(instance_uuid) or identity_kind not in ("instance", "bios") or type(key) is not int or not isinstance(sysid, str) or not ID_PATTERN.fullmatch(sysid):
            raise VsphereError("Invalid VM identity, field key or SYSID")
        if identity_kind == "bios" and not _uuid(endpoint_uuid):
            raise VsphereError("ESXi host identity is required for BIOS-UUID writeback")
        vm_id = _resource_id(vm_id)
        path = "/VirtualMachine/" + quote(vm_id, safe="")
        try:
            if endpoint_uuid is not None or not await self.vi_login() or self.api_type == "HostAgent":
                return await self._write_sysid_custom_field_soap(vm_id, instance_uuid, sysid, key,
                                                               vcenter_uuid, identity_kind, endpoint_uuid)
            if vcenter_uuid and _uuid(vcenter_uuid) != self.vcenter_uuid:
                raise VsphereError("vCenter identity changed; writeback refused")
            config, _ = await self._vi_request("GET", path + "/config")
            if not isinstance(config, dict) or _uuid(config.get("instanceUuid" if identity_kind == "instance" else "uuid")) != _uuid(instance_uuid):
                raise VsphereError("VM identity changed or could not be verified")
            if key not in {f["key"] for f in await self._custom_fields()}:
                raise VsphereError("Configured custom attribute is not available for VMs")
            values, _ = await self._vi_request("GET", path + "/customValue")
            if not isinstance(values, list):
                raise VsphereError("Could not read existing custom attributes")
            current = [v.get("value") for v in values if isinstance(v, dict) and v.get("key") == key]
            if current == [sysid]:
                return "unchanged"
            if any(v not in (None, "") for v in current):
                raise VsphereError("Target custom attribute already contains a different value; refusing overwrite")
            manager = "/CustomFieldsManager/" + quote(_resource_id(self.custom_fields_manager), safe="")
            await self._vi_request("POST", manager + "/SetField",
                                   {"entity": {"type": "VirtualMachine", "value": vm_id}, "key": key, "value": sysid})
            values, _ = await self._vi_request("GET", path + "/customValue")
            if not isinstance(values, list) or not any(isinstance(v, dict) and v.get("key") == key and v.get("value") == sysid for v in values):
                raise VsphereError("Custom attribute write could not be verified")
            return "updated"
        finally:
            await self.vi_logout()
            await self.soap_logout()

    async def _write_sysid_custom_field_soap(self, vm_id, identity, sysid, key, vcenter_uuid, identity_kind, endpoint_uuid):
        await self.soap_login()
        if vcenter_uuid and self.vcenter_uuid != _uuid(vcenter_uuid):
            raise VsphereError("vCenter identity changed; writeback refused")
        if (endpoint_uuid is not None or identity_kind == "bios") and self.api_type != "HostAgent":
            raise VsphereError("ESXi endpoint type changed; writeback refused")
        if self.api_type == "HostAgent":
            if not _uuid(endpoint_uuid):
                raise VsphereError("ESXi host identity unavailable; writeback refused")
            hosts = await self._soap_objects({"HostSystem": ("hardware.systemInfo.uuid",)})
            current = [_uuid(value.get("hardware.systemInfo.uuid")) for value in hosts.values()]
            if current != [_uuid(endpoint_uuid)]:
                raise VsphereError("ESXi host identity changed; writeback refused")
        values = await self._soap_property("VirtualMachine", vm_id,
            "config.instanceUuid" if identity_kind == "instance" else "config.uuid")
        if len(values) != 1 or _uuid(values[0].text) != _uuid(identity):
            raise VsphereError("VM identity changed or could not be verified")
        if key not in {field["key"] for field in await self._soap_custom_fields()}:
            raise VsphereError("Configured custom attribute is not available for VMs")
        # Inspect duplicates explicitly before allowing a write.
        values = await self._soap_property("VirtualMachine", vm_id, "customValue")
        if not values:
            raise VsphereError("Could not read existing custom attributes; writeback refused")
        current = [self._xml_child_text(value, "value") for value in self._soap_value_items(values)
                   if self._xml_child_text(value, "key") == str(key)]
        if current == [sysid]:
            return "unchanged"
        if len(current) > 1 or any(value for value in current):
            raise VsphereError("Target custom attribute already contains a different or ambiguous value; refusing overwrite")
        await self._soap_request('<vim25:SetField><vim25:_this type="CustomFieldsManager">' + self.soap_custom_fields_manager +
            '</vim25:_this><vim25:entity type="VirtualMachine">' + vm_id + '</vim25:entity><vim25:key>' + str(key) +
            '</vim25:key><vim25:value>' + _xml_escape(sysid) + '</vim25:value></vim25:SetField>')
        verified = await self._read_vm_attributes_soap(vm_id, {key})
        if verified.get(str(key)) != sysid:
            raise VsphereError("Custom attribute write could not be verified")
        return "updated"

    async def write_sysid_annotation(self, vm_id, instance_uuid, sysid):
        """Guard against reused VM references and concurrent annotation edits."""
        if not _uuid(instance_uuid):
            raise VsphereError("VM instance UUID unavailable; writeback refused")
        path = "/VirtualMachine/" + quote(_resource_id(vm_id), safe="")
        try:
            if not await self.vi_login():
                raise VsphereError("SYSID writeback requires vCenter 8.0 Update 1 or newer and appropriate permissions")
            config, _ = await self._vi_request("GET", path + "/config")
            if not isinstance(config, dict) or _uuid(config.get("instanceUuid")) != _uuid(instance_uuid):
                raise VsphereError("VM identity changed or could not be verified")
            version = config.get("changeVersion")
            old = config.get("annotation", "")
            if not isinstance(version, str) or not version or not isinstance(old, str):
                raise VsphereError("VM annotation or configuration version unavailable")
            new = sysid_annotation(old, sysid)
            if new == old:
                return "unchanged"
            task, _ = await self._vi_request("POST", path + "/ReconfigVM_Task",
                                              {"spec": {"changeVersion": version, "annotation": new}})
            if not isinstance(task, dict) or task.get("type") != "Task":
                raise VsphereError("VM annotation update rejected; check annotation permission")
            task_path = "/Task/" + quote(_resource_id(task.get("value")), safe="") + "/info"
            async def wait_for_task():
                while True:
                    info, _ = await self._vi_request("GET", task_path)
                    if not isinstance(info, dict) or info.get("state") not in ("queued", "running", "success", "error"):
                        raise VsphereError("VM annotation task result unavailable")
                    if info["state"] == "error":
                        raise VsphereError("VM annotation task failed")
                    if info["state"] == "success":
                        return
                    await asyncio.sleep(1)
            await asyncio.wait_for(wait_for_task(), timeout=25)
            return "updated"
        finally:
            await self.vi_logout()

    async def hosts(self):
        if self.api_type == "HostAgent":
            objects = await self._soap_objects({"HostSystem": ("name",)})
            if len(objects) != 1:
                raise VsphereError("Standalone ESXi must return exactly one accessible host")
            return [{"host": identifier, "name": value.get("name", identifier)} for (_, identifier), value in objects.items()]
        data = await self._request("GET", "/api/vcenter/host")
        if not isinstance(data, list) or len(data) > MAX_HOSTS:
            raise VsphereError("Invalid or oversized host inventory (maximum 100 hosts)")
        return data

    async def test(self):
        await self.login()
        try:
            return {"ok": True, "host_count": len(await self.hosts()), "endpoint_type": self.api_type}
        finally:
            await self.logout()

    async def collect(self):
        # Ensure siblings stop before logging out when one request fails.
        async def gather_all(*coroutines):
            tasks = [asyncio.create_task(c) for c in coroutines]
            try:
                return await asyncio.gather(*tasks)
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)

        await self.login()
        try:
            if self.api_type == "HostAgent":
                return await self.collect_soap()
            hosts = {}
            for h in await self.hosts():
                if not isinstance(h, dict):
                    raise VsphereError("Invalid host inventory")
                hid = _resource_id(h.get("host"))
                hosts[hid] = {"kind": "host", "external_id": hid, "name": _text(h.get("name")) or hid,
                              "connection_state": _text(h.get("connection_state")),
                              "power_state": _text(h.get("power_state"))}
            # Global list catches unassigned VMs. Query per host to establish
            # placement; VM list summaries do not contain the host identifier.
            self._diagnose("info", "ESXi hosts collected", count=len(hosts))
            warnings = []
            try:
                summary = await self._request("GET", "/api/vcenter/vm")
            except VsphereError:
                summary = None
                warnings.append("Global VM listing unavailable; using host-scoped VM lists")
                self._diagnose("warning", "Global VM listing unavailable; trying host-scoped lists")
            summary = lower_keys(summary)
            if summary is not None and (not isinstance(summary, list) or len(summary) > MAX_VMS):
                raise VsphereError(f"Invalid or oversized VM inventory (maximum {MAX_VMS} VMs)")
            self._diagnose("info", "Global VM listing processed", count=len(summary or []))
            semaphore = asyncio.Semaphore(10)

            async def get(path, optional=False):
                async with semaphore:
                    return await self._request("GET", path, optional=optional)

            async def placement(hid):
                data = await get("/api/vcenter/vm?" + urlencode({"hosts": hid}))
                if not isinstance(data, list) or len(data) > MAX_VMS:
                    raise VsphereError("Invalid host VM inventory")
                return hid, lower_keys(data)
            topology = {}

            async def topology_list(kind, query=""):
                data = await get("/api/vcenter/" + kind + query, optional=True)
                if data is None:
                    warnings.append("Topology unavailable: " + kind)
                    return []
                if not isinstance(data, list) or len(data) > (MAX_NETWORKS if kind == "network" else MAX_HOSTS) or any(not isinstance(x, dict) for x in data):
                    raise VsphereError("Invalid or oversized topology inventory")
                return data

            for kind in ("datacenter", "cluster", "network"):
                for item in await topology_list(kind):
                    key = _resource_id(item.get(kind))
                    topology[(kind, key)] = {"kind": kind, "external_id": key, "name": _text(item.get("name")) or key}
                    if kind == "network":
                        topology[(kind, key)]["network_type"] = _text(item.get("type"))

            self._diagnose("info", "Topology collected", **{kind: sum(k == kind for k, _ in topology) for kind in ("datacenter", "cluster", "network")})

            async def membership(kind, key):
                query = "?" + urlencode({kind + "s": key})
                members = await topology_list("host", query)
                clusters = await topology_list("cluster", query) if kind == "datacenter" else []
                return kind, key, members, clusters

            member_index = defaultdict(set)
            cluster_index = defaultdict(set)
            for kind, key, members, clusters in await gather_all(*(membership(k, v) for k, v in topology if k != "network")):
                for member in members:
                    member_index[(_resource_id(member.get("host")), kind)].add(key)
                for cluster in clusters:
                    cluster_index[_resource_id(cluster.get("cluster"))].add(key)

            def unique(values):
                return next(iter(values)) if len(values) == 1 else None

            for (kind, key), item in topology.items():
                if kind == "cluster":
                    item["datacenter_id"] = unique(cluster_index[key])
            for hid, host in hosts.items():
                host["cluster_id"] = unique(member_index[(hid, "cluster")])
                host["datacenter_id"] = unique(member_index[(hid, "datacenter")])
            needs_vi = "disks" in self.fields or (self.attribute_keys and self.custom_attribute_read_method == "vi_json")
            vi_ready = await self.vi_login() if needs_vi else False
            soap_disks = {}
            if not vi_ready and "disks" in self.fields:
                try:
                    await self.soap_login()
                    soap_objects = await self._soap_objects({"VirtualMachine": ("config.hardware.device",)})
                    soap_disks = {identifier: {"hardware": {"device": self._soap_devices(value.get("config.hardware.device"))}}
                                  for (_, identifier), value in soap_objects.items()}
                except VsphereError:
                    warnings.append("Disk UUID enrichment unavailable through VI/JSON and SOAP; REST disk inventory retained")
            host_facts, vm_facts = await self._collect_hardware(list(hosts), warnings, vi_ready)
            for hid, host in hosts.items():
                host.update(host_facts.get(hid, {}))
            network_names = {key: item["name"] for (kind, key), item in topology.items() if kind == "network"}
            selected_attributes = set()
            if self.attribute_keys:
                if self.custom_attribute_read_method == "soap" or not vi_ready:
                    try:
                        await self.soap_login()
                        selected_attributes = self.attribute_keys & {field["key"] for field in await self._soap_custom_fields()}
                    except VsphereError:
                        warnings.append("VM custom attribute definitions unavailable")
                    else:
                        if selected_attributes != self.attribute_keys:
                            warnings.append("One or more configured VM custom attributes are unavailable")
                elif vi_ready:
                    try:
                        selected_attributes = self.attribute_keys & {field["key"] for field in await self._custom_fields()}
                    except VsphereError:
                        warnings.append("VM custom attribute definitions unavailable")
                    else:
                        if selected_attributes != self.attribute_keys:
                            warnings.append("One or more configured VM custom attributes are unavailable")
                else:
                    warnings.append("VM custom attributes require VI/JSON access")

            placements = defaultdict(set)
            vm_index = {}
            for vm in summary or []:
                if not isinstance(vm, dict):
                    raise VsphereError("Invalid VM inventory")
                vid = _resource_id(vm.get("vm"))
                if vid in vm_index:
                    raise VsphereError("vCenter returned duplicate VM identifiers")
                vm_index[vid] = vm
            for hid, host_vms in await gather_all(*(placement(hid) for hid in hosts)):
                for vm in host_vms:
                    if not isinstance(vm, dict):
                        raise VsphereError("Invalid host VM inventory")
                    vid = _resource_id(vm.get("vm"))
                    placements[vid].add(hid)
                    vm_index.setdefault(vid, vm)
            if len(vm_index) > MAX_VMS:
                raise VsphereError(f"VM inventory exceeds {MAX_VMS} VMs")
            summary = list(vm_index.values())
            self._diagnose("info", "Host-scoped VM inventory collected; fetching VM details", count=len(summary))
            async def details(vm):
                if not isinstance(vm, dict):
                    raise VsphereError("Invalid VM inventory")
                vid = _resource_id(vm.get("vm"))
                path = "/api/vcenter/vm/" + quote(vid, safe="")
                detail = lower_keys(await get(path, optional=True))
                if not isinstance(detail, dict):
                    warnings.append("VM details unavailable: " + vid)
                    detail = {}
                identity = detail.get("identity") or {}
                if not isinstance(identity, dict):
                    identity = {}
                nics = detail.get("nics") or {}
                hardware_macs = sorted({m for nic in nics.values() if isinstance(nic, dict)
                                        if (m := _mac(nic.get("mac_address")))}) if isinstance(nics, dict) else []
                ips = set()
                guest_nets = await get(path + "/guest/networking/interfaces", optional=True)
                if isinstance(guest_nets, list):
                    for nic in guest_nets:
                        if not isinstance(nic, dict) or _mac(nic.get("mac_address")) not in hardware_macs:
                            continue
                        ip_info = nic.get("ip") or {}
                        for entry in ip_info.get("ip_addresses", []) if isinstance(ip_info, dict) else []:
                            if isinstance(entry, dict) and (addr := _ip(entry.get("ip_address"))):
                                ips.add(addr)
                placement_ids = placements.get(vid, set())
                host_id = unique(placement_ids)
                host = hosts.get(host_id, {})
                disks, vi_config = [], None
                if "disks" in self.fields:
                    vi_config = soap_disks.get(vid)
                    if vi_ready:
                        async with semaphore:
                            vi_config, _ = await self._vi_request("GET", "/VirtualMachine/" + quote(vid, safe="") + "/config")
                        if not isinstance(vi_config, dict):
                            warnings.append("Disk UUID metadata unavailable: " + vid)
                    disks = disk_inventory(detail.get("disks"), vi_config)
                facts = vm_facts.get(vid, {})
                guest_identity = None
                if ("guest_os" in self.fields and vm.get("power_state") == "POWERED_ON"
                        and not vmware_os_title(facts.get("guest.guestFullName"))):
                    # Some vCenters allow the guest REST API but not the SOAP
                    # property collector. A failed optional lookup must not
                    # prevent the rest of the VM inventory from being recorded.
                    try:
                        guest_identity = await get(path + "/guest/identity", optional=True)
                    except VsphereError:
                        pass
                config = vi_config if isinstance(vi_config, dict) else {}
                devices = config.get("hardware", {}).get("device") if isinstance(config.get("hardware"), dict) else None
                cpu, memory = (detail.get(key) if isinstance(detail.get(key), dict) else {} for key in ("cpu", "memory"))
                attributes = {}
                if selected_attributes:
                    async with semaphore:
                        values = await (self._read_vm_attributes_soap(vid, selected_attributes)
                                        if not vi_ready else self._read_vm_attributes(vid, selected_attributes))
                    if values is None:
                        warnings.append("VM custom attributes unavailable: " + vid)
                    else:
                        attributes = values
                return {"kind": "vm", "external_id": vid, "name": _text(vm.get("name")) or vid,
                        "attributes": attributes,
                        "instance_uuid": _uuid(identity.get("instance_uuid")),
                        "bios_uuid": _uuid(identity.get("bios_uuid")),
                        "host_id": host_id, "cluster_id": host.get("cluster_id"), "datacenter_id": host.get("datacenter_id"),
                        "vcenter_uuid": self.vcenter_uuid, "disks": disks,
                        "power_state": _text(vm.get("power_state")),
                        **_guest_os_fields(facts, detail.get("guest_os"), guest_identity),
                        "macs": hardware_macs, "ips": sorted(ips, key=lambda v: (":" in v, v)),
                        "hardware": vm_hardware(detail, devices, facts, network_names),
                        "cpu_count": _number(vm.get("cpu_count")) or _number(cpu.get("count")) or _number(facts.get("config.hardware.numCPU")),
                        "memory_size_mib": _number(vm.get("memory_size_mib")) or _number(memory.get("size_mib")) or _number(facts.get("config.hardware.memoryMB"))}

            vms = await gather_all(*(details(vm) for vm in summary))
            if "tags" in self.fields or self.tag_categories:
                try:
                    tags = await self._collect_tags([vm["external_id"] for vm in vms])
                    for vm in vms:
                        vm["tags"], attributes = tags[vm["external_id"]]
                        vm["attributes"].update(attributes)
                except VsphereError:
                    warnings.append("vCenter tags unavailable or incomplete; check tag read permissions")
            if len({v["external_id"] for v in vms}) != len(vms):
                raise VsphereError("vCenter returned duplicate VM identifiers")
            self._diagnose("info", "VM detail collection completed", count=len(vms), warning_count=len(warnings),
                           with_mac=sum(bool(v["macs"]) for v in vms), with_ip=sum(bool(v["ips"]) for v in vms),
                           with_memory=sum(bool(v["memory_size_mib"]) for v in vms),
                           hosts_with_hardware=sum(bool(h.get("hardware")) for h in hosts.values()), selected_attribute_count=len(selected_attributes), vms_with_attributes=sum(bool(v["attributes"]) for v in vms))
            return list(hosts.values()) + vms + list(topology.values()), warnings[:30]
        finally:
            try:
                await self.soap_logout()
            finally:
                try:
                    await self.vi_logout()
                finally:
                    await self.logout()


def reconcile_inventory(db: Session, connection_id: int, objects: list[dict], now: datetime):
    """Match by MAC, IP, exact hostname and prior UUID; preserve operator data."""
    existing = db.query(Device).all()
    mac_index = defaultdict(list)
    ip_index = defaultdict(list)
    name_index = defaultdict(list)
    for d in existing:
        if m := _mac(d.mac_address):
            mac_index[m].append(d)
        if d.ip_address:
            ip_index[d.ip_address].append(d)
        if d.hostname:
            name_index[d.hostname.casefold().rstrip(".")].append(d)
    old = {(r.kind, r.external_id): r for r in db.query(VsphereInventoryObject)
           .filter_by(connection_id=connection_id).all()}
    # Mark previous observations stale without deleting inventory or devices.
    for row in old.values():
        row.match_status = "stale"
    vm_mac_counts = Counter(m for item in objects if item["kind"] == "vm" for m in set(item.get("macs", [])))
    vm_uuid_counts = Counter(_vm_identity(item) for item in objects if item["kind"] == "vm" and _vm_identity(item))
    vm_ip_counts = Counter(ip for item in objects if item["kind"] == "vm" for ip in set(item.get("ips", [])))
    vm_name_counts = Counter(item["name"].casefold().rstrip(".") for item in objects if item["kind"] == "vm")
    rules = db.query(DeviceIgnoreRule).filter(DeviceIgnoreRule.enabled.is_(True)).all()
    segments = db.query(Segment).all()
    host_matches = {}
    claimed = set()
    counts = Counter()

    def record(item, device, status):
        key = (item["kind"], item["external_id"])
        row = old.get(key)
        if row is None:
            row = VsphereInventoryObject(connection_id=connection_id, kind=key[0], external_id=key[1])
            db.add(row)
        previous_metadata = json.loads(row.metadata_json or "{}")
        same_identity = device and row.device_id == device.id and (key[0] != "vm" or (_vm_identity(item) and row.instance_uuid == _vm_identity(item)))
        if device and status in ("existing", "created"):
            if not same_identity:
                _vmware_change(db, device.id, "vsphere_inventory", None, item["name"], now, "VMware inventory linked")
            else:
                for field in ("name", "power_state", "host_id", "cluster_id", "datacenter_id", "cpu_count", "memory_size_mib", "guest_os", "macs", "ips", "disks", "tags"):
                    previous_value = previous_metadata.get(field)
                    if field not in item or item[field] in (None, "", [], {}) or previous_value == item[field]:
                        continue
                    # A value that was never read before is not a change.
                    if previous_value in (None, "") and field in ("cpu_count", "memory_size_mib", "guest_os", "macs", "ips", "disks"):
                        continue
                    if field == "disks" and same_disks(previous_value, item[field]):
                        continue
                    _vmware_change(db, device.id, "vsphere_" + field, previous_value, item[field], now)
                for field, old_value, new_value in hardware_changes(previous_metadata.get("hardware"), item.get("hardware")):
                    _vmware_change(db, device.id, "vsphere_" + field, old_value, new_value, now)
                for attribute, value in item.get("attributes", {}).items():
                    if value and previous_metadata.get("attributes", {}).get(attribute) != value:
                        # Attribute values may contain sensitive text. Record the change without copying it into history.
                        _vmware_change(db, device.id, "vsphere_attribute_" + attribute, "[previous value]" if attribute in previous_metadata.get("attributes", {}) else None, "[value changed]", now)
        row.name = item["name"]
        if device:
            row.device_id = device.id
        elif not (_vm_identity(item) and row.instance_uuid == _vm_identity(item)):
            row.device_id = None
        row.instance_uuid = _vm_identity(item)
        metadata = dict(item)
        if key[0] == "vm":
            # Keep the association's original scope even after a conflicting
            # scan. Otherwise a second scan of the replacement endpoint would
            # accept the conflict merely because the first replaced metadata.
            scope = (previous_metadata.get("_association_scope_uuid") or previous_metadata.get("endpoint_uuid")
                     or previous_metadata.get("vcenter_uuid") or item.get("endpoint_uuid") or item.get("vcenter_uuid"))
            if _uuid(scope):
                metadata["_association_scope_uuid"] = _uuid(scope)
                metadata["_association_scope_type"] = (previous_metadata.get("_association_scope_type")
                    or previous_metadata.get("endpoint_type") or item.get("endpoint_type") or "VirtualCenter")
        row.metadata_json = json.dumps(metadata, ensure_ascii=False)
        row.match_status = status
        row.observed_at = now
        counts[status] += 1

    for item in objects:
        if item["kind"] in ("cluster", "datacenter", "network"):
            record(item, None, "unmatched")

    for item in objects:
        if item["kind"] != "host":
            continue
        name = item["name"].casefold().rstrip(".")
        matches = [d for d in existing if name and name in (
            (d.hostname or "").casefold().rstrip("."), (d.ip_address or "").casefold())]
        if not matches:
            # The name in vCenter often differs from the DNS name. The
            # management adapter identifies the host, unless a VM uses the
            # same address (nested ESXi).
            for index, values, used in ((mac_index, item.get("macs", []), vm_mac_counts), (ip_index, item.get("ips", []), vm_ip_counts)):
                found = {d.id: d for value in values if not used[value] for d in index.get(value, [])}
                if found:
                    matches = list(found.values())
                    break
        d = matches[0] if len(matches) == 1 else None
        status = "ambiguous" if len(matches) > 1 else "unmatched"
        if d and not d.ignored and not d.is_archived:
            host_matches[item["external_id"]] = d
            claimed.add(d.id)
            status = "existing"
        elif d:
            status = "ignored"
            d = None
        record(item, d, status)

    for item in objects:
        if item["kind"] != "vm":
            continue
        macs = [m for m in item.get("macs", []) if _mac(m) == m]
        ips = item.get("ips", [])
        uid = _vm_identity(item)
        matches = {d.id: d for mac in macs for d in mac_index.get(mac, [])}
        ip_matches = {d.id: d for ip in ips for d in ip_index.get(ip, [])}
        name = item["name"].casefold().rstrip(".")
        name_matches = {d.id: d for d in name_index.get(name, [])} if name else {}
        previous = old.get(("vm", item["external_id"]))
        previous_metadata = json.loads(previous.metadata_json or "{}") if previous else {}
        previous_scope = (previous_metadata.get("_association_scope_uuid")
                          or previous_metadata.get("endpoint_uuid") or previous_metadata.get("vcenter_uuid"))
        current_scope = item.get("endpoint_uuid") or item.get("vcenter_uuid")
        esxi_scope = (previous_metadata.get("_association_scope_type") == "HostAgent"
                      or previous_metadata.get("endpoint_type") == "HostAgent" or item.get("endpoint_type") == "HostAgent")
        changed_scope = bool(previous_scope and previous_scope != current_scope and (current_scope or esxi_scope))
        # A reused MoRef must not inherit the previous VM's device association.
        prior_id = previous.device_id if previous and not changed_scope and uid and previous.instance_uuid == uid else None
        candidates = set(matches) | set(ip_matches) | set(name_matches)
        candidate = None
        for index in (matches, ip_matches, name_matches):
            if index:
                candidate = next(iter(index.values()))
                break
        d = None
        status = "no_mac"
        if (changed_scope or any(vm_mac_counts[m] > 1 for m in macs)
                or (uid and vm_uuid_counts[uid] > 1)
                or len(candidates) > 1
                or (prior_id and candidates and prior_id not in candidates)
                or (not matches and ip_matches and any(vm_ip_counts[ip] > 1 for ip in ips))
                or (not matches and not ip_matches and name_matches and vm_name_counts[name] > 1)):
            status = "ambiguous"
        elif candidate:
            real_mac = _mac(candidate.mac_address)
            if (candidate.id in claimed
                    or (real_mac and macs and real_mac not in macs)
                    or (real_mac and real_mac not in macs and vm_mac_counts[real_mac] > 0)):
                status = "ambiguous"
            elif candidate.ignored or candidate.is_archived:
                status = "ignored"
            else:
                d, status = candidate, "existing"
                # Upgrade only the scanner's synthetic IP identifier, never a real MAC.
                if macs and candidate.mac_address and candidate.mac_address.lower().startswith("ip:"):
                    candidate.mac_address = macs[0]
                    mac_index[macs[0]].append(candidate)
        elif prior_id:
            # A stable VM with a changed NIC must not create a second device.
            status = "ambiguous"
        elif macs:
            if any(vm_ip_counts[ip] > 1 for ip in ips):
                status = "ambiguous"
            elif any(_matching_ignore_rules(db, ip=ip, mac=mac, hostname=item["name"], device_class="VM",
                                           rules=rules, segments=segments)
                     for mac in macs for ip in (ips or [""])):
                status = "ignored"
            else:
                d = Device(mac_address=macs[0], hostname=item["name"], ip_address=ips[0] if ips else None,
                           # Guest observations live on the VM. Copying one to the editable
                           # device field would pin an old OS across upgrades and relinks.
                           device_class="VM", is_registered=False,
                           is_online=False, first_seen=now, last_seen=now)
                db.add(d)
                db.flush()
                mac_index[macs[0]].append(d)
                if name:
                    name_index[name].append(d)
                for ip in ips:
                    ip_index[ip].append(d)
                status = "created"
        if d:
            if item.get("power_state") == "POWERED_ON":
                # last_seen stays network evidence; VMware only asserts power state.
                previous_online = d.is_online
                d.is_online = True
                _vmware_change(db, d.id, "is_online", previous_online, True, now,
                               "VMware reports this VM powered on")
            previous_hostname = d.hostname
            if apply_hostname(db, d, item["name"], "vsphere"):
                _vmware_change(db, d.id, "hostname", previous_hostname, d.hostname, now, "VMware inventory hostname is authoritative")
            claimed.add(d.id)
            host = host_matches.get(item.get("host_id"))
            if host and host.id != d.id:
                relationship = db.query(DeviceHostRelationship).filter_by(
                    child_device_id=d.id, host_device_id=host.id, relationship_type="vm_on_host").first()
                identifier = "vsphere:" + (uid or item["external_id"])
                if relationship is None:
                    relationship = db.query(DeviceHostRelationship).filter_by(
                        child_device_id=d.id, match_source="vsphere", vm_identifier=identifier).first()
                    if relationship:
                        relationship.host_device_id = host.id
                        relationship.last_confirmed_at = now
                    else:
                        db.add(DeviceHostRelationship(child_device_id=d.id, host_device_id=host.id,
                            relationship_type="vm_on_host", match_source="vsphere", vm_identifier=identifier,
                            observed_at=now, last_confirmed_at=now))
                elif relationship.match_source == "vsphere":
                    relationship.last_confirmed_at = now
        record(item, d, status)
    db.flush()
    # A formerly observed host must not remain an asserted current relation
    # after migration, disappearance or an ambiguous VM match. Only retire
    # links owned by this collector; manual and guest-collector links survive.
    current_hosts = {}
    for row in db.query(VsphereInventoryObject).filter_by(connection_id=connection_id, kind="vm").filter(
        VsphereInventoryObject.match_status.in_(("existing", "created")),
        VsphereInventoryObject.device_id.is_not(None),
    ):
        metadata = json.loads(row.metadata_json)
        host = host_matches.get(metadata.get("host_id"))
        if host:
            current_hosts.setdefault(row.device_id, set()).add(host.id)
    for relationship in db.query(DeviceHostRelationship).filter_by(match_source="vsphere").all():
        if current_hosts.get(relationship.child_device_id) != {relationship.host_device_id}:
            _vmware_change(db, relationship.child_device_id, "vsphere_host_relationship",
                           relationship.host_device_id, None, now, "Previous VMware host relationship is no longer current")
            db.delete(relationship)
    connection = db.get(VsphereConnection, connection_id)
    if connection and connection.read_sysid and connection.sysid_field_key is not None:
        key = str(connection.sysid_field_key)
        vm_rows = [item for item in objects if item["kind"] == "vm"]
        observed = Counter(str(item.get("attributes", {}).get(key, "")).strip().casefold() for item in vm_rows)
        for row in db.query(VsphereInventoryObject).filter_by(connection_id=connection_id, kind="vm").filter(
            VsphereInventoryObject.match_status.in_(("existing", "created")), VsphereInventoryObject.device_id.is_not(None)
        ):
            metadata = json.loads(row.metadata_json)
            value = str(metadata.get("attributes", {}).get(key, "")).strip()
            if not value:
                continue
            device = db.get(Device, row.device_id)
            if (not ID_PATTERN.fullmatch(value) or not row.instance_uuid or observed[value.casefold()] != 1
                    or not device or _mac(device.mac_address) not in metadata.get("macs", [])):
                counts["sysid_conflict"] += 1
                continue
            state = db.query(IdoitDeviceSync).filter_by(device_id=row.device_id).first()
            if state and (state.idoit_sysid or state.idoit_object_id):
                if state.idoit_sysid != value:
                    counts["sysid_conflict"] += 1
                continue
            if db.query(IdoitDeviceSync).filter(func.lower(IdoitDeviceSync.idoit_sysid) == value.lower()).first():
                counts["sysid_conflict"] += 1
                continue
            if state is None:
                state = IdoitDeviceSync(device_id=row.device_id, status="never_synced")
                db.add(state)
            state.idoit_sysid = value
            _vmware_change(db, device.id, "idoit_sysid", None, value, now, "Imported from VMware")
            db.flush()
            counts["sysid_imported"] += 1
    if connection:
        apply_device_attribute_mappings(db, connection, objects, counts, now)
    db.flush()
    return dict(counts)


def device_vsphere_inventory(db, device_id):
    """Return current, source-labelled observations without modifying guest-scan data."""
    connection = db.get(VsphereConnection, 1)
    if not connection or not connection.enabled:
        return []
    rows = db.query(VsphereInventoryObject).filter_by(connection_id=1, device_id=device_id).filter(
        VsphereInventoryObject.match_status.in_(("existing", "created", "stale"))
    ).all()
    current = [row for row in rows if row.match_status != "stale"]
    candidates = current or rows
    if len(candidates) != 1:
        return []
    row = candidates[0]
    try:
        data = json.loads(row.metadata_json)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    fields = visible_fields(connection)
    metadata = {k: data[k] for k in fields if k in data and data[k] not in (None, "", [], {})}
    for kind in ("host", "cluster", "datacenter"):
        key = kind + "_id"
        if key in metadata:
            topology = db.query(VsphereInventoryObject).filter_by(connection_id=1, kind=kind, external_id=metadata[key]).first()
            if topology:
                metadata[key] = topology.name
    attrs = data.get("attributes", {})
    custom = [{"key": key, "label": label, "value": attrs[key]} for key, label in attribute_mappings(connection).items() if key in attrs]
    return [{"name": row.name, "external_id": row.external_id, "kind": row.kind,
             "match_status": row.match_status, "observed_at": row.observed_at.isoformat() + "Z",
             "fields": metadata, "custom_fields": custom}]


def vmware_hardware_inventory(db, device_ids):
    """Return uniquely matched, enabled VMware hardware, never stale guesses."""
    if not device_ids:
        return set(), {}
    source_ids = set()
    candidates = defaultdict(list)
    for row, fields_json in db.query(VsphereInventoryObject, VsphereConnection.visible_fields_json).join(
        VsphereConnection, VsphereConnection.id == VsphereInventoryObject.connection_id
    ).filter(
        VsphereConnection.id == 1, VsphereConnection.enabled.is_(True),
        VsphereInventoryObject.device_id.in_(device_ids),
        VsphereInventoryObject.match_status.in_(("existing", "created")),
    ):
        source_ids.add(row.device_id)
        # Count all current linked objects before selecting a VM: conflicting
        # links must not win by query ordering.
        candidates[row.device_id].append((row, fields_json))
    hardware = {}
    for device_id, matches in candidates.items():
        if len(matches) != 1 or matches[0][0].kind not in ("vm", "host"):
            continue
        row, fields_json = matches[0]
        fields = parse_visible_fields(fields_json)
        try:
            data = json.loads(row.metadata_json)
        except (ValueError, TypeError):
            continue
        if not isinstance(data, dict):
            continue
        cpu, ram = data.get("cpu_count"), data.get("memory_size_mib")
        values = {}
        if row.kind == "vm" and "guest_os" in fields and data.get("guest_os_source") == "guest":
            if guest_os := vmware_os_title(data.get("guest_os")):
                values["guest_os"] = guest_os
        if "cpu_count" in fields and type(cpu) is int and cpu > 0:
            values["cpu_count"] = cpu
        if "memory_size_mib" in fields and type(ram) is int and ram > 0:
            values["memory_size_mib"] = ram
        if "disks" in fields and isinstance(data.get("disks"), list):
            disks = [disk for disk in data["disks"] if isinstance(disk, dict)
                     and isinstance(disk.get("disk_id"), str)
                     and ID_PATTERN.fullmatch(disk["disk_id"])
                     and type(disk.get("capacity_bytes")) is int and disk["capacity_bytes"] > 0]
            # A duplicate VM-scoped key cannot identify a disk reliably.
            if (disks and len(disks) == len(data["disks"])
                    and len({disk["disk_id"] for disk in disks}) == len(disks)):
                values["disks"] = disks
        if "hardware" in fields and isinstance(data.get("hardware"), dict) and data["hardware"]:
            values["hardware"] = data["hardware"]
        if values:
            # A host is physical: its cores are no vCPUs and it is no VM.
            hardware[device_id] = values if row.kind == "vm" else {"host": values}
    return source_ids, hardware


def vmware_dashboard_inventory(db, device_ids, guest_hardware=None):
    """Prefer VMware per field; collect source IDs and hardware in one query."""
    source_ids, vmware = vmware_hardware_inventory(db, device_ids)
    return source_ids, vmware_hardware_summaries(guest_hardware, vmware)


def vmware_hardware_summaries(guest_hardware, vmware):
    guests = guest_hardware or {}
    summaries = {}
    for device_id in set(guests) | set(vmware):
        if summary := hardware_summary(guests.get(device_id), vmware.get(device_id)):
            summaries[device_id] = summary
    return summaries


def idoit_vsphere_values(db, device):
    """Only export a uniquely linked, current VM from an enabled integration."""
    if db is None or device.id is None:
        return {}
    rows = (db.query(VsphereInventoryObject).join(VsphereConnection)
            .filter(VsphereConnection.enabled.is_(True), VsphereInventoryObject.kind == "vm",
                    VsphereInventoryObject.device_id == device.id,
                    VsphereInventoryObject.match_status.in_(("existing", "created"))).all())
    if len(rows) != 1:
        return {}
    row = rows[0]
    metadata = json.loads(row.metadata_json)
    if not isinstance(metadata, dict):
        return {}
    values = {}
    for field in ("instance_uuid", "bios_uuid", "vcenter_uuid", "power_state"):
        values["vsphere_" + field] = metadata.get(field)
    for kind in ("host", "cluster", "datacenter"):
        identifier = metadata.get(kind + "_id")
        item = db.query(VsphereInventoryObject).filter_by(connection_id=row.connection_id, kind=kind,
                                                        external_id=identifier).first() if identifier else None
        if item and item.match_status != "stale":
            values["vsphere_" + kind] = item.name
    connection = db.get(VsphereConnection, row.connection_id)
    hardware = metadata.get("hardware") if isinstance(metadata.get("hardware"), dict) else {}
    if "guest_os" in visible_fields(connection):
        values["vsphere_guest_os"] = metadata.get("guest_os")
    if "hardware" in visible_fields(connection):
        for field in ("firmware", "hardware_version", "tools_version"):
            values["vsphere_" + field] = hardware.get(field)
        if hardware.get("cpu_sockets") and hardware.get("cores_per_socket"):
            values["vsphere_cpu_topology"] = f'{hardware["cpu_sockets"]} × {hardware["cores_per_socket"]}'
        values["vsphere_network_adapters"] = "\n".join(
            ", ".join(str(nic[key]) for key in ("label", "type", "mac", "network") if nic.get(key))
            for nic in hardware.get("nics", []) if isinstance(nic, dict))
        values["vsphere_controllers"] = "\n".join(str(item) for item in hardware.get("controllers", []))
    if "disks" in visible_fields(connection):
        disks = metadata.get("disks")
        if isinstance(disks, list):
            values["vsphere_disk_uuids"] = ", ".join(sorted({d["uuid"] for d in disks
                if isinstance(d, dict) and _uuid(d.get("uuid"))}))
            values["vsphere_disk_inventory"] = "\n".join(
                f'{d.get("label") or d.get("disk_id")}: {d.get("uuid") or "UUID unavailable"}; {d.get("capacity_bytes") if d.get("capacity_bytes") is not None else "unknown"} B'
                for d in disks if isinstance(d, dict))
    if "tags" in visible_fields(connection) and isinstance(metadata.get("tags"), list):
        values["vsphere_tags"] = "\n".join(f'{tag["category"]}: {tag["name"]}' for tag in metadata["tags"]
            if isinstance(tag, dict) and isinstance(tag.get("category"), str) and isinstance(tag.get("name"), str))
    return values


def sysid_annotation(annotation, sysid):
    """Replace only LanLens' managed line; preserve all other text."""
    if not isinstance(sysid, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", sysid):
        raise VsphereError("Invalid i-doit SYSID; writeback refused")
    line = "LanLens i-doit SYS-ID: " + sysid
    pattern = re.compile(r"(?m)^LanLens i-doit SYS-ID: [A-Za-z0-9_.:-]+(?=\r?$)")
    matches = list(pattern.finditer(annotation))
    if len(matches) > 1:
        raise VsphereError("Multiple managed SYSID lines; manual review required")
    if matches:
        return pattern.sub(lambda _: line, annotation)
    return annotation + ("" if not annotation or annotation.endswith("\n") else "\n") + line


async def writeback_idoit_sysid(db, device_id, sysid):
    """Write only to a uniquely linked current VM; failures are nonfatal to CMDB sync."""
    from .crypto import decrypt_secret
    from .vsphere_debug import log_vsphere
    from ..routers.vsphere import _discovery_lock
    async with _discovery_lock:
        connection = db.get(VsphereConnection, 1)
        if (not connection or not connection.enabled or not connection.endpoint or not connection.username
                or not connection.encrypted_secret or not connection.writeback_sysid or connection.sysid_field_key is None):
            return None
        rows = db.query(VsphereInventoryObject).filter_by(
            connection_id=connection.id, kind="vm", device_id=device_id
        ).filter(VsphereInventoryObject.match_status.in_(("existing", "created"))).all()
        if not rows:
            return None
        if len(rows) != 1:
            raise VsphereError("Multiple linked VMware VMs; SYSID writeback refused")
        row = rows[0]
        vm_id, uid = row.external_id, row.instance_uuid
        client = VsphereClient(connection.endpoint, connection.username,
                               decrypt_secret(connection.encrypted_secret), verify_tls=connection.verify_tls)
        field_key = connection.sysid_field_key
        metadata = json.loads(row.metadata_json)
        vcenter_uuid = metadata.get("vcenter_uuid")
        identity_kind = "instance" if _uuid(metadata.get("instance_uuid")) else "bios"
        db.commit()
        log_vsphere(db, "sysid_writeback", "info", "SYSID custom attribute writeback started", device_id=device_id)
        try:
            result = await asyncio.wait_for(client.write_sysid_custom_field(vm_id, uid, sysid, field_key, vcenter_uuid,
                identity_kind=identity_kind, endpoint_uuid=metadata.get("endpoint_uuid")), timeout=120)
        except Exception as exc:
            log_vsphere(db, "sysid_writeback", "error", "SYSID custom attribute writeback failed",
                        {"error_type": type(exc).__name__}, device_id=device_id)
            raise
        log_vsphere(db, "sysid_writeback", "info", "SYSID custom attribute writeback completed", device_id=device_id)
        return result
