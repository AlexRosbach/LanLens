"""Turn VMware responses into hardware facts for VMs and ESXi hosts.

Pure functions without network or database access. Values that VMware does not
report stay absent; nothing is derived from names or guessed.
"""
from __future__ import annotations

import re
from typing import Any, Optional

MAX_ITEMS = 64

# Paths exist since vSphere 6.5. An unknown path would reject the whole read.
HOST_PROPERTIES = ("summary.hardware", "hardware.systemInfo", "hardware.biosInfo", "config.product",
                   "config.network.pnic", "config.network.vnic")
# Read separately: the list also holds every shared LUN and can be large.
HOST_DISK_PROPERTIES = ("config.storageDevice.scsiLun",)
VM_PROPERTIES = ("config.hardware.numCPU", "config.hardware.memoryMB", "config.hardware.numCoresPerSocket", "config.version",
                 "config.firmware", "config.bootOptions.efiSecureBootEnabled", "config.guestFullName",
                 "guest.guestFullName", "guest.toolsVersion")

_PLACEHOLDERS = {"", "-", "none", "null", "unknown", "unavailable", "n/a", "na", "not specified", "not available", "default string",
                 "system serial number", "to be filled by o.e.m.", "chassis serial number", "no asset tag"}
_NIC_TYPES = {"VirtualVmxnet3": "VMXNET3", "VirtualVmxnet3Vrdma": "VMXNET3 vRDMA", "VirtualVmxnet2": "VMXNET2", "VirtualVmxnet": "VMXNET",
              "VirtualE1000": "E1000", "VirtualE1000e": "E1000E", "VirtualPCNet32": "PCNET32", "VirtualSriovEthernetCard": "SR-IOV"}
_CONTROLLER_TYPES = {"ParaVirtualSCSIController": "VMware Paravirtual", "VirtualLsiLogicSASController": "LSI Logic SAS",
                     "VirtualLsiLogicController": "LSI Logic Parallel", "VirtualBusLogicController": "BusLogic",
                     "VirtualAHCIController": "AHCI", "VirtualNVMEController": "NVMe",
                     "PVSCSI": "VMware Paravirtual", "LSILOGICSAS": "LSI Logic SAS", "LSILOGIC": "LSI Logic Parallel",
                     "BUSLOGIC": "BusLogic", "AHCI": "AHCI"}


def lower_keys(value: Any) -> Any:
    """vCenter 7 and 8 return ``memory_size_MiB`` and ``guest_OS``, later versions lower-case names."""
    if isinstance(value, dict):
        return {key.lower() if isinstance(key, str) else key: lower_keys(item) for key, item in value.items()}
    return [lower_keys(item) for item in value] if isinstance(value, list) else value


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[dict[str, Any]]:
    """SOAP returns a single element without a list around it."""
    items = value if isinstance(value, list) else [value]
    return [item for item in items if isinstance(item, dict)]


def number(value: Any) -> Optional[int]:
    """Positive whole number; nested SOAP values arrive as text."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and re.fullmatch(r"\d{1,18}", value.strip()):
        value = int(value)
    return value if isinstance(value, int) and value > 0 else None


def _flag(value: Any) -> Optional[bool]:
    return value if isinstance(value, bool) else {"true": True, "false": False}.get(value) if isinstance(value, str) else None


def text(value: Any, maximum: int = 255) -> Optional[str]:
    if not isinstance(value, str):
        return None
    value = re.sub(r"\s+", " ", "".join(char if ord(char) >= 32 else " " for char in value)).strip()
    return value[:maximum] or None


def _identifier(value: Any) -> Optional[str]:
    """Serial numbers and tags, without the placeholders of mainboard vendors."""
    result = text(value, 128)
    return None if result is None or result.casefold() in _PLACEHOLDERS or re.fullmatch(r"[0\s.-]+", result) else result


def _mac(value: Any) -> Optional[str]:
    """Upper-case notation, as devices are stored. Group addresses identify nothing."""
    value = value.strip().replace("-", ":").upper() if isinstance(value, str) else ""
    if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", value) or value == "00:00:00:00:00:00" or int(value[:2], 16) & 1:
        return None
    return value


def _filled(values: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value not in (None, "", [], {})}


# ── ESXi hosts ───────────────────────────────────────────────────────────────

def host_hardware(values: dict[str, Any]) -> dict[str, Any]:
    """Inventory values of one host from its ``HOST_PROPERTIES``."""
    summary, system = _dict(values.get("summary.hardware")), _dict(values.get("hardware.systemInfo"))
    bios, product = _dict(values.get("hardware.biosInfo")), _dict(values.get("config.product"))
    tags: dict[str, str] = {}
    for item in _list(system.get("otherIdentifyingInfo")) + _list(summary.get("otherIdentifyingInfo")):
        key, value = _dict(item.get("identifierType")).get("key"), _identifier(item.get("identifierValue"))
        if isinstance(key, str) and value:
            tags.setdefault(key, value)
    nics = []
    for nic in _list(values.get("config.network.pnic"))[:MAX_ITEMS]:
        item = _filled({"label": text(nic.get("device"), 64), "mac": _mac(nic.get("mac")), "driver": text(nic.get("driver"), 64),
                        "speed_mbit": number(_dict(nic.get("linkSpeed")).get("speedMb"))})
        if item.get("label"):
            nics.append(item)
    macs, ips = [], []
    for nic in _list(values.get("config.network.vnic"))[:MAX_ITEMS]:
        spec = _dict(nic.get("spec"))
        if (mac := _mac(spec.get("mac"))) and mac not in macs:
            macs.append(mac)
        address = text(_dict(spec.get("ip")).get("ipAddress"), 64)
        if address and address not in ips:
            ips.append(address)
    name, version = text(product.get("name")), text(product.get("version"), 64)
    memory = number(summary.get("memorySize"))
    return _filled({
        "cpu_count": number(summary.get("numCpuCores")),
        "memory_size_mib": round(memory / 1024 ** 2) if memory else None,
        "macs": macs, "ips": ips,
        "hardware": _filled({
            "vendor": _identifier(system.get("vendor") or summary.get("vendor")),
            "model": _identifier(system.get("model") or summary.get("model")),
            "serial": _identifier(system.get("serialNumber")) or tags.get("SerialNumberTag") or tags.get("ServiceTag"),
            "asset_tag": tags.get("AssetTag"),
            "cpu_model": text(summary.get("cpuModel")),
            "cpu_sockets": number(summary.get("numCpuPkgs")),
            "cpu_threads": number(summary.get("numCpuThreads")),
            "cpu_mhz": number(summary.get("cpuMhz")),
            "bios_version": text(bios.get("biosVersion"), 64),
            "bios_date": (text(bios.get("releaseDate"), 64) or "")[:10],
            "os_version": f"{name} {version}" if name and version and version not in name else name,
            "os_build": text(product.get("build"), 64),
            "nics": nics,
        }),
    })


def host_disks(value: Any) -> list[dict[str, Any]]:
    """Disks built into the host. Shared storage belongs to no single host."""
    disks: list[dict[str, Any]] = []
    for lun in _list(value):
        capacity = _dict(lun.get("capacity"))
        blocks, size = number(capacity.get("block")), number(capacity.get("blockSize"))
        name = lun.get("canonicalName")
        if (_flag(lun.get("localDisk")) is not True or not blocks or not size or not isinstance(name, str)
                or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", name) or any(disk["disk_id"] == name for disk in disks)):
            continue
        maker, model = _identifier(lun.get("vendor")), _identifier(lun.get("model"))
        label = model if maker in (None, "ATA", "NVMe") or (model and maker and model.startswith(maker)) else " ".join(filter(None, (maker, model)))
        disks.append(_filled({"disk_id": name, "label": label or name, "capacity_bytes": blocks * size,
                              "serial": _identifier(lun.get("serialNumber")),
                              "media": {True: "SSD", False: "HDD"}.get(_flag(lun.get("ssd")))}))
    return disks[:MAX_ITEMS]


# ── Virtual machines ─────────────────────────────────────────────────────────

def tools_version(value: Any) -> Optional[str]:
    """VMware Tools report major * 1024 + minor * 32 + patch, e.g. 11365 for 11.3.5."""
    value = number(value)
    if not value or not 8 * 1024 <= value < 32 * 1024:
        return None
    return f"{value // 1024}.{value % 1024 // 32}.{value % 32}"


def _hardware_version(value: Any) -> Optional[str]:
    match = re.fullmatch(r"vmx[-_](\d{1,3})", value, re.IGNORECASE) if isinstance(value, str) else None
    return f"vmx-{int(match.group(1))}" if match else None


def vm_hardware(detail: dict[str, Any], devices: Any, values: dict[str, Any], networks: dict[str, str]) -> dict[str, Any]:
    """Combine the REST details, the device list and the SOAP properties of one VM.

    ``detail`` has lower-case names. ``networks`` maps network IDs to names.
    """
    devices = _list(devices)
    cpu, boot = _dict(detail.get("cpu")), _dict(detail.get("boot"))
    count = number(values.get("config.hardware.numCPU")) or number(cpu.get("count"))
    cores = number(values.get("config.hardware.numCoresPerSocket")) or number(cpu.get("cores_per_socket"))
    topology = count and cores and count % cores == 0
    firmware = text(values.get("config.firmware") or boot.get("type"), 16)

    nics = []
    for nic in _dict(detail.get("nics")).values():
        backing = _dict(_dict(nic).get("backing"))
        if isinstance(nic, dict) and _mac(nic.get("mac_address")):
            nics.append(_filled({"label": text(nic.get("label")), "type": text(nic.get("type"), 32), "mac": _mac(nic["mac_address"]),
                                 "network": text(backing.get("network_name")) or networks.get(str(backing.get("network")))}))
    controllers = [_controller(item.get("label"), item.get("type") or kind) for group, kind in (
        ("scsi_adapters", None), ("sata_adapters", "AHCI"), ("nvme_adapters", "VirtualNVMEController"))
        for item in _dict(detail.get(group)).values() if isinstance(item, dict)]
    if not nics:
        for device in devices:
            if (mac := _mac(device.get("macAddress"))):
                backing = _dict(device.get("backing"))
                nics.append(_filled({"label": _label(device), "type": _NIC_TYPES.get(device.get("_typeName")), "mac": mac,
                                     "network": text(backing.get("deviceName")) or networks.get(str(_dict(backing.get("port")).get("portgroupKey")))}))
    if not controllers:
        controllers = [_controller(_label(device), device.get("_typeName")) for device in devices if device.get("_typeName") in _CONTROLLER_TYPES]
    passthrough = []
    for device in devices:
        if device.get("_typeName") == "VirtualPCIPassthrough":
            backing = _dict(device.get("backing"))
            name = text(backing.get("vgpu")) or text(backing.get("deviceName")) or text(_dict(device.get("deviceInfo")).get("summary"))
            passthrough.append(": ".join(filter(None, (_label(device), name))))
    return _filled({
        "cpu_sockets": count // cores if topology else None,
        "cores_per_socket": cores if topology else None,
        "firmware": firmware.upper() if firmware else None,
        "secure_boot": _flag(values.get("config.bootOptions.efiSecureBootEnabled")),
        "tpm": any(device.get("_typeName") == "VirtualTPM" for device in devices) or None,
        "hardware_version": _hardware_version(values.get("config.version")) or _hardware_version(_dict(detail.get("hardware")).get("version")),
        "tools_version": tools_version(values.get("guest.toolsVersion")),
        "nics": nics[:MAX_ITEMS],
        "controllers": [item for item in controllers if item][:MAX_ITEMS],
        "passthrough": [item for item in passthrough if item][:MAX_ITEMS],
    })


def _label(device: dict[str, Any]) -> Optional[str]:
    return text(_dict(device.get("deviceInfo")).get("label"))


def _controller(label: Any, kind: Any) -> Optional[str]:
    label, kind = text(label), _CONTROLLER_TYPES.get(kind) if isinstance(kind, str) else None
    return f"{label} ({kind})" if label and kind else label or kind


def guest_os_name(values: dict[str, Any]) -> Optional[str]:
    """What VMware Tools see, otherwise what was chosen for the VM."""
    return text(values.get("guest.guestFullName")) or text(values.get("config.guestFullName"))


# ── Change history ───────────────────────────────────────────────────────────

# Facts whose change is worth an entry in the device history.
TRACKED = ("serial", "model", "cpu_model", "cpu_sockets", "cores_per_socket", "bios_version", "os_version", "os_build",
           "firmware", "secure_boot", "hardware_version", "tools_version", "nics", "controllers", "passthrough")


def hardware_changes(previous: Any, current: Any) -> list[tuple[str, Any, Any]]:
    """Changed facts. A fact that was never read before is not a change."""
    previous, current = _dict(previous), _dict(current)
    result = []
    for key in TRACKED:
        if key in previous and key in current and previous[key] != current[key]:
            result.append((key, _readable(previous[key]), _readable(current[key])))
    return result


def _readable(value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return "; ".join(" · ".join(str(part) for part in item.values()) if isinstance(item, dict) else str(item) for item in value)
    return str(value)


def same_disks(previous: Any, current: Any) -> bool:
    """Ignore facts that an earlier version did not read yet."""
    if not isinstance(previous, list) or not isinstance(current, list) or len(previous) != len(current):
        return previous == current
    return all(isinstance(old, dict) and isinstance(new, dict) and all(new.get(key) == value for key, value in old.items())
               for old, new in zip(previous, current))
