"""Estimate a device type from weighted evidence, offline and explainable (#131).

Every observation adds evidence for some classes. Evidence of one group is
correlated (two print ports are not two independent proofs), so only the
strongest item of a group counts fully. The sum is turned into probabilities
with a temperature fitted on the calibration half of the labeled fixture; see
``docs/device-type-estimate.md``. Only the standard library is used.
"""
from __future__ import annotations

import math
import re
from typing import Any, Iterable, Optional, Protocol

from .device_classifier import VENDOR_RULES

CLASSES = ("Server", "VM", "Workstation", "NAS", "Router", "Switch", "AP", "Firewall", "Printer", "Camera", "TV", "VoIP",
           "IoT", "Mobile", "Unknown")
FEATURE_VERSION = 1
MODEL_VERSION = "weighted-evidence-1"
TEMPERATURE = 0.55
MAX_ITEMS = 64
# Without evidence Unknown wins clearly; about two weak signals are needed to reach it.
_BASE = {"Unknown": 2.2, "Workstation": 0.2, "Server": 0.1, "IoT": 0.1, "Mobile": 0.1}

# A vendor sells more than one kind of device, so the weights stay moderate and spread.
_VENDOR_SPREAD = {
    "Apple Workstation": {"Workstation": 1.7, "Mobile": 1.7, "TV": 0.3}, "Router": {"Router": 1.6, "Switch": 1.3, "AP": 1.0, "VoIP": 0.2},
    "Switch": {"Switch": 2.9, "Router": 0.5}, "AP": {"AP": 2.4, "Router": 0.8, "Switch": 0.8, "Camera": 0.4}, "Firewall": {"Firewall": 3.4, "Router": 0.5},
    "Server": {"Server": 2.8, "Workstation": 0.5}, "Workstation": {"Workstation": 1.9, "Server": 0.9, "Printer": 0.3}, "VM": {"VM": 3.6, "Server": 0.4},
    "IoT": {"IoT": 2.3, "TV": 0.5, "Server": 0.2}, "NAS": {"NAS": 2.9, "Router": 0.4},
}
_PORTS: dict[int, tuple[str, str, dict[str, float]]] = {
    9100: ("print", "raw printing", {"Printer": 3.2}), 515: ("print", "LPD", {"Printer": 2.8}), 631: ("print", "IPP", {"Printer": 1.2, "Workstation": 0.4}),
    5060: ("voice", "SIP", {"VoIP": 2.7, "Router": 0.5}), 5061: ("voice", "SIP over TLS", {"VoIP": 2.4}), 1720: ("voice", "H.323", {"VoIP": 2.2}),
    554: ("video", "RTSP", {"Camera": 2.4, "NAS": 0.4, "TV": 0.3}), 8554: ("video", "RTSP", {"Camera": 2.0}), 37777: ("video", "camera control", {"Camera": 3.2}),
    8000: ("video", "port 8000", {"Camera": 0.6, "Server": 0.3}),
    3389: ("remote", "RDP", {"Workstation": 1.5, "Server": 1.4, "VM": 0.5}), 5985: ("remote", "WinRM", {"Server": 1.6, "VM": 0.5, "Workstation": 0.3}),
    22: ("shell", "SSH", {"Server": 0.8, "VM": 0.4, "NAS": 0.4, "Switch": 0.4, "Router": 0.3, "Firewall": 0.3, "AP": 0.3, "IoT": 0.3}),
    23: ("shell", "Telnet", {"Switch": 1.0, "Router": 0.8, "IoT": 0.4}),
    445: ("files", "SMB", {"Workstation": 0.9, "Server": 0.9, "NAS": 0.9, "VM": 0.2}), 548: ("files", "AFP", {"NAS": 2.2, "Workstation": 0.5}),
    2049: ("files", "NFS", {"NAS": 1.5, "Server": 1.1}), 873: ("files", "rsync", {"NAS": 1.5, "Server": 0.6}), 5000: ("nasui", "port 5000", {"NAS": 0.9}),
    5001: ("nasui", "port 5001", {"NAS": 0.9}), 3260: ("files", "iSCSI", {"NAS": 1.8, "Server": 0.6}),
    53: ("netservice", "DNS", {"Router": 1.2, "Firewall": 0.9, "Server": 0.8}), 67: ("netservice", "DHCP server", {"Router": 1.5, "Firewall": 1.0, "Server": 0.6}),
    179: ("netservice", "BGP", {"Router": 2.6, "Firewall": 0.9}), 1701: ("vpn", "L2TP", {"Router": 1.0, "Firewall": 1.4}), 500: ("vpn", "IKE", {"Firewall": 1.6, "Router": 0.9}),
    1194: ("vpn", "OpenVPN", {"Firewall": 1.4, "Server": 0.5, "Router": 0.5}), 10443: ("vpn", "port 10443", {"Firewall": 1.0}), 8291: ("netadmin", "WinBox", {"Router": 2.8, "Switch": 0.8}),
    3306: ("database", "MySQL", {"Server": 1.8, "VM": 0.6}), 5432: ("database", "PostgreSQL", {"Server": 1.8, "VM": 0.6}), 1433: ("database", "SQL Server", {"Server": 2.0, "VM": 0.6}),
    27017: ("database", "MongoDB", {"Server": 1.8, "VM": 0.6}), 389: ("directory", "LDAP", {"Server": 2.0, "VM": 0.5}), 88: ("directory", "Kerberos", {"Server": 2.2, "VM": 0.5}),
    25: ("mail", "SMTP", {"Server": 1.6, "Printer": 0.2}), 993: ("mail", "IMAPS", {"Server": 1.8}), 902: ("virtualization", "VMware host", {"Server": 2.4}),
    8006: ("virtualization", "Proxmox", {"Server": 2.8}), 2375: ("containers", "Docker", {"Server": 1.8, "VM": 0.6}), 6443: ("containers", "Kubernetes", {"Server": 1.8, "VM": 0.8}),
    62078: ("mobile", "iOS sync", {"Mobile": 3.4}), 5555: ("mobile", "Android debugging", {"Mobile": 1.0, "TV": 1.4}), 8008: ("cast", "Google Cast", {"TV": 1.8, "IoT": 0.9}),
    8009: ("cast", "Google Cast", {"TV": 2.0, "IoT": 1.0}), 7000: ("cast", "AirPlay", {"TV": 1.2, "Workstation": 0.5}), 8060: ("cast", "Roku", {"TV": 3.0}),
    3001: ("cast", "port 3001", {"TV": 0.5}), 1883: ("iot", "MQTT", {"IoT": 1.2, "Server": 0.7}), 6668: ("iot", "Tuya", {"IoT": 2.8}), 8883: ("iot", "MQTT over TLS", {"IoT": 1.0, "Server": 0.5}),
}
_NAMES: tuple[tuple[str, dict[str, float]], ...] = (
    (r"(^|[-_.])(printer|print|mfp|drucker)([0-9-_.]|$)|^(npi|brn|brw|epson|hp[0-9a-f]{6})", {"Printer": 3.0}), (r"(^|[-_.])(nas|diskstation|synology|qnap|truenas)([0-9-_.]|$)", {"NAS": 3.0}),
    (r"(^|[-_.])(router|gateway|gw|fritz)([0-9-_.]|$)", {"Router": 2.6, "Firewall": 0.5}), (r"(^|[-_.])(switch|sw)([0-9-_.]|$)", {"Switch": 3.0}),
    (r"(^|[-_.])(srv|server|esxi?|hyperv|proxmox|pve|dc|db|sql|web|mail)([0-9-_.]|$)", {"Server": 2.6, "VM": 0.9}), (r"(^|[-_.])vm([0-9-_.]|$)", {"VM": 2.8}),
    (r"(^|[-_.])(firewall|fw|pfsense|opnsense|fortigate)([0-9-_.]|$)", {"Firewall": 3.2}), (r"iphone|ipad|android|pixel|galaxy|oneplus|redmi", {"Mobile": 3.2}),
    (r"(^|[-_.])(deskphone|ipphone|voip|sip|phone|snom|yealink)([0-9-_.]|$)", {"VoIP": 2.6, "Mobile": 0.4}), (r"(^|[-_.])(camera|cam|ipcam|nvr|kamera)([0-9-_.]|$)", {"Camera": 3.0}),
    (r"(^|[-_.])(tv|smarttv|appletv|chromecast|roku|bravia|webos)([0-9-_.]|$)", {"TV": 3.0}), (r"(^|[-_.])(ap|wap|uap|accesspoint|u6|uap)([0-9-_.]|$)", {"AP": 2.8}),
    (r"^(desktop|laptop|notebook|pc|ws|nb|macbook|imac)([0-9-_.]|$)|macbook|imac", {"Workstation": 2.8}), (r"shelly|tasmota|esp[-_]?[0-9a-f]+|hue|sonos|alexa|echo|homepod|raspberry|(^|[-_.])pi([0-9-_.]|$)", {"IoT": 2.8}),
)
_DISCOVERY: tuple[tuple[str, str, dict[str, float]], ...] = (
    (r"_ipp|_printer|_pdl-datastream|_scanner|printer|print", "printing service", {"Printer": 2.9, "Workstation": 0.2}), (r"_googlecast|_airplay|_raop|mediarenderer|dial|roku", "media playback", {"TV": 2.0, "IoT": 0.9}),
    (r"_hap|_hue|_esphomelib|_shelly|_matter|_homekit", "home automation", {"IoT": 2.9}), (r"_axis-video|_rtsp|networkvideotransmitter|onvif|ipcamera", "video service", {"Camera": 3.0}),
    (r"_afpovertcp|_smb|_adisk|_nfs|contentdirectory|mediaserver", "file or media server", {"NAS": 1.6, "Workstation": 0.5, "Server": 0.4}), (r"internetgatewaydevice|wanipconnection|wfadevice", "internet gateway", {"Router": 2.9, "AP": 0.4}),
    (r"_sip|_h323", "telephony service", {"VoIP": 2.4}), (r"_workstation|_rfb|_companion-link", "workstation service", {"Workstation": 1.2, "Server": 0.4}), (r"_apple-mobdev", "iOS device", {"Mobile": 3.0}),
)
_DHCP: tuple[tuple[str, str, dict[str, float]], ...] = (
    (r"^msft", "Windows", {"Workstation": 1.8, "Server": 0.6, "VM": 0.3}), (r"android", "Android", {"Mobile": 2.4, "TV": 0.6, "IoT": 0.2}), (r"udhcp|dhcpcd|busybox", "embedded Linux", {"IoT": 1.2, "Camera": 0.7, "AP": 0.4, "TV": 0.3}),
    (r"cisco.*phone|yealink|polycom|snom", "IP phone", {"VoIP": 3.2}), (r"hewlett-packard jetdirect|jetdirect|printer", "printer", {"Printer": 3.2}), (r"ubnt|ubiquiti|aruba ?ap|cisco ap", "access point", {"AP": 2.6, "Switch": 0.6}),
)
_CAPABILITIES = {"wlan": ("wireless access point", {"AP": 3.4}), "bridge": ("switching", {"Switch": 2.0, "AP": 0.5}), "router": ("routing", {"Router": 1.6, "Firewall": 0.8, "Switch": 0.6}),
                 "telephone": ("telephone", {"VoIP": 3.4}), "station": ("end device", {"Workstation": 0.5, "Server": 0.4})}


def _text(value: Any, limit: int = 128) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:limit]


def bounded_features(features: dict[str, Any]) -> dict[str, Any]:
    """Only known, size-limited fields enter the model."""
    def words(name: str) -> list[str]:
        return list(dict.fromkeys(_text(item).casefold() for item in list(features.get(name) or [])[:MAX_ITEMS] if _text(item)))
    ports = sorted({int(port) for port in list(features.get("ports") or [])[:1024] if str(port).isdigit() and 0 < int(port) < 65536})
    number = lambda name: max(0, min(100_000, int(features.get(name) or 0)))
    return {"version": FEATURE_VERSION, "vendor": _text(features.get("vendor")), "vendor_source": "manual" if features.get("vendor_source") == "manual" else "oui",
            "names": words("names"), "ports": ports, "discovery": words("discovery"), "dhcp_vendor": _text(features.get("dhcp_vendor")),
            "capabilities": [item for item in words("capabilities") if item in _CAPABILITIES], "snmp_interfaces": number("snmp_interfaces"),
            "learned_macs": number("learned_macs"), "is_guest": bool(features.get("is_guest")), "guests": number("guests")}


def collect_evidence(features: dict[str, Any]) -> list[dict[str, Any]]:
    """Readable evidence with its group and weights per class."""
    found: list[dict[str, Any]] = []

    def add(group: str, code: str, value: Any, text: str, weights: dict[str, float]) -> None:
        # ``code`` and ``value`` let the interface show the reason in its own language.
        found.append({"group": group, "code": code, "value": str(value), "text": text, "weights": weights})
    vendor = features["vendor"].casefold()
    rule = next(((word, name) for keywords, name in VENDOR_RULES for word in keywords if word in vendor), None) if vendor else None
    if rule:
        weights = _VENDOR_SPREAD.get(rule[1], {rule[1]: 2.6})
        add("vendor", "vendor_manual" if features["vendor_source"] == "manual" else "vendor", features["vendor"], f"{'Documented manufacturer' if features['vendor_source'] == 'manual' else 'Vendor of the MAC address'}: {features['vendor']}", weights)
    for name in features["names"]:
        for pattern, weights in _NAMES:
            if match := re.search(pattern, name):
                add("name", "name", match.group(0).strip("-_."), f"Name contains \"{match.group(0).strip('-_.')}\"", weights)
    for port in features["ports"]:
        if port in _PORTS:
            group, label, weights = _PORTS[port]
            add(f"port:{group}", "port", f"{port} ({label})", f"Port {port} is open ({label})", weights)
    if len(features["ports"]) >= 12:
        add("port:many", "many_ports", len(features["ports"]), f"{len(features['ports'])} open ports", {"Server": 1.0, "NAS": 0.5, "VM": 0.3})
    for service in features["discovery"]:
        for pattern, label, weights in _DISCOVERY:
            if re.search(pattern, service):
                add(f"discovery:{label}", "discovery", service, f"Announces a {label}", weights)
    for pattern, label, weights in _DHCP:
        if features["dhcp_vendor"] and re.search(pattern, features["dhcp_vendor"].casefold()):
            add("dhcp", "dhcp", features["dhcp_vendor"], f"DHCP client identifies as {label}", weights)
    for capability in features["capabilities"]:
        label, weights = _CAPABILITIES[capability]
        add(f"capability:{capability}", "capability", label, f"Reports the capability {label} (LLDP/CDP)", weights)
    if features["snmp_interfaces"] >= 8:
        add("snmp", "snmp", features["snmp_interfaces"], f"{features['snmp_interfaces']} interfaces via SNMP", {"Switch": 2.6 if features["learned_macs"] else 1.6, "Router": 0.8, "Firewall": 0.5})
    if features["is_guest"]:
        add("guest", "guest", "", "Known as a guest of a virtualization host", {"VM": 5.0})
    if features["guests"]:
        add("guest", "guests", features["guests"], f"Runs {features['guests']} virtual machines", {"Server": 4.0})
    return found


def score(evidence: Iterable[dict[str, Any]]) -> dict[str, float]:
    """Full weight for the strongest item of a group, a quarter for the next one."""
    scores = {name: _BASE.get(name, 0.0) for name in CLASSES}
    groups: dict[str, list[dict[str, float]]] = {}
    for item in evidence:
        groups.setdefault(item["group"], []).append(item["weights"])
    for items in groups.values():
        for name in CLASSES:
            values = sorted((weights.get(name, 0.0) for weights in items), reverse=True)
            scores[name] += values[0] + (0.25 * values[1] if len(values) > 1 else 0.0)
    return scores


def probabilities(scores: dict[str, float], temperature: float = TEMPERATURE) -> dict[str, float]:
    top = max(scores.values())
    raw = {name: math.exp((value - top) / temperature) for name, value in scores.items()}
    total = sum(raw.values())
    return {name: value / total for name, value in raw.items()}


class Provider(Protocol):
    """Contract for interchangeable estimators. Input is ``bounded_features``."""
    name: str
    model_version: str

    def estimate(self, features: dict[str, Any]) -> dict[str, Any]: ...


class WeightedEvidenceProvider:
    name = "rules"
    model_version = MODEL_VERSION

    def estimate(self, features: dict[str, Any]) -> dict[str, Any]:
        evidence = collect_evidence(features)
        distribution = probabilities(score(evidence))
        predicted = max(distribution, key=lambda name: distribution[name])
        supporting = sorted((item for item in evidence if item["weights"].get(predicted, 0) > 0), key=lambda item: -item["weights"][predicted])
        others = [item for item in evidence if item not in supporting]
        return {"predicted_class": predicted, "distribution": distribution,
                "evidence": [{**{key: item[key] for key in ("code", "value", "text")}, "supports": True} for item in supporting[:12]]
                + [{**{key: item[key] for key in ("code", "value", "text")}, "supports": False} for item in others[:6]]}


PROVIDERS: dict[str, Provider] = {"rules": WeightedEvidenceProvider()}


def estimate(features: dict[str, Any], provider: str = "rules") -> dict[str, Any]:
    """Run a provider and check its answer like any other untrusted input."""
    engine = PROVIDERS[provider]
    result = engine.estimate(bounded_features(features))
    distribution = {name: float(result["distribution"].get(name, 0.0)) for name in CLASSES}
    total = sum(distribution.values())
    if result["predicted_class"] not in CLASSES or any(not 0 <= value <= 1 for value in distribution.values()) or not 0.99 <= total <= 1.01:
        raise ValueError("The provider returned an invalid distribution")
    return {"predicted_class": result["predicted_class"], "confidence": round(distribution[result["predicted_class"]], 4),
            "distribution": {name: round(value, 4) for name, value in sorted(distribution.items(), key=lambda item: -item[1])},
            "evidence": result["evidence"], "provider": engine.name, "model_version": engine.model_version}


def calibration(examples: Iterable[tuple[str, str, float]], bins: int = 10) -> dict[str, Any]:
    """Accuracy and expected calibration error of (label, predicted, confidence)."""
    rows = list(examples)
    buckets: list[list[tuple[bool, float]]] = [[] for _ in range(bins)]
    for label, predicted, confidence in rows:
        buckets[min(bins - 1, int(confidence * bins))].append((label == predicted, confidence))
    error = sum(abs(sum(hit for hit, _ in bucket) - sum(value for _, value in bucket)) for bucket in buckets if bucket)
    return {"examples": len(rows), "accuracy": round(sum(label == predicted for label, predicted, _ in rows) / len(rows), 4) if rows else None,
            "calibration_error": round(error / len(rows), 4) if rows else None}


def base_class(value: Optional[str]) -> str:
    """"Linux Server" and "Windows Server" are servers; own classes stay as they are."""
    text = str(value or "Unknown").strip()
    return next((name for name in CLASSES if text == name or text.endswith(" " + name)), text)
