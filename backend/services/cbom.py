"""Cryptographic inventory and CycloneDX 1.6 CBOM export (#192).

Built from what LanLens already observes: certificates, TLS endpoints and
installed cryptographic libraries. It does not inspect binaries or source
code, so the result is an inventory of visible use, not proof of absence.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional
from uuid import uuid4

# Products whose main purpose is cryptography, or that ship their own.
_LIBRARIES = (
    (re.compile(r"^(?:lib)?ssl[\d.]+(?:t64)?$|^openssl(?:-libs|-fips-provider)?$|^libcrypto\d|^openssl\b", re.I), "OpenSSL"),
    (re.compile(r"^libgnutls|^gnutls", re.I), "GnuTLS"), (re.compile(r"^libgcrypt", re.I), "Libgcrypt"),
    (re.compile(r"^(?:lib)?nss(?:3|-softokn|-util)?$", re.I), "NSS"), (re.compile(r"^(?:lib)?wolfssl", re.I), "wolfSSL"),
    (re.compile(r"^(?:lib)?mbed(?:tls|crypto)", re.I), "Mbed TLS"), (re.compile(r"^libsodium", re.I), "libsodium"),
    (re.compile(r"^libressl", re.I), "LibreSSL"), (re.compile(r"bouncy ?castle", re.I), "Bouncy Castle"),
    (re.compile(r"^(?:openssh(?:-server|-client|-clients)?$|openssh\b)", re.I), "OpenSSH"), (re.compile(r"^gnupg2?$|^gpg4win|^gnupg\b", re.I), "GnuPG"),
    (re.compile(r"^wireguard", re.I), "WireGuard"), (re.compile(r"^openvpn", re.I), "OpenVPN"), (re.compile(r"^strongswan", re.I), "strongSwan"),
    (re.compile(r"^veracrypt", re.I), "VeraCrypt"), (re.compile(r"^liboqs", re.I), "liboqs"),
)
_OLD_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
_WEAK_CIPHER = re.compile(r"NULL|EXPORT|RC4|\bDES\b|DES-CBC|3DES|MD5|anon", re.I)
_EC_STRENGTH = {"secp192r1": 96, "secp224r1": 112, "secp256r1": 128, "secp256k1": 128, "secp384r1": 192, "secp521r1": 256,
                "brainpoolP256r1": 128, "brainpoolP384r1": 192, "brainpoolP512r1": 256}
ISSUES = ("weak_signature", "weak_key", "old_protocol", "weak_cipher")


def crypto_library(name: str) -> Optional[str]:
    return next((product for pattern, product in _LIBRARIES if pattern.search(name.split(":")[0].strip())), None)


def key_algorithm(entry: dict[str, Any]) -> dict[str, Any]:
    """Name, strength and quantum resistance of a certificate key."""
    algorithm, size, curve = entry.get("key_algorithm") or "unknown", entry.get("key_size"), entry.get("curve")
    result = {"name": algorithm, "curve": curve, "classical": None, "quantum_safe": False, "weak": False}
    if algorithm in ("RSA", "DSA"):
        result["name"] = f"{algorithm}-{size}" if size else algorithm
        result["classical"] = next((bits for limit, bits in ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80)) if (size or 0) >= limit), 0)
        result["weak"] = algorithm == "DSA" or (size or 0) < 2048
    elif algorithm == "EC":
        result["name"] = f"EC-{curve or size}"
        result["classical"] = _EC_STRENGTH.get(str(curve), (size or 0) // 2 or None)
        result["weak"] = bool(size and size < 224)
    elif algorithm in ("Ed25519", "X25519"):
        result["classical"] = 128
    elif algorithm in ("Ed448", "X448"):
        result["classical"] = 224
    elif algorithm.startswith("ML-DSA"):
        result["quantum_safe"] = True
    return result


def is_weak_signature(name: Optional[str], self_signed: bool = False) -> bool:
    # The signature of a root certificate is not what makes it trusted.
    return not self_signed and str(name or "").startswith(("MD5", "SHA1"))


def build_inventory(certificates: Iterable[dict[str, Any]], endpoints: Iterable[dict[str, Any]], software: Iterable[tuple[int, str, str, str]],
                    devices: Iterable[dict[str, Any]], evidence: dict[str, set[int]]) -> dict[str, Any]:
    """Group observations into cryptographic assets.

    ``software`` holds (device_id, name, publisher, version); ``evidence``
    names the devices for which each kind of data was collected.
    """
    devices = {item["id"]: item for item in devices}
    assets: dict[tuple[str, str], dict[str, Any]] = {}

    def asset(kind: str, name: str, issues: Iterable[str] = (), quantum_safe: Optional[bool] = None, **details: Any) -> dict[str, Any]:
        row = assets.setdefault((kind, name), {"kind": kind, "name": name, "issues": set(), "quantum_safe": quantum_safe,
                                               "devices": set(), "occurrences": 0, "details": details, "locations": []})
        row["issues"].update(issues)
        return row

    def seen(row: dict[str, Any], device_id: int, location: str) -> None:
        row["devices"].add(device_id)
        row["occurrences"] += 1
        if len(row["locations"]) < 200:
            row["locations"].append({"device_id": device_id, "location": location})

    for entry in certificates:
        key = key_algorithm(entry)
        location = f"certificate {entry.get('common_name')}"
        seen(asset("key", key["name"], ["weak_key"] if key["weak"] else [], key["quantum_safe"],
                   algorithm=entry.get("key_algorithm"), size=entry.get("key_size"), curve=entry.get("curve"), classical=key["classical"]),
             entry["device_id"], location)
        signature = entry.get("signature_algorithm") or "unknown"
        seen(asset("signature", signature, ["weak_signature"] if is_weak_signature(signature, bool(entry.get("self_signed"))) else [],
                   signature.startswith("ML-DSA")), entry["device_id"], location)
    for item in endpoints:
        if item.get("protocol"):
            seen(asset("protocol", item["protocol"], ["old_protocol"] if item["protocol"] in _OLD_PROTOCOLS else []), item["device_id"], item["location"])
        if item.get("cipher"):
            seen(asset("cipher", item["cipher"], ["weak_cipher"] if _WEAK_CIPHER.search(item["cipher"]) else []), item["device_id"], item["location"])
    for device_id, name, publisher, version in software:
        if product := crypto_library(name):
            seen(asset("library", f"{product} {version}".strip(), product=product, version=version, publisher=publisher), device_id, name)

    coverage = []
    for device_id, device in sorted(devices.items(), key=lambda item: str(item[1]["name"]).casefold()):
        collected = {kind: device_id in ids for kind, ids in evidence.items()}
        coverage.append({**device, "collected": collected, "complete": all(collected.values()), "missing": sorted(kind for kind, done in collected.items() if not done)})
    rows = [{**row, "issues": sorted(row["issues"]), "devices": sorted(row["devices"]), "device_count": len(row["devices"])} for row in assets.values()]
    rows.sort(key=lambda row: (not row["issues"], row["kind"], -row["device_count"], row["name"]))
    affected = lambda test: len({device for row in rows if test(row) for device in row["devices"]})
    return {"assets": rows, "coverage": coverage, "summary": {
        "assets": len(rows), "devices": len(devices), "complete": sum(item["complete"] for item in coverage),
        "not_scanned": sum(not any(item["collected"].values()) for item in coverage),
        "weak": sum(bool(row["issues"]) for row in rows), "weak_devices": affected(lambda row: row["issues"]),
        "quantum_vulnerable": sum(row["quantum_safe"] is False for row in rows),
        "quantum_vulnerable_devices": affected(lambda row: row["quantum_safe"] is False)}}


# ── CycloneDX ────────────────────────────────────────────────────────────────

def _ref(kind: str, name: str) -> str:
    return f"crypto/{kind}/" + re.sub(r"[^A-Za-z0-9._-]+", "-", name)


def _primitive(kind: str, name: str) -> str:
    if kind in ("key", "signature"):
        return "key-agree" if name in ("X25519", "X448") else "signature"
    return "ae" if re.search(r"GCM|CCM|POLY1305", name, re.I) else "block-cipher" if re.search(r"CBC|AES|CAMELLIA|DES|ARIA", name, re.I) else "unknown"


def cyclonedx(inventory: dict[str, Any], certificates: Iterable[dict[str, Any]], endpoints: Iterable[dict[str, Any]], version: str,
              now: Optional[datetime] = None, device_name: Callable[[int], str] = str) -> dict[str, Any]:
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    components, dependencies = [], []

    def occurrences(places: Iterable[tuple[int, str]]) -> dict[str, Any]:
        unique = list(dict.fromkeys(f"{device_name(device_id)}: {location}" for device_id, location in places))
        return {"occurrences": [{"location": location} for location in unique[:200]]}

    def flags(issues: Iterable[str], count: int) -> list[dict[str, str]]:
        return [{"name": "lanlens:device-count", "value": str(count)}, *({"name": "lanlens:issue", "value": issue} for issue in issues)]

    protocols: dict[str, set[str]] = {}
    for item in endpoints:
        if item.get("protocol"):
            protocols.setdefault(item["protocol"], set()).update([item["cipher"]] if item.get("cipher") else [])
    for row in inventory["assets"]:
        kind, name, details = row["kind"], row["name"], row["details"]
        base = {"bom-ref": _ref(kind, name), "name": name, "properties": flags(row["issues"], row["device_count"]),
                "evidence": occurrences((place["device_id"], place["location"]) for place in row["locations"])}
        if kind == "library":
            components.append({"type": "library", **base, "name": details["product"], **({"version": details["version"]} if details.get("version") else {})})
        elif kind == "protocol":
            number = re.sub(r"^(TLS|SSL)v", "", name)
            suites = [{"name": cipher, "algorithms": [_ref("cipher", cipher)]} for cipher in sorted(protocols.get(name, ()))]
            components.append({"type": "cryptographic-asset", **base, "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                "type": "tls" if name.startswith("TLS") else "other", "version": number, "cipherSuites": suites}}})
            dependencies.append({"ref": base["bom-ref"], "dependsOn": [suite["algorithms"][0] for suite in suites]})
        else:
            properties: dict[str, Any] = {"primitive": _primitive(kind, name), "cryptoFunctions": ["sign", "verify"] if kind != "cipher" else ["encrypt", "decrypt"]}
            if details.get("size"):
                properties["parameterSetIdentifier"] = str(details["size"])
            if details.get("curve"):
                properties["curve"] = details["curve"]
            if details.get("classical") is not None:
                properties["classicalSecurityLevel"] = details["classical"]
            if row["quantum_safe"] is False:
                properties["nistQuantumSecurityLevel"] = 0
            components.append({"type": "cryptographic-asset", **base, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": properties}})
    grouped: dict[str, list[dict[str, Any]]] = {}
    for entry in certificates:
        grouped.setdefault(entry["sha256"], []).append(entry)
    for digest, entries in sorted(grouped.items(), key=lambda item: (item[1][0].get("common_name") or "", item[0])):
        entry = entries[0]
        signature, key = _ref("signature", entry.get("signature_algorithm") or "unknown"), _ref("key", key_algorithm(entry)["name"])
        ref = f"crypto/certificate/{digest}"
        components.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": entry.get("common_name") or digest[:16],
            "hashes": [{"alg": "SHA-256", "content": digest}],
            "properties": [*flags([], len(entries)), {"name": "lanlens:serial", "value": str(entry.get("serial") or "")}],
            "evidence": occurrences((row["device_id"], place) for row in entries for place in ([*row.get("stores", []), *row.get("endpoints", [])] or ["certificate"])),
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
                "subjectName": entry.get("subject") or "", "issuerName": entry.get("issuer") or "",
                "notValidBefore": entry.get("not_before"), "notValidAfter": entry.get("not_after"),
                "signatureAlgorithmRef": signature, "subjectPublicKeyRef": key, "certificateFormat": "X.509"}}})
        dependencies.append({"ref": ref, "dependsOn": sorted({signature, key})})
    root = "lanlens-network"
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid4()}", "version": 1,
        "metadata": {
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": "LanLens", "version": version}]},
            "component": {"type": "platform", "bom-ref": root, "name": "Network inventoried by LanLens"},
            "properties": [{"name": f"lanlens:{name}", "value": str(inventory["summary"][name])} for name in ("devices", "complete", "not_scanned")]},
        "components": components,
        "dependencies": [{"ref": root, "dependsOn": [component["bom-ref"] for component in components]}, *dependencies],
    }
