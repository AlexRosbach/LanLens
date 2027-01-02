"""Certificates found on devices (#191, #195): collectors, parsing and status.

Agents and scans transfer public certificates only, never private keys. The
server parses them once, so Windows, Linux and network endpoints give the same
fields. Nothing but the parsed metadata is stored.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

CERTIFICATE_FINDING_TYPE = "certificate"
CERTIFICATE_FINDING_KEY = "local_certificates"
EXPIRING_DAYS = 30
MAX_CERTIFICATES = 500
MAX_DER_BYTES = 32_768
STATUSES = ("expired", "critical", "expiring", "valid", "not_yet_valid")
CRITICAL_DAYS = 7

# Local computer stores that hold certificates of this server. Trusted root and
# intermediate stores are left out: they list hundreds of foreign authorities.
# Identical in LanLensAgent.cs (CertificateCommand); it must not contain ".
WINDOWS_CERTIFICATE_COMMAND = (
    "$ProgressPreference='SilentlyContinue'; $r=New-Object System.Collections.ArrayList; $n=0; $omitted=0; $unreadable=@(); "
    "foreach ($s in @('My','WebHosting','Remote Desktop')) { "
    "try { $items=@(Get-ChildItem -LiteralPath ('Cert:\\LocalMachine\\'+$s) -ErrorAction Stop) } "
    "catch [System.Management.Automation.ItemNotFoundException] { continue } "
    "catch { $unreadable+=$s; continue }; foreach ($c in $items) { "
    "if ($c.RawData -eq $null) { continue }; $b=[Convert]::ToBase64String($c.RawData); "
    "if ($n+$b.Length -gt 100000) { $omitted++; continue }; $n+=$b.Length+200; "
    "[void]$r.Add([pscustomobject]@{Store=$s; Name=[string]$c.FriendlyName; PrivateKey=[bool]$c.HasPrivateKey; Der=$b}) } }; "
    "[pscustomobject]@{Format='lanlens-certificates'; Omitted=$omitted; Unreadable=$unreadable; Certificates=@($r.ToArray())} | ConvertTo-Json -Compress -Depth 4"
)

LINUX_MARKER = "#lanlens-certificates"
# Places where servers keep their own certificates. /etc/ssl/certs is the
# bundle of trusted authorities and therefore skipped.
LINUX_CERTIFICATE_PATHS = (
    "/etc/letsencrypt/live", "/etc/ssl", "/etc/pki/tls/certs", "/etc/pki/nginx", "/etc/nginx", "/etc/apache2", "/etc/httpd",
    "/etc/haproxy", "/etc/caddy", "/etc/traefik", "/etc/postfix", "/etc/dovecot", "/etc/ldap", "/etc/openldap", "/etc/mysql",
    "/etc/postgresql", "/etc/cockpit/ws-certs.d", "/etc/pve/local", "/etc/openvpn", "/etc/docker/certs.d", "/etc/kubernetes/pki",
    "/opt/certs", "/srv/certs",
)
LINUX_CERTIFICATE_COMMAND = (
    "command -v find >/dev/null 2>&1 && command -v awk >/dev/null 2>&1 || exit 0; "
    f"echo '{LINUX_MARKER}'; "
    f"for d in {' '.join(LINUX_CERTIFICATE_PATHS)}; do "
    "if [ ! -e \"$d\" ]; then p=$d; while [ -n \"$p\" ] && [ ! -e \"$p\" ]; do p=${p%/*}; done; "
    "if [ -n \"$p\" ] && [ ! -x \"$p\" ]; then echo \"#unreadable:$d\"; fi; continue; fi; "
    "if [ ! -r \"$d\" ] || [ ! -x \"$d\" ]; then echo \"#unreadable:$d\"; continue; fi; "
    "find -L \"$d\" -maxdepth 4 -type f -size -129 \\( -name '*.pem' -o -name '*.crt' -o -name '*.cer' -o -name '*.cert' \\) 2>/dev/null || echo \"#unreadable:$d\"; "
    "done | awk '/^#/ || !/^\\/etc\\/ssl\\/certs\\//' | awk 'NR > 400 {print \"#limited\"; exit} {print}' | while IFS= read -r f; do "
    "case \"$f\" in '#'*) echo \"$f\"; continue;; esac; "
    "c=$(grep -c -- '-----BEGIN CERTIFICATE-----' \"$f\" 2>/dev/null); "
    "if [ $? -gt 1 ]; then echo \"#unreadable:$f\"; continue; fi; "
    "[ \"${c:-0}\" -ge 1 ] && [ \"$c\" -le 8 ] || continue; echo \"#file:$f\"; "
    "awk '/-----BEGIN CERTIFICATE-----/{p=1} p{print} /-----END CERTIFICATE-----/{if(p) exit}' \"$f\" 2>/dev/null; "
    "done | head -c 140000"
)

_PURPOSES = {
    "1.3.6.1.5.5.7.3.1": "server_auth", "1.3.6.1.5.5.7.3.2": "client_auth", "1.3.6.1.5.5.7.3.3": "code_signing",
    "1.3.6.1.5.5.7.3.4": "email_protection", "1.3.6.1.5.5.7.3.8": "time_stamping", "1.3.6.1.5.5.7.3.9": "ocsp_signing",
    "1.3.6.1.4.1.311.54.1.2": "remote_desktop", "1.3.6.1.4.1.311.10.3.4": "file_encryption",
    "1.3.6.1.4.1.311.20.2.2": "smart_card_logon", "2.5.29.37.0": "any",
}
_SIGNATURES = {
    "1.2.840.113549.1.1.4": "MD5-RSA", "1.2.840.113549.1.1.5": "SHA1-RSA", "1.2.840.113549.1.1.11": "SHA256-RSA",
    "1.2.840.113549.1.1.12": "SHA384-RSA", "1.2.840.113549.1.1.13": "SHA512-RSA", "1.2.840.113549.1.1.14": "SHA224-RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.10045.4.1": "SHA1-ECDSA", "1.2.840.10045.4.3.1": "SHA224-ECDSA",
    "1.2.840.10045.4.3.2": "SHA256-ECDSA", "1.2.840.10045.4.3.3": "SHA384-ECDSA", "1.2.840.10045.4.3.4": "SHA512-ECDSA",
    "1.2.840.10040.4.3": "SHA1-DSA", "2.16.840.1.101.3.4.3.2": "SHA256-DSA", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}
_PEM = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL)


def _time(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(value: Any, limit: int = 500) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:limit]


def _key(cert: x509.Certificate) -> tuple[str, Optional[int], Optional[str]]:
    try:
        key = cert.public_key()
    except Exception:  # an algorithm this cryptography version does not know
        oid = cert.public_key_algorithm_oid.dotted_string
        return _SIGNATURES.get(oid, oid), None, None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.key_size, key.curve.name
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None
    for kind, name, size in ((ed25519.Ed25519PublicKey, "Ed25519", 256), (ed448.Ed448PublicKey, "Ed448", 456),
                             (x25519.X25519PublicKey, "X25519", 256), (x448.X448PublicKey, "X448", 448)):
        if isinstance(key, kind):
            return name, size, None
    oid = cert.public_key_algorithm_oid.dotted_string
    return _SIGNATURES.get(oid, type(key).__name__), None, None


def _extension(cert: x509.Certificate, kind: Any) -> Any:
    try:
        return cert.extensions.get_extension_for_class(kind).value
    except Exception:  # absent or malformed; the certificate is still listed
        return None


def parse_certificate(der: bytes) -> dict[str, Any]:
    """Metadata of one certificate. Raises ValueError for unusable input."""
    if not der or len(der) > MAX_DER_BYTES:
        raise ValueError("Certificate size is not supported")
    cert = x509.load_der_x509_certificate(der)
    names = _extension(cert, x509.SubjectAlternativeName)
    sans = [str(getattr(name, "value", "")) for name in names or []
            if isinstance(name, (x509.DNSName, x509.IPAddress, x509.RFC822Name, x509.UniformResourceIdentifier))]
    usage = _extension(cert, x509.ExtendedKeyUsage)
    constraints = _extension(cert, x509.BasicConstraints)
    common = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    subject, issuer = _clean(cert.subject.rfc4514_string(), 1000), _clean(cert.issuer.rfc4514_string(), 1000)
    algorithm, size, curve = _key(cert)
    signature = cert.signature_algorithm_oid.dotted_string
    return {
        "thumbprint": cert.fingerprint(hashes.SHA1()).hex().upper(),  # nosec B303 - the identifier Windows shows
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "common_name": _clean(common[0].value if common else (sans[0] if sans else subject)),
        "subject": subject, "issuer": issuer, "serial": format(cert.serial_number, "X"),
        "not_before": _time(cert.not_valid_before_utc), "not_after": _time(cert.not_valid_after_utc),
        "sans": [_clean(san, 255) for san in sans[:100]],
        "purposes": [_PURPOSES.get(oid.dotted_string, oid.dotted_string) for oid in usage or []][:20],
        "is_ca": bool(constraints and constraints.ca), "self_signed": cert.subject == cert.issuer,
        "key_algorithm": algorithm, "key_size": size, "curve": curve,
        "signature_algorithm": _SIGNATURES.get(signature, signature),
    }


def _der(text: Any) -> bytes:
    try:
        return base64.b64decode(re.sub(r"\s+", "", str(text)), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid certificate encoding") from exc


def _windows_items(value: dict[str, Any]) -> Optional[list[dict[str, Any]]]:
    items = value.get("Certificates")
    if isinstance(items, dict):
        # PowerShell 5 can wrap an array, or drop it around a single entry.
        items = [items] if "Der" in items else items.get("value")
    if not isinstance(items, list) or not all(isinstance(item, dict) for item in items):
        return None
    return [{"der": item.get("Der"), "store": _clean(item.get("Store"), 64), "friendly_name": _clean(item.get("Name"), 255),
             "private_key": bool(item.get("PrivateKey"))} for item in items]


def _linux_items(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    items, unreadable = [], []
    for block in re.split(r"(?m)^(?=#(?:file|unreadable):)", text):
        kind, _, rest = block.partition(":")
        path, _, body = rest.partition("\n")
        if kind == "#unreadable":
            unreadable.append(_clean(path, 400))
        elif kind == "#file" and (match := _PEM.search(body)):
            items.append({"der": match.group(1), "store": _clean(path, 400), "friendly_name": "", "private_key": None})
        elif kind == "#file":
            unreadable.append(_clean(path, 400))
    return items, unreadable


def normalize_certificates(value: Any) -> Optional[dict[str, Any]]:
    """The stored form of a collector result, or None if it is not one.

    ``None`` keeps the previous observation; a valid result without
    certificates says that the device has none.
    """
    omitted, unreadable = 0, []
    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if isinstance(value, str) and value.startswith(LINUX_MARKER):
        items, unreadable = _linux_items(value)
        if "\n#limited" in value or len(value.encode("utf-8")) >= 140000:
            omitted = 1  # At least one record was cut off.
    elif isinstance(value, dict) and value.get("Format") == "lanlens-certificates":
        items = _windows_items(value)
        if items is None:
            return None
        if isinstance(value.get("Unreadable"), list):
            unreadable = [_clean(store, 64) for store in value["Unreadable"] if isinstance(store, str)]
        omitted = value.get("Omitted") if isinstance(value.get("Omitted"), int) else 0
    else:
        return None
    found: dict[str, dict[str, Any]] = {}
    invalid = 0
    for item in items:
        try:
            entry = parse_certificate(_der(item["der"]))
        except Exception:
            invalid += 1
            continue
        known = found.get(entry["sha256"])
        if known is None:
            if len(found) >= MAX_CERTIFICATES:
                omitted += 1
                continue
            known = found[entry["sha256"]] = {**entry, "stores": [], "friendly_name": "", "has_private_key": item["private_key"]}
        # The same certificate in several stores or files is one certificate.
        if item["store"] and item["store"] not in known["stores"]:
            known["stores"].append(item["store"])
        known["friendly_name"] = known["friendly_name"] or item["friendly_name"]
        known["has_private_key"] = known["has_private_key"] or item["private_key"]
    entries = sorted(found.values(), key=lambda entry: (entry["not_after"], entry["sha256"]))
    for entry in entries:
        entry["stores"].sort()
    return {"certificates": entries, "omitted": max(0, omitted), "invalid": invalid, "unreadable": sorted(set(unreadable) - {""})}


def certificate_entries(value: Any) -> list[dict[str, Any]]:
    """Entries of a stored finding; unknown shapes give an empty list."""
    rows = value.get("certificates") if isinstance(value, dict) else None
    return [row for row in rows if isinstance(row, dict) and row.get("sha256")] if isinstance(rows, list) else []


def parse_time(value: Any) -> Optional[datetime]:
    """A stored time as naive UTC."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value
    try:
        return parse_time(datetime.fromisoformat(str(value).replace("Z", "+00:00")))
    except ValueError:
        return None


def certificate_status(entry: dict[str, Any], now: Optional[datetime] = None) -> str:
    now = now or datetime.now(timezone.utc).replace(tzinfo=None)
    end, start = parse_time(entry.get("not_after")), parse_time(entry.get("not_before"))
    if end is None:
        return "valid"
    if end < now:
        return "expired"
    if start is not None and start > now:
        return "not_yet_valid"
    if end - now <= timedelta(days=CRITICAL_DAYS):
        return "critical"
    return "expiring" if end - now <= timedelta(days=EXPIRING_DAYS) else "valid"


def describe_changes(before: Any, after: Any) -> Optional[str]:
    """Timeline text: renewals keep their name, so both dates are named."""
    old, new = ({entry["sha256"]: entry for entry in certificate_entries(value)} for value in (before, after))
    added = [entry for key, entry in new.items() if key not in old]
    removed = [entry for key, entry in old.items() if key not in new]
    names = {entry.get("common_name") for entry in old.values()}

    def text(entries: Iterable[dict[str, Any]]) -> str:
        rows = [f"{entry.get('common_name')} (until {str(entry.get('not_after'))[:10]})" for entry in entries]
        return ", ".join(rows[:10]) + (f" (+{len(rows) - 10} more)" if len(rows) > 10 else "")
    parts = [(label, text(entries)) for label, entries in (
        ("renewed", [entry for entry in added if entry.get("common_name") in names]),
        ("new", [entry for entry in added if entry.get("common_name") not in names]), ("no longer present", removed)) if entries]
    return "; ".join(f"{label}: {value}" for label, value in parts) or None
