"""Decide which side of a flow is the server, and what is kept of it (#85).

Standard library only, so the rules can be tested on their own.
"""
from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Optional

INTERNET = "internet"
PROTOCOLS = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 112: "VRRP", 132: "SCTP"}
SERVICES = {
    20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3",
    111: "RPC", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB", 143: "IMAP", 161: "SNMP", 162: "SNMP trap", 179: "BGP", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE", 514: "Syslog", 515: "LPD", 546: "DHCPv6", 547: "DHCPv6", 548: "AFP", 554: "RTSP", 587: "SMTP",
    631: "IPP", 636: "LDAPS", 853: "DNS over TLS", 873: "rsync", 902: "VMware", 989: "FTPS", 990: "FTPS", 993: "IMAPS", 995: "POP3S", 1194: "OpenVPN",
    1433: "SQL Server", 1434: "SQL Server", 1521: "Oracle", 1812: "RADIUS", 1813: "RADIUS", 1883: "MQTT", 1900: "SSDP", 2049: "NFS", 2055: "NetFlow",
    2375: "Docker", 2376: "Docker", 2379: "etcd", 3128: "Proxy", 3260: "iSCSI", 3268: "Global catalog", 3269: "Global catalog", 3306: "MySQL", 3389: "RDP",
    4500: "IPsec NAT", 4739: "IPFIX", 5060: "SIP", 5061: "SIPS", 5201: "iperf", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5601: "Kibana", 5671: "AMQPS", 5672: "AMQP",
    5900: "VNC", 5985: "WinRM", 5986: "WinRM", 6343: "sFlow", 6379: "Redis", 6443: "Kubernetes", 8006: "Proxmox", 8080: "HTTP", 8443: "HTTPS", 8883: "MQTTS",
    9000: "Port 9000", 9090: "Port 9090", 9092: "Kafka", 9100: "Printing", 9200: "Elasticsearch", 9300: "Elasticsearch", 10050: "Zabbix", 10051: "Zabbix",
    11211: "Memcached", 25565: "Minecraft", 27017: "MongoDB", 51820: "WireGuard",
}
_EPHEMERAL = 32768
_WITH_PORTS = {6, 17, 132}


@lru_cache(maxsize=65536)
def place(address: str, keep_external: bool) -> Optional[str]:
    """The address to store, ``internet`` for outside hosts, None for multicast.

    Which websites a person visits is personal data and not needed to see how
    the own systems depend on each other, so outside hosts are not stored
    unless an administrator decides otherwise.
    """
    ip = ipaddress.ip_address(address)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or str(ip) == "255.255.255.255":
        return None
    return str(ip) if keep_external or not ip.is_global else INTERNET


def server_port(source_port: int, destination_port: int) -> tuple[Optional[bool], int]:
    """(True if the destination is the server, port); None if neither side is."""
    ports = (source_port, destination_port)
    if not all(ports):
        return (None, 0) if not any(ports) else (bool(destination_port), max(ports))
    known = [port in SERVICES for port in ports]
    if known[0] != known[1]:
        return known[1], destination_port if known[1] else source_port
    if ports[0] == ports[1]:
        return None, destination_port
    low = min(ports)
    if low >= _EPHEMERAL:
        # Both temporary: calls, peer-to-peer. One row per port would be noise.
        return None, 0
    return destination_port == low, low


def relation(source: str, destination: str, protocol: int, source_port: int, destination_port: int,
             keep_external: bool) -> Optional[tuple[str, str, int, int]]:
    """(client, server, protocol, port), the same for both directions of a connection."""
    left, right = place(source, keep_external), place(destination, keep_external)
    if left is None or right is None or left == right:
        return None
    is_destination, port = server_port(source_port, destination_port) if protocol in _WITH_PORTS else (None, 0)
    if is_destination is None:
        # No server: one fixed order keeps both directions together.
        first, second = sorted((left, right), key=lambda value: (value == INTERNET, value))
        return first, second, protocol, port
    return (left, right, protocol, port) if is_destination else (right, left, protocol, port)


def service_name(protocol: int, port: int) -> str:
    if protocol not in _WITH_PORTS:
        return PROTOCOLS.get(protocol, f"IP protocol {protocol}")
    return SERVICES.get(port, "") if port else ""
