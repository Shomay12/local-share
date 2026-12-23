"""Local network IP discovery and share URL utilities."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from urllib.parse import urlencode


def _is_private_lan_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if ip.version != 4 or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return False
    return ip.is_private


def _ip_priority(ip_str: str) -> tuple[int, str]:
    """Rank typical home/office Wi-Fi subnets ahead of virtual/VPN subnets."""
    if ip_str.startswith("192.168."):
        return (0, ip_str)
    if ip_str.startswith("10."):
        return (1, ip_str)
    if re.match(r"^172\.(1[6-9]|2\d|3[0-1])\.", ip_str):
        return (2, ip_str)
    return (3, ip_str)


def _probe_outbound_ip() -> str | None:
    """Ask the OS routing table which local interface reaches external/LAN targets."""
    for target in (("8.8.8.8", 80), ("1.1.1.1", 80), ("192.168.1.1", 80), ("10.255.255.255", 1)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.settimeout(0.15)
            sock.connect(target)
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                return ip
        except OSError:
            continue
        finally:
            sock.close()
    return None


def _scan_ifconfig_ips() -> list[str]:
    """Parse active IPv4 addresses on macOS/Linux interfaces (works completely offline)."""
    found: list[str] = []
    try:
        out = subprocess.check_output(["ifconfig"], text=True, stderr=subprocess.DEVNULL, timeout=1.5)
        for match in re.finditer(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})\b", out):
            ip = match.group(1)
            if _is_private_lan_ip(ip) and ip not in found:
                found.append(ip)
    except (OSError, subprocess.SubprocessError):
        pass
    return found


def get_local_ips() -> list[str]:
    """Return candidate LAN IPv4 addresses ordered from best to fallback."""
    candidates: list[str] = []

    primary = _probe_outbound_ip()
    if primary and _is_private_lan_ip(primary):
        candidates.append(primary)

    for ip in _scan_ifconfig_ips():
        if ip not in candidates:
            candidates.append(ip)

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if _is_private_lan_ip(ip) and ip not in candidates:
                candidates.append(ip)
    except OSError:
        pass

    if not candidates:
        return ["127.0.0.1"]

    # Keep probed outbound IP first if present; sort remaining by LAN priority
    if primary and primary in candidates:
        rest = sorted([ip for ip in candidates if ip != primary], key=_ip_priority)
        return [primary, *rest]
    return sorted(candidates, key=_ip_priority)


def get_primary_lan_ip() -> str:
    """Return the best detected local network IPv4 address."""
    return get_local_ips()[0]


def resolve_base_url(host_header: str | None = None, default_port: int = 8501, override_ip: str | None = None) -> str:
    """Determine the reachable http://<LAN_IP>:<PORT> base URL for QR codes and links."""
    port = default_port
    header_host = None

    if host_header:
        raw = host_header.split(",")[0].strip()
        if ":" in raw and not raw.endswith("]"):
            h, p = raw.rsplit(":", 1)
            header_host = h.strip()
            if p.isdigit():
                port = int(p)
        else:
            header_host = raw

    if override_ip:
        ip = override_ip.strip()
        if ip.startswith("http://") or ip.startswith("https://"):
            return ip.rstrip("/")
        if ":" in ip:
            return f"http://{ip}"
        return f"http://{ip}:{port}"

    if header_host and header_host not in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
        return f"http://{header_host}:{port}"

    lan_ip = get_primary_lan_ip()
    return f"http://{lan_ip}:{port}"


def build_share_url(base_url: str, **params: str) -> str:
    """Build a clean share URL with query parameters."""
    clean_base = base_url.rstrip("/")
    filtered = {k: v for k, v in params.items() if v}
    if not filtered:
        return f"{clean_base}/"
    return f"{clean_base}/?{urlencode(filtered)}"
