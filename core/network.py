"""Local network IP discovery, origin detection, and share URL utilities."""

from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from urllib.parse import urlencode, urlparse

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
_LOCAL_DOMAIN_SUFFIXES = (".local", ".lan", ".home", ".internal", ".localhost")
_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_FORBIDDEN_HOST_CHARS_RE = re.compile(r"[\s<>\"'`?#@\\]")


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

    if primary and primary in candidates:
        rest = sorted([ip for ip in candidates if ip != primary], key=_ip_priority)
        return [primary, *rest]
    return sorted(candidates, key=_ip_priority)


def get_primary_lan_ip() -> str:
    """Return the best detected local network IPv4 address."""
    return get_local_ips()[0]


def _is_valid_hostname(host: str) -> bool:
    """Return True if host is a valid IPv4/IPv6 literal or DNS hostname."""
    if not host or len(host) > 253:
        return False

    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_unspecified or ip.is_multicast)
    except ValueError:
        pass

    if host.endswith("."):
        host = host[:-1]
    labels = host.split(".")
    if any(not _LABEL_RE.match(lbl) for lbl in labels):
        return False
    # Reject malformed numeric strings like 999.999.1.1 (top-level label cannot be all digits)
    if labels[-1].isdigit():
        return False
    return True


def validate_custom_host(raw: str) -> tuple[str | None, str | None]:
    """Validate and normalize a custom IP, host[:port], or http(s)://host[:port] override.

    Returns (normalized_value, error_message). Empty input returns (None, None).
    """
    text = (raw or "").strip()
    if not text:
        return None, None

    if _FORBIDDEN_HOST_CHARS_RE.search(text) or any(ord(ch) < 32 for ch in text):
        return None, "Enter a valid IP address or hostname (for example `192.168.1.42` or `share.local`)."

    has_scheme = "://" in text
    if has_scheme:
        scheme_part = text.split("://", 1)[0].lower()
        if scheme_part not in ("http", "https"):
            return None, "Only `http://` or `https://` addresses are allowed."
        candidate_url = text
    else:
        candidate_url = f"http://{text}"

    try:
        parsed = urlparse(candidate_url)
    except ValueError:
        return None, "Enter a valid IP address or hostname (for example `192.168.1.42`)."

    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
        return None, "Custom host cannot include paths, credentials, or query parameters."

    hostname = (parsed.hostname or "").strip()
    if not _is_valid_hostname(hostname):
        return None, "Enter a valid IP address or hostname (for example `192.168.1.42` or `share.local`)."

    try:
        port = parsed.port
    except ValueError:
        return None, "Port must be a number between 1 and 65535."

    if port is not None and not (1 <= port <= 65535):
        return None, "Port must be a number between 1 and 65535."

    formatted_host = f"[{hostname}]" if ":" in hostname else hostname
    if has_scheme:
        scheme = parsed.scheme.lower()
        if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            return f"{scheme}://{formatted_host}:{port}", None
        return f"{scheme}://{formatted_host}", None

    if port is not None:
        return f"{formatted_host}:{port}", None
    return formatted_host, None


def is_local_origin(url_or_host: str | None) -> bool:
    """Return True when the URL/host is loopback, private LAN, or a local domain."""
    if not url_or_host:
        return True

    raw = url_or_host.strip()
    if "://" not in raw:
        raw = f"http://{raw}"

    try:
        hostname = (urlparse(raw).hostname or "").lower()
    except ValueError:
        return False

    if not hostname:
        return True
    if hostname in _LOOPBACK_HOSTS or hostname.endswith(_LOCAL_DOMAIN_SUFFIXES):
        return True

    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def _format_origin(scheme: str, hostname: str, port: int | None) -> str:
    host_fmt = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port}"


def _parse_host_header(raw_header: str) -> tuple[str | None, int | None]:
    raw = raw_header.split(",")[0].strip()
    if not raw:
        return None, None
    try:
        parsed = urlparse(f"http://{raw}")
        return parsed.hostname, parsed.port
    except ValueError:
        return None, None


def resolve_base_url(
    host_header: str | None = None,
    default_port: int = 8501,
    override_ip: str | None = None,
    *,
    browser_url: str | None = None,
    forwarded_proto: str | None = None,
    forwarded_host: str | None = None,
) -> str:
    """Determine the reachable base URL for QR codes and share links.

    Respects HTTPS / reverse-proxy origins (e.g. Streamlit Community Cloud) without
    injecting `:8501` or downgrading to HTTP, and only resolves loopback addresses
    or custom host overrides when running in a local/LAN environment.
    """
    scheme = "http"
    hostname: str | None = None
    port: int | None = None

    # 1. Prefer the exact origin seen by the user's browser (st.context.url)
    if browser_url:
        try:
            parsed = urlparse(browser_url.strip())
            if parsed.scheme in ("http", "https") and parsed.hostname:
                scheme = parsed.scheme.lower()
                hostname = parsed.hostname
                port = parsed.port
        except ValueError:
            hostname = None

    # 2. Fallback to reverse-proxy / HTTP Host headers
    if not hostname:
        raw_host = (forwarded_host or host_header or "").strip()
        if raw_host:
            parsed_host, parsed_port = _parse_host_header(raw_host)
            if parsed_host and _is_valid_hostname(parsed_host):
                hostname = parsed_host
                port = parsed_port
                proto_clean = (forwarded_proto or "").split(",")[0].strip().lower()
                if proto_clean in ("http", "https"):
                    scheme = proto_clean
                elif port is None and not is_local_origin(hostname):
                    scheme = "https"

    # Determine detected origin before considering overrides
    local_env = is_local_origin(hostname)
    detected_port = port
    if local_env and detected_port is None and scheme == "http":
        # Preserve default_port for local loopback/LAN dev if Host header omitted port
        if not hostname or hostname.lower() in _LOOPBACK_HOSTS:
            detected_port = default_port

    # 3. Apply custom host override ONLY in local/LAN mode and ONLY if strictly valid
    if local_env and override_ip:
        normalized, err = validate_custom_host(override_ip)
        if normalized and not err:
            if normalized.startswith(("http://", "https://")):
                return normalized.rstrip("/")
            parsed_ov = urlparse(f"http://{normalized}")
            ov_host = parsed_ov.hostname or normalized
            ov_port = parsed_ov.port if parsed_ov.port is not None else (detected_port or default_port)
            return _format_origin(scheme, ov_host, ov_port)

    # 4. In local loopback access (e.g. http://localhost:8501), substitute LAN IP for phone QR scans
    if not hostname or hostname.lower() in _LOOPBACK_HOSTS:
        lan_ip = get_primary_lan_ip()
        return _format_origin("http", lan_ip, detected_port or default_port)

    return _format_origin(scheme, hostname, detected_port)


def build_share_url(base_url: str, **params: str) -> str:
    """Build a clean share URL with query parameters."""
    clean_base = base_url.rstrip("/")
    filtered = {k: v for k, v in params.items() if v}
    if not filtered:
        return f"{clean_base}/"
    return f"{clean_base}/?{urlencode(filtered)}"
