"""Offline URL validation, safe normalization, and SSRF IP checks (Block 5).

Security notes:
- Performs zero network I/O or DNS lookups.
- Never mutates the caller's original displayed URL string.
- Blocks non-public, loopback, private, link-local, multicast, reserved,
  unspecified, and cloud-metadata IP ranges when validating IP addresses
  (OWASP SSRF Prevention Cheat Sheet).
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from app.schemas.analysis import ValidatedUrl

ALLOWED_WEB_SCHEMES = frozenset({"http", "https"})

_DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

# Conservative RFC 1034/1035-compatible label check for ASCII DNS names.
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

# Cloud metadata addresses explicitly checked in addition to ipaddress flags.
_CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)

# Single-label or dotted numeric/hex/octal representations often used to bypass filters.
_DECIMAL_IP_RE = re.compile(r"^\d+$")
_HEX_IP_RE = re.compile(r"^0x[0-9a-f]+$", re.IGNORECASE)
_OCTAL_OR_HEX_DOTTED_RE = re.compile(
    r"^(?:(?:0x[0-9a-f]+|0\d+|\d+)\.){1,3}(?:0x[0-9a-f]+|0\d+|\d+)$",
    re.IGNORECASE,
)


class UrlValidationError(ValueError):
    """Raised when a URL fails strict structural or scheme validation."""


def validate_and_normalize_url(
    raw_url: str,
    *,
    max_length: int = 4096,
) -> ValidatedUrl:
    """Validate an HTTP/HTTPS URL and return normalized analysis metadata."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise UrlValidationError("URL is empty or invalid.")

    if len(raw_url) > max_length:
        raise UrlValidationError(f"URL exceeds maximum length ({max_length} characters).")

    candidate = raw_url.strip()
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise UrlValidationError("URL contains whitespace or control characters.")

    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as exc:
        raise UrlValidationError("URL syntax or port is invalid.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_WEB_SCHEMES:
        raise UrlValidationError(f"Disallowed URL scheme '{scheme or '(missing)'}'.")

    if not candidate.lower().startswith(f"{scheme}://"):
        raise UrlValidationError("Web URL must include '://'.")

    raw_host = parsed.hostname
    if not raw_host:
        raise UrlValidationError("URL is missing a hostname.")

    warnings: list[str] = []
    # Strip trailing root dot only for normalized comparison.
    host_for_check = raw_host.rstrip(".").lower()
    if not host_for_check:
        raise UrlValidationError("URL hostname is empty.")

    has_userinfo = parsed.username is not None or parsed.password is not None
    if has_userinfo:
        warnings.append("URL contains embedded userinfo ('@') before the host.")

    is_ip_literal = False
    is_non_public_ip = False
    is_obfuscated_ip = False
    has_punycode = False
    ascii_hostname = host_for_check

    parsed_ip = _try_parse_ip(host_for_check)
    if parsed_ip is not None:
        is_ip_literal = True
        is_non_public_ip = is_disallowed_ip(parsed_ip)
        ascii_hostname = str(parsed_ip)
        warnings.append("URL uses an IP address instead of a domain name.")
        if is_non_public_ip:
            warnings.append(
                "URL targets a non-public, loopback, private, link-local, or metadata IP address."
            )
    elif is_obfuscated_ip_host(host_for_check):
        is_ip_literal = True
        is_obfuscated_ip = True
        is_non_public_ip = True
        warnings.append(
            "Hostname uses an obfuscated numeric IP format, which is commonly used to evade checks."
        )
    else:
        ascii_hostname, has_punycode = _normalize_domain(host_for_check)
        if has_punycode:
            warnings.append(
                "Domain uses internationalized/punycode encoding ('xn--'); inspect carefully for lookalikes."
            )
        if ascii_hostname == "localhost" or ascii_hostname.endswith(".localhost"):
            is_non_public_ip = True
            warnings.append("URL targets localhost and should not be fetched server-side.")

    if scheme == "http":
        warnings.append("Uses unencrypted HTTP instead of HTTPS.")

    if port is not None and port != _DEFAULT_PORTS[scheme]:
        warnings.append(f"Uses non-standard port {port} for {scheme.upper()}.")

    netloc = _build_normalized_netloc(
        ascii_hostname=ascii_hostname,
        is_ipv6=isinstance(parsed_ip, ipaddress.IPv6Address),
        scheme=scheme,
        port=port,
    )
    path = parsed.path or "/"
    normalized_url = urlunsplit((scheme, netloc, path, parsed.query, ""))

    return ValidatedUrl(
        raw_url=raw_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=host_for_check,
        ascii_hostname=ascii_hostname,
        port=port,
        path=path,
        query=parsed.query,
        has_userinfo=has_userinfo,
        is_ip_literal=is_ip_literal,
        is_non_public_ip=is_non_public_ip,
        is_obfuscated_ip=is_obfuscated_ip,
        has_punycode=has_punycode,
        warnings=warnings,
    )


def is_disallowed_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True if an IP must be blocked under SSRF protections."""
    # Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1) so they cannot bypass checks.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return is_disallowed_ip(ip.ipv4_mapped)

    if ip in _CLOUD_METADATA_IPS:
        return True

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def is_non_public_ip_str(value: str) -> bool:
    """String wrapper around `is_disallowed_ip`; fails closed for obfuscated numeric hosts."""
    cleaned = value.strip().strip("[]").split("%", 1)[0]
    parsed = _try_parse_ip(cleaned)
    if parsed is not None:
        return is_disallowed_ip(parsed)
    return is_obfuscated_ip_host(cleaned)


def is_obfuscated_ip_host(hostname: str) -> bool:
    """Detect decimal, hex, or short/octal dotted IPv4 notations."""
    if _DECIMAL_IP_RE.match(hostname) or _HEX_IP_RE.match(hostname):
        return True
    if _OCTAL_OR_HEX_DOTTED_RE.match(hostname):
        # Standard canonical dotted IPv4 is already handled by _try_parse_ip.
        return _try_parse_ip(hostname) is None
    return False


def _try_parse_ip(
    hostname: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = hostname.strip("[]")
    # Strip IPv6 zone identifier if present (e.g., fe80::1%en0)
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _normalize_domain(hostname: str) -> tuple[str, bool]:
    """Encode a domain to IDNA ASCII and detect punycode labels."""
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise UrlValidationError("URL hostname contains invalid internationalized characters.") from exc

    if len(ascii_host) > 253:
        raise UrlValidationError("URL hostname exceeds maximum DNS length (253 characters).")

    labels = ascii_host.split(".")
    if any(not _DNS_LABEL_RE.match(label) for label in labels):
        raise UrlValidationError("URL hostname contains invalid DNS labels.")

    has_punycode = any(label.startswith("xn--") for label in labels) or ascii_host != hostname
    return ascii_host, has_punycode


MAX_REDIRECT_HOPS = 5


def validate_redirect_target(
    target_url: str,
    *,
    hop_count: int = 0,
    max_hops: int = MAX_REDIRECT_HOPS,
    resolved_ips: list[str] | None = None,
) -> ValidatedUrl:
    """Validate a candidate redirect destination before any isolated fetch (OWASP SSRF).

    Re-checks redirect count, scheme (`http`/`https` only), hostname/IP literals,
    and optional resolved DNS IP addresses. Raises `UrlValidationError` if blocked.
    """
    if hop_count > max_hops:
        raise UrlValidationError(
            f"Redirect chain exceeded maximum allowed hops ({max_hops})."
        )

    validated = validate_and_normalize_url(target_url)
    if validated.is_non_public_ip or validated.is_obfuscated_ip:
        raise UrlValidationError(
            "Redirect target resolves to a blocked non-public, loopback, private, "
            "link-local, or cloud-metadata address."
        )

    if resolved_ips:
        for ip_str in resolved_ips:
            if is_non_public_ip_str(ip_str):
                raise UrlValidationError(
                    f"Redirect target DNS IP '{ip_str}' is blocked by SSRF protections."
                )

    return validated


def _build_normalized_netloc(
    *,
    ascii_hostname: str,
    is_ipv6: bool,
    scheme: str,
    port: int | None,
) -> str:
    host_part = f"[{ascii_hostname}]" if is_ipv6 else ascii_hostname
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        return f"{host_part}:{port}"
    return host_part
