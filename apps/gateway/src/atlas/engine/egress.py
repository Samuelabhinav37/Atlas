"""
Network-egress / SSRF primitives: argument extraction, IP-literal decoding in
every legacy encoding, DNS resolution with a time box, and the private /
reserved / cloud-metadata address check.

Pure logic, lifted verbatim out of `PolicyEvaluator` (milestone 1 / PR3) so
the network `PolicyPipeline` pre-stage can share it without importing the
evaluator.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any

# Argument key names that might carry a URL / network target.
URL_ARG_KEYS = {"url", "uri", "endpoint", "address", "webhook_url", "callback_url", "target_url"}

# The only URL schemes a network-egress tool is ever allowed to use. Everything
# else (file://, gopher://, dict://, ftp://, ldap://, jar://, netdoc://, ...) is
# an SSRF primitive with no legitimate use from an agent tool call and is denied
# outright before any host inspection.
ALLOWED_URL_SCHEMES = {"http", "https"}

# Private / reserved IP networks for SSRF blocking.
BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),        # Loopback
    ipaddress.ip_network("10.0.0.0/8"),          # RFC1918
    ipaddress.ip_network("172.16.0.0/12"),       # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),      # RFC1918
    ipaddress.ip_network("169.254.0.0/16"),      # Link-local (includes cloud metadata)
    ipaddress.ip_network("0.0.0.0/8"),           # "This" network
    ipaddress.ip_network("::1/128"),             # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),            # IPv6 unique local
    ipaddress.ip_network("fe80::/10"),           # IPv6 link-local
]

# Hostnames that should always be blocked (cloud metadata, localhost aliases).
BLOCKED_HOSTNAMES = {
    "localhost",
    "metadata.google.internal",
    "metadata.internal",
    "instance-data",
}

# Cloud-metadata IPs even in non-standard forms.
METADATA_IP_RE = re.compile(r"169\.254\.169\.254|169\.254\.169\.253")

# DNS resolution during policy evaluation is best-effort and time-boxed: a slow
# or hostile resolver must not stall the request path of every agent action.
_DNS_RESOLUTION_TIMEOUT_SECONDS = 2.0


def addr_is_blocked(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True if an IP address is loopback / private / link-local / reserved / metadata.

    Covers the explicit `BLOCKED_NETWORKS` list plus every category the stdlib
    already classifies, and unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1`) so the
    v6 spelling of a v4 private address can't slip past the v4 network checks.
    """
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        return addr_is_blocked(mapped)

    if any(addr in network for network in BLOCKED_NETWORKS):
        return True

    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def literal_host_to_addr(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse a host string that is itself an IP literal, in any encoding.

    Handles the standard dotted-quad / IPv6 forms *and* the legacy encodings an
    SSRF payload uses to dodge a naive `ipaddress.ip_address()` check: a bare
    decimal integer (`2130706433`), hex (`0x7f000001`), octal-dotted
    (`0177.0.0.1`), and shorthand dotted forms -- all of which `socket.inet_aton`
    still resolves the way a real network stack would. Returns None if `host` is
    not an IP literal in any of these forms (i.e. it's a DNS name).
    """
    clean = host.strip("[]")

    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass

    # Bare integer (decimal or 0x-hex), the way inet_aton / browsers accept it.
    try:
        value = int(clean, 0)
        if 0 <= value <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(value)
        if value <= 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:
            return ipaddress.IPv6Address(value)
    except ValueError:
        pass

    # Legacy dotted encodings (octal 0177.0.0.1, hex 0x7f.0.0.1, 3-part, ...).
    try:
        packed = socket.inet_aton(clean)
        return ipaddress.IPv4Address(packed)
    except OSError:
        pass

    return None


def resolve_host_addrs(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve a DNS name to every A/AAAA address it currently points at.

    Best-effort and time-boxed. A resolution failure returns [] -- the caller
    treats "couldn't resolve" as "can't prove it's internal", not as safe, and
    still applies the literal-string metadata check. This is intentionally a
    coarse net: it does not defend against DNS rebinding between this check and
    the actual fetch, which must be re-validated at egress time by whatever
    performs the request.
    """
    prev_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(_DNS_RESOLUTION_TIMEOUT_SECONDS)
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    finally:
        socket.setdefaulttimeout(prev_timeout)

    addrs: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        sockaddr = info[4]
        try:
            addrs.append(ipaddress.ip_address(sockaddr[0]))
        except ValueError:
            continue
    return addrs


def is_private_or_reserved(hostname: str) -> bool:
    """Check whether a URL host points at a private / reserved / metadata address.

    Does not stop at a literal dotted-quad: it normalizes legacy IP encodings
    (decimal/hex/octal), unwraps IPv4-mapped IPv6, and -- when the host is a DNS
    name -- resolves it and inspects every address it currently points at, so
    `http://2130706433/`, `http://0x7f000001/`, and
    `http://name-that-resolves-to-169.254.169.254/` are all caught.
    """
    if hostname.lower().strip("[]") in BLOCKED_HOSTNAMES:
        return True

    literal = literal_host_to_addr(hostname)
    if literal is not None:
        return addr_is_blocked(literal)

    # DNS name: block if ANY resolved address is internal.
    for addr in resolve_host_addrs(hostname.strip("[]")):
        if addr_is_blocked(addr):
            return True

    # Last-ditch: the raw string still literally names a metadata IP.
    return bool(METADATA_IP_RE.search(hostname))


def extract_url_args(args: dict[str, Any]) -> list[str]:
    """Return every URL-like argument value from an argument dict."""
    urls = []
    for key in URL_ARG_KEYS:
        val = args.get(key)
        if val:
            urls.append(str(val))
    return urls
