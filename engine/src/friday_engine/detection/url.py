"""Safe URL parsing and normalization (FR-D1).

The goal is to see a URL the way a browser does, so the rules look at the host
the browser will actually connect to, and then keep only what's safe to store.

What comes out:

- the host in ASCII form (punycode for IDNs), lowercased, without a trailing dot
- IPv4 hosts written in decimal, hex or octal turned into dotted form, as
  browsers do (``http://3232235777/`` is ``192.168.1.1``)
- default ports dropped
- a redacted form with no userinfo, no fragment and no query values (T3, T20)

Anything that can't be parsed raises :class:`UrlParseError`. The caller reports
that as an "unknown" verdict, never as "not detected".
"""

import ipaddress
import unicodedata
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import parse_qsl, quote, unquote, urlsplit

MAX_URL_LENGTH = 8192
MAX_QUERY_KEYS = 32
_DEFAULT_PORTS = {"http": 80, "https": 443}
_LABEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")
# Characters a browser refuses in a host. Seeing one means the input is malformed.
_FORBIDDEN_HOST_CHARS = frozenset(" #%/:<>?@[\\]^|")


class UrlParseError(ValueError):
    """The input can't be treated as an http(s) URL."""


class HostKind(StrEnum):
    DOMAIN = "domain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"


@dataclass(frozen=True, slots=True)
class NormalizedUrl:
    scheme: str
    host: str  # ASCII form: punycode for IDNs, dotted form for IPv4
    host_unicode: str  # what the user may see in the address bar
    host_kind: HostKind
    port: int | None  # None when it's the scheme's default
    path: str
    query_keys: tuple[str, ...]
    had_userinfo: bool
    userinfo_looks_like_host: bool  # e.g. https://paypal.com@evil.example/
    ip_was_obfuscated: bool  # the IPv4 host wasn't written in plain dotted form
    original_length: int

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(self.host.split(".")) if self.host_kind is HostKind.DOMAIN else ()

    @property
    def unicode_labels(self) -> tuple[str, ...]:
        return tuple(self.host_unicode.split(".")) if self.host_kind is HostKind.DOMAIN else ()

    def redacted(self) -> str:
        """The form that may be stored or logged: no userinfo, fragment or query values."""
        host = f"[{self.host}]" if self.host_kind is HostKind.IPV6 else self.host
        port = f":{self.port}" if self.port is not None else ""
        query = ("?" + "&".join(self.query_keys)) if self.query_keys else ""
        return f"{self.scheme}://{host}{port}{self.path}{query}"


def _parse_ipv4_number(part: str) -> int | None:
    """One part of a WHATWG IPv4 address: decimal, 0x hex or leading-zero octal."""
    if part == "":
        return None
    base = 10
    if part[:2] in ("0x", "0X"):
        part, base = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        part, base = part[1:], 8
    if part == "":
        return 0
    try:
        return int(part, base)
    except ValueError:
        return None


def _parse_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse a host as IPv4 the way browsers do (WHATWG URL, "IPv4 parser").

    Returns None if the host isn't meant to be an IPv4 address. Raises if it ends
    in a number (so the browser would treat it as IPv4) but isn't a valid one.
    """
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    last = parts[-1]
    # WHATWG "ends in a number": all digits, or a valid hex/octal number. "09" counts
    # (and then fails as bad octal), so it can't slip through as a domain name.
    if not (last.isascii() and last.isdigit()) and _parse_ipv4_number(last) is None:
        return None  # last label isn't numeric: it's a domain name
    if len(parts) > 4:
        raise UrlParseError("host looks like an IPv4 address but has too many parts")
    numbers = []
    for part in parts:
        n = _parse_ipv4_number(part)
        if n is None:
            raise UrlParseError("host looks like an IPv4 address but isn't valid")
        numbers.append(n)
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        raise UrlParseError("IPv4 address is out of range")
    value = numbers[-1]
    for i, n in enumerate(numbers[:-1]):
        value += n * 256 ** (3 - i)
    return ipaddress.IPv4Address(value)


def _to_ascii_label(label: str) -> str:
    if label.isascii():
        return label
    try:
        return label.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise UrlParseError("host has an invalid internationalized label") from exc


def _to_unicode_label(label: str) -> str:
    if not label.startswith("xn--"):
        return label
    try:
        decoded = label.encode("ascii").decode("idna")
    except UnicodeError as exc:
        raise UrlParseError("host has an invalid punycode label") from exc
    if _to_ascii_label(decoded) != label:
        # Punycode that doesn't round-trip is a sign of a crafted label.
        raise UrlParseError("host has a non-canonical punycode label")
    return decoded


def _normalize_domain(host: str) -> tuple[str, str]:
    host = unicodedata.normalize("NFKC", host).lower()
    # Browsers also accept the ideographic and other full-width dots as separators.
    for dot in ("。", "．", "｡"):
        host = host.replace(dot, ".")
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise UrlParseError("URL has no host")
    if any(c in _FORBIDDEN_HOST_CHARS for c in host):
        raise UrlParseError("host contains a forbidden character")

    ascii_labels = []
    for label in host.split("."):
        if not label:
            raise UrlParseError("host has an empty label")
        ascii_label = _to_ascii_label(label)
        if len(ascii_label) > 63:
            raise UrlParseError("host label is longer than 63 characters")
        if not set(ascii_label) <= _LABEL_CHARS:
            raise UrlParseError("host contains characters that aren't allowed")
        ascii_labels.append(ascii_label)
    ascii_host = ".".join(ascii_labels)
    if len(ascii_host) > 253:
        raise UrlParseError("host is longer than 253 characters")
    unicode_host = ".".join(_to_unicode_label(label) for label in ascii_labels)
    return ascii_host, unicode_host


def normalize_url(raw: str) -> NormalizedUrl:
    if not isinstance(raw, str):
        raise UrlParseError("URL must be a string")
    original_length = len(raw)
    if original_length > MAX_URL_LENGTH:
        raise UrlParseError(f"URL is longer than {MAX_URL_LENGTH} characters")
    text = raw.strip(" \t\n\r\f\v\x00")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in text):
        raise UrlParseError("URL contains control characters")
    # For http(s), browsers treat a backslash like a slash. Without this,
    # "http://evil.example\@good.example/" would look like it goes to good.example.
    text = text.replace("\\", "/")

    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise UrlParseError(f"URL can't be parsed: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise UrlParseError("only http and https URLs are checked")
    if not parts.netloc:
        raise UrlParseError("URL has no host")

    userinfo, _, hostport = parts.netloc.rpartition("@")
    had_userinfo = bool(_)
    raw_host = parts.hostname or ""
    if not raw_host:
        raise UrlParseError("URL has no host")

    ip_obfuscated = False
    if hostport.startswith("["):
        try:
            host = ipaddress.IPv6Address(raw_host).compressed
        except ValueError as exc:
            raise UrlParseError("invalid IPv6 address") from exc
        host_kind, host_unicode = HostKind.IPV6, host
    else:
        decoded = unquote(raw_host)
        ascii_host, host_unicode = _normalize_domain(decoded)
        ipv4 = _parse_ipv4(ascii_host)
        if ipv4 is not None:
            host = host_unicode = str(ipv4)
            host_kind = HostKind.IPV4
            ip_obfuscated = host != ascii_host
        else:
            host, host_kind = ascii_host, HostKind.DOMAIN

    if port == _DEFAULT_PORTS[scheme]:
        port = None

    keys: list[str] = []
    for key, _value in parse_qsl(parts.query, keep_blank_values=True):
        safe = quote(key, safe="")[:64]
        if safe and safe not in keys:
            keys.append(safe)
        if len(keys) == MAX_QUERY_KEYS:
            break

    user = unquote(userinfo.partition(":")[0]) if had_userinfo else ""
    return NormalizedUrl(
        scheme=scheme,
        host=host,
        host_unicode=host_unicode,
        host_kind=host_kind,
        port=port,
        path=parts.path or "/",
        query_keys=tuple(keys),
        had_userinfo=had_userinfo,
        userinfo_looks_like_host="." in user,
        ip_was_obfuscated=ip_obfuscated,
        original_length=original_length,
    )
