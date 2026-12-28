"""Baseline URL rules (FR-D2).

Each rule is a small function that looks at a normalized URL and either returns
a Signal with the evidence that made it fire, or None. There's no hidden
scoring here: the weights are listed in one place and the risk engine combines
them later. None of these rules can say a URL is safe or malicious. They only
point out things worth a second look.
"""

import ipaddress
import unicodedata
from collections.abc import Callable

from ..contracts import Signal
from .url import HostKind, NormalizedUrl

RULE_VERSION = "1.1.0"

# Thresholds, kept together so they're easy to review and tune.
MAX_LABELS = 5  # a.b.c.example.co.uk has 6 and fires
LONG_URL = 200
COMMON_ALT_PORTS = frozenset({8080, 8443})

_HOME_NETWORKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)

# Scripts that are commonly used to imitate Latin letters. Mixing Latin with
# these inside one label is what IDN homograph attacks look like (T4).
_LOOKALIKE_SCRIPTS = frozenset({"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})

# Non-Latin letters that look like Latin ones, and what they look like.
# Not exhaustive: it covers the letters seen most in real homograph domains.
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d",
    "ӏ": "l", "ԛ": "q", "ԝ": "w", "ь": "b", "п": "n",
    # Greek
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "β": "b",
    # Armenian
    "օ": "o", "ս": "u", "հ": "h", "ո": "n", "զ": "q",
}  # fmt: skip


def _script(ch: str) -> str | None:
    if not unicodedata.category(ch).startswith("L"):
        return None  # digits, hyphens and marks don't count
    name = unicodedata.name(ch, "")
    return name.split(" ", 1)[0] if name else None


def _scripts(label: str) -> set[str]:
    return {s for s in map(_script, label) if s is not None}


def _signal(
    rule_id: str, title: str, weight: float, **evidence: str | int | float | bool
) -> Signal:
    return Signal(
        id=rule_id, title=title, evidence=evidence, weight=weight, rule_version=RULE_VERSION
    )


def ip_literal_host(url: NormalizedUrl) -> Signal | None:
    if url.host_kind is HostKind.DOMAIN:
        return None
    # Routers, printers and local dev servers are normally opened by IP, so an address
    # that only exists on the user's own network is a much weaker sign.
    ip = ipaddress.ip_address(url.host)
    local = (
        ip.is_loopback
        or ip.is_link_local
        or any(ip in net for net in _HOME_NETWORKS if net.version == ip.version)
    )
    return _signal(
        "url.ip_literal_host",
        "The address is a raw IP instead of a domain name",
        0.1 if local else 0.4,
        host=url.host,
        ip_version=4 if url.host_kind is HostKind.IPV4 else 6,
    )


def obfuscated_ip(url: NormalizedUrl) -> Signal | None:
    if not url.ip_was_obfuscated:
        return None
    return _signal(
        "url.obfuscated_ip",
        "The IP address is written in an unusual form that hides what it is",
        0.6,
        host=url.host,
    )


def userinfo_present(url: NormalizedUrl) -> Signal | None:
    if not url.had_userinfo:
        return None
    if url.userinfo_looks_like_host:
        return _signal(
            "url.userinfo_present",
            "Text before '@' looks like a website, but the real site comes after it",
            0.6,
            looks_like_host=True,
            real_host=url.host_unicode,
        )
    return _signal(
        "url.userinfo_present",
        "The address contains a username or password before '@'",
        0.3,
        looks_like_host=False,
        real_host=url.host_unicode,
    )


def punycode_host(url: NormalizedUrl) -> Signal | None:
    if not any(label.startswith("xn--") for label in url.labels):
        return None
    return _signal(
        "url.punycode_host",
        "The domain uses international characters",
        0.2,
        host=url.host,
        shown_as=url.host_unicode,
    )


def mixed_script_label(url: NormalizedUrl) -> Signal | None:
    for label in url.unicode_labels:
        scripts = _scripts(label)
        risky = scripts & _LOOKALIKE_SCRIPTS
        if risky and ("LATIN" in scripts or len(risky) > 1):
            return _signal(
                "url.mixed_script_label",
                "Part of the domain mixes alphabets, a common look-alike trick",
                0.7,
                label=label,
                scripts=",".join(sorted(scripts)),
            )
    return None


def lookalike_label(url: NormalizedUrl) -> Signal | None:
    """A label whose non-Latin letters all imitate Latin ones, e.g. "раураl" with Cyrillic
    letters. The evidence shows what it is pretending to be."""
    for label in url.unicode_labels:
        if label.isascii():
            continue
        foreign = [c for c in label if not c.isascii() and _script(c) is not None]
        if foreign and all(c in _CONFUSABLES for c in foreign):
            skeleton = "".join(_CONFUSABLES.get(c, c) for c in label)
            return _signal(
                "url.lookalike_label",
                "Part of the domain is spelled with letters that only look Latin",
                0.6,
                label=label,
                looks_like=skeleton,
            )
    return None


def excessive_subdomains(url: NormalizedUrl) -> Signal | None:
    count = len(url.labels)
    if count <= MAX_LABELS:
        return None
    return _signal(
        "url.excessive_subdomains",
        "The domain has an unusually large number of parts",
        0.3,
        labels=count,
    )


def unusual_port(url: NormalizedUrl) -> Signal | None:
    if url.port is None:
        return None
    weight = 0.1 if url.port in COMMON_ALT_PORTS else 0.2
    return _signal(
        "url.unusual_port",
        "The address uses a non-standard port",
        weight,
        port=url.port,
    )


def long_url(url: NormalizedUrl) -> Signal | None:
    if url.original_length <= LONG_URL:
        return None
    return _signal(
        "url.long_url",
        "The address is very long, which can hide where it goes",
        0.1,
        length=url.original_length,
    )


RULES: tuple[Callable[[NormalizedUrl], Signal | None], ...] = (
    ip_literal_host,
    obfuscated_ip,
    userinfo_present,
    punycode_host,
    mixed_script_label,
    lookalike_label,
    excessive_subdomains,
    unusual_port,
    long_url,
)


def run_rules(url: NormalizedUrl) -> tuple[Signal, ...]:
    return tuple(s for rule in RULES if (s := rule(url)) is not None)
