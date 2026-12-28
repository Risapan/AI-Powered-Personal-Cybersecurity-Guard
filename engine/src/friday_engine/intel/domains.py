"""Working out the only thing a lookup may send: the registered domain."""

from functools import cache

from publicsuffixlist import PublicSuffixList


@cache
def _suffixes() -> PublicSuffixList:
    # accept_unknown=False: names under made-up endings such as .lan or .corp belong to
    # a private network, so they are never sent anywhere.
    return PublicSuffixList(accept_unknown=False)


# On the public list, but reserved for names inside a home network (RFC 8375).
_HOME = "home.arpa"


def registered_domain(host: str) -> str | None:
    """``login.shop.example.co.uk`` gives ``example.co.uk``. None if there isn't one: IP
    addresses, single names like ``localhost``, and private network names."""
    if host == _HOME or host.endswith(f".{_HOME}"):
        return None
    domain = _suffixes().privatesuffix(host)
    return str(domain) if domain else None
