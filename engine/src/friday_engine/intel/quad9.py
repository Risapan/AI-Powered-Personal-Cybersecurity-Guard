"""Reputation from Quad9, a non-profit DNS service that blocks known-bad domains.

Quad9 runs two resolvers: one refuses to resolve domains on its threat lists, the
other resolves everything. If only the filtering one says a domain doesn't exist,
the domain is listed. That needs no account and no API key, and the question is an
ordinary DNS query, so there's no field in which a full URL could be sent (T14).

Queries go over DNS-over-TLS with the certificate checked, so nobody on the
network can read or fake them (T16).
"""

import secrets
import socket
import ssl
import struct
from collections.abc import Callable

_FILTERED = ("9.9.9.9", "dns.quad9.net")
_UNFILTERED = ("9.9.9.10", "dns10.quad9.net")
_PORT = 853
_TIMEOUT_S = 2.0
_MAX_REPLY = 4096
_NOERROR, _NXDOMAIN = 0, 3

Exchange = Callable[[tuple[str, str], bytes], bytes]


def build_query(domain: str, query_id: int) -> bytes:
    labels = domain.encode("ascii").split(b".")
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise ValueError("not a valid domain name")
    name = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    return header + name + struct.pack(">HH", 1, 1)  # type A, class IN


def read_rcode(reply: bytes, query: bytes) -> int:
    """The response code, after checking that this really is the answer to our question."""
    if len(reply) < 12 or reply[:2] != query[:2] or not reply[2] & 0x80:
        raise ValueError("not an answer to the query")
    if reply[4:6] != query[4:6] or reply[12 : len(query)].lower() != query[12:].lower():
        raise ValueError("the answer is for a different question")
    rcode = reply[3] & 0x0F
    if rcode not in (_NOERROR, _NXDOMAIN):
        raise ValueError(f"the DNS server returned error {rcode}")
    return rcode


def _read_exactly(conn: ssl.SSLSocket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ValueError("the connection closed early")
        data += chunk
    return data


def _exchange(server: tuple[str, str], query: bytes) -> bytes:
    address, name = server
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with (
        socket.create_connection((address, _PORT), timeout=_TIMEOUT_S) as raw,
        context.wrap_socket(raw, server_hostname=name) as conn,
    ):
        conn.sendall(struct.pack(">H", len(query)) + query)
        (length,) = struct.unpack(">H", _read_exactly(conn, 2))
        if length > _MAX_REPLY:
            raise ValueError("the answer is too long")
        return _read_exactly(conn, length)


class Quad9:
    name = "quad9"

    def __init__(self, exchange: Exchange = _exchange) -> None:
        self._exchange = exchange

    def _ask(self, server: tuple[str, str], domain: str) -> int:
        query = build_query(domain, secrets.randbelow(0x10000))
        return read_rcode(self._exchange(server, query), query)

    def is_listed(self, domain: str) -> bool:
        if self._ask(_FILTERED, domain) != _NXDOMAIN:
            return False
        # The domain may simply not exist. Only a disagreement means it's being blocked.
        return self._ask(_UNFILTERED, domain) == _NOERROR
