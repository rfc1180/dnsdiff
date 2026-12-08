"""Minimal RFC 1035 DNS-over-UDP/TCP client using Python stdlib only."""

from __future__ import annotations

import ipaddress
import random
import socket
import struct
from dataclasses import dataclass

TYPE_TO_CODE: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "CAA": 257,
}
CODE_TO_TYPE: dict[int, str] = {code: name for name, code in TYPE_TO_CODE.items()}

RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

DEFAULT_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "CAA", "SOA")
DEFAULT_RESOLVERS: tuple[str, ...] = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


class DnsError(Exception):
    """Raised when a DNS query fails or returns a malformed packet."""


@dataclass(frozen=True)
class DnsRecord:
    """Single parsed DNS answer record."""

    name: str
    rtype: str
    ttl: int
    value: str


@dataclass(frozen=True)
class DnsResponse:
    """Parsed DNS response for a single (qname, rtype, server) query."""

    qname: str
    rtype: str
    server: str
    rcode: str
    records: tuple[DnsRecord, ...] = ()
    error: str | None = None

    @property
    def values(self) -> tuple[str, ...]:
        return tuple(sorted({rec.value for rec in self.records}))


def normalize_name(name: str) -> str:
    """Normalize a domain name to lowercase without trailing dot."""
    cleaned = name.strip().rstrip(".").lower()
    if not cleaned:
        return "."
    return cleaned


def encode_name(name: str) -> bytes:
    """Encode a domain name into RFC 1035 wire format."""
    cleaned = normalize_name(name)
    if cleaned == ".":
        return b"\x00"

    out = bytearray()
    for label in cleaned.split("."):
        if not label:
            raise DnsError(f"Invalid empty label in domain name: {name!r}")
        try:
            raw = label.encode("idna")
        except UnicodeError as exc:
            raise DnsError(f"Invalid DNS label {label!r}: {exc}") from exc
        if len(raw) > 63:
            raise DnsError(f"DNS label exceeds 63 bytes: {label!r}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    if len(out) > 255:
        raise DnsError(f"DNS name exceeds 255 bytes: {name!r}")
    return bytes(out)


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with compression pointer support."""
    labels: list[str] = []
    visited: set[int] = set()
    jumped = False
    next_offset = offset
    pos = offset

    while True:
        if pos >= len(packet):
            raise DnsError("Unexpected end of DNS packet while decoding name")
        length = packet[pos]
        if length == 0:
            if not jumped:
                next_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise DnsError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[pos + 1]
            if pointer in visited or pointer >= len(packet):
                raise DnsError("Invalid or cyclic DNS compression pointer")
            visited.add(pointer)
            if not jumped:
                next_offset = pos + 2
                jumped = True
            pos = pointer
        elif (length & 0xC0) == 0:
            pos += 1
            end = pos + length
            if end > len(packet):
                raise DnsError("Truncated DNS label")
            labels.append(packet[pos:end].decode("ascii", errors="replace").lower())
            pos = end
        else:
            raise DnsError(f"Unsupported DNS label type bits: 0x{length:02x}")

    return (".".join(labels) if labels else "."), next_offset


def build_query(qname: str, rtype: str, txid: int | None = None) -> tuple[int, bytes]:
    """Build a standard recursive DNS query packet."""
    rtype_upper = rtype.upper()
    if rtype_upper not in TYPE_TO_CODE:
        raise DnsError(f"Unsupported record type: {rtype}")
    qid = random.randint(0, 0xFFFF) if txid is None else (txid & 0xFFFF)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = encode_name(qname) + struct.pack("!HH", TYPE_TO_CODE[rtype_upper], 1)
    return qid, header + question


def _parse_rdata(packet: bytes, rtype_code: int, start: int, length: int) -> str:
    end = start + length
    if end > len(packet):
        raise DnsError("Truncated RDATA in DNS response")
    rdata = packet[start:end]

    if rtype_code == 1 and length == 4:  # A
        return socket.inet_ntoa(rdata)
    if rtype_code == 28 and length == 16:  # AAAA
        return str(ipaddress.IPv6Address(rdata))
    if rtype_code in (2, 5):  # NS, CNAME
        target, _ = decode_name(packet, start)
        return target
    if rtype_code == 15:  # MX
        if length < 3:
            raise DnsError("Truncated MX record")
        pref = struct.unpack("!H", packet[start : start + 2])[0]
        exchange, _ = decode_name(packet, start + 2)
        return f"{pref} {exchange}"
    if rtype_code == 16:  # TXT
        chunks: list[str] = []
        pos = start
        while pos < end:
            slen = packet[pos]
            pos += 1
            if pos + slen > end:
                raise DnsError("Truncated TXT string")
            chunks.append(packet[pos : pos + slen].decode("utf-8", errors="replace"))
            pos += slen
        return "".join(chunks)
    if rtype_code == 6:  # SOA
        mname, pos = decode_name(packet, start)
        rname, pos = decode_name(packet, pos)
        if pos + 20 > end:
            raise DnsError("Truncated SOA record")
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", packet[pos : pos + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    if rtype_code == 257:  # CAA
        if length < 2:
            raise DnsError("Truncated CAA record")
        flags = packet[start]
        tag_len = packet[start + 1]
        tag_end = start + 2 + tag_len
        if tag_end > end:
            raise DnsError("Truncated CAA tag")
        tag = packet[start + 2 : tag_end].decode("ascii", errors="replace").lower()
        val = packet[tag_end:end].decode("utf-8", errors="replace")
        return f'{flags} {tag} "{val}"'
    return rdata.hex()


def parse_response(
    packet: bytes,
    expected_txid: int,
    qname: str,
    rtype: str,
    server: str,
) -> tuple[DnsResponse, bool]:
    """Parse a raw DNS response packet. Returns (DnsResponse, is_truncated)."""
    if len(packet) < 12:
        raise DnsError("DNS response shorter than 12-byte header")

    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        raise DnsError(f"Transaction ID mismatch: expected {expected_txid}, got {txid}")

    truncated = bool(flags & 0x0200)
    rcode_num = flags & 0x000F
    rcode = RCODE_NAMES.get(rcode_num, f"RCODE{rcode_num}")

    offset = 12
    for _ in range(qdcount):
        _, offset = decode_name(packet, offset)
        offset += 4
        if offset > len(packet):
            raise DnsError("Truncated question section in DNS response")

    rtype_upper = rtype.upper()
    records: list[DnsRecord] = []
    for _ in range(ancount):
        rec_name, offset = decode_name(packet, offset)
        if offset + 10 > len(packet):
            raise DnsError("Truncated answer header in DNS response")
        rec_type_code, _, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        value = _parse_rdata(packet, rec_type_code, offset, rdlength)
        offset += rdlength
        rec_type = CODE_TO_TYPE.get(rec_type_code, f"TYPE{rec_type_code}")
        if rec_type == rtype_upper:
            records.append(DnsRecord(name=rec_name, rtype=rec_type, ttl=ttl, value=value))

    response = DnsResponse(
        qname=normalize_name(qname),
        rtype=rtype_upper,
        server=server,
        rcode=rcode,
        records=tuple(records),
    )
    return response, truncated


def parse_server_address(server: str) -> tuple[str, int]:
    """Parse 'host', 'host:port', or '[ipv6]:port' into (host, port)."""
    raw = server.strip()
    if not raw:
        raise DnsError("Empty nameserver address")
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            raise DnsError(f"Malformed IPv6 server address: {server!r}")
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest.startswith(":"):
            return host, _parse_port(rest[1:], server)
        return host, 53
    if raw.count(":") == 1:
        host, port_str = raw.rsplit(":", 1)
        return host, _parse_port(port_str, server)
    return raw, 53


def _parse_port(port_str: str, original: str) -> int:
    try:
        port = int(port_str)
    except ValueError as exc:
        raise DnsError(f"Invalid port in server address: {original!r}") from exc
    if not (1 <= port <= 65535):
        raise DnsError(f"Port out of range in server address: {original!r}")
    return port


def _resolve_server_endpoint(server: str) -> tuple[int, tuple[str, int]]:
    host, port = parse_server_address(server)
    try:
        ip = ipaddress.ip_address(host)
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        return family, (str(ip), port)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
    except socket.gaierror as exc:
        raise DnsError(f"Cannot resolve nameserver {server!r}: {exc}") from exc
    if not infos:
        raise DnsError(f"No addresses found for nameserver {server!r}")
    family, _, _, _, sockaddr = infos[0]
    return family, (sockaddr[0], sockaddr[1])


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise DnsError("Connection closed before full TCP DNS response arrived")
        buf.extend(chunk)
    return bytes(buf)


def _exchange_udp(family: int, addr: tuple[str, int], payload: bytes, timeout: float) -> bytes:
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(payload, addr)
        data, _ = sock.recvfrom(4096)
        return data


def _exchange_tcp(family: int, addr: tuple[str, int], payload: bytes, timeout: float) -> bytes:
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(addr)
        sock.sendall(struct.pack("!H", len(payload)) + payload)
        length = struct.unpack("!H", _recv_exact(sock, 2))[0]
        return _recv_exact(sock, length)


def query_dns(
    qname: str,
    rtype: str,
    server: str,
    timeout: float = 3.0,
    use_tcp: bool = False,
) -> DnsResponse:
    """Query a single DNS server for (qname, rtype), falling back to TCP if truncated."""
    rtype_upper = rtype.upper()
    norm_qname = normalize_name(qname)
    try:
        txid, payload = build_query(norm_qname, rtype_upper)
        family, addr = _resolve_server_endpoint(server)
        if use_tcp:
            raw = _exchange_tcp(family, addr, payload, timeout)
            resp, _ = parse_response(raw, txid, norm_qname, rtype_upper, server)
            return resp
        raw = _exchange_udp(family, addr, payload, timeout)
        resp, truncated = parse_response(raw, txid, norm_qname, rtype_upper, server)
        if truncated:
            raw_tcp = _exchange_tcp(family, addr, payload, timeout)
            resp, _ = parse_response(raw_tcp, txid, norm_qname, rtype_upper, server)
        return resp
    except (DnsError, OSError) as exc:
        return DnsResponse(
            qname=norm_qname,
            rtype=rtype_upper,
            server=server,
            rcode="ERROR",
            records=(),
            error=str(exc),
        )
