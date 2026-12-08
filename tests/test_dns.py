"""Unit tests for the pure-Python RFC 1035 DNS wire client."""

from __future__ import annotations

import socket
import struct
import unittest
from unittest.mock import patch

from dnsdiff.dns import (
    DnsError,
    build_query,
    decode_name,
    encode_name,
    parse_response,
    parse_server_address,
    query_dns,
)


def _make_response(
    txid: int,
    qname: str,
    qtype: int,
    answers: list[tuple[bytes, int, int, bytes]],
    *,
    rcode: int = 0,
    truncated: bool = False,
) -> bytes:
    """Build a synthetic RFC 1035 DNS response packet."""
    flags = 0x8180 | (0x0200 if truncated else 0) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", txid, flags, 1, len(answers), 0, 0)
    question = encode_name(qname) + struct.pack("!HH", qtype, 1)
    body = bytearray(header + question)
    for name_bytes, rtype, ttl, rdata in answers:
        body.extend(name_bytes)
        body.extend(struct.pack("!HHIH", rtype, 1, ttl, len(rdata)))
        body.extend(rdata)
    return bytes(body)


class TestDnsWireFormat(unittest.TestCase):
    def test_encode_decode_roundtrip(self) -> None:
        encoded = encode_name("Example.COM.")
        self.assertEqual(encoded, b"\x07example\x03com\x00")
        name, offset = decode_name(encoded, 0)
        self.assertEqual(name, "example.com")
        self.assertEqual(offset, len(encoded))

    def test_encode_rejects_empty_label_and_long_label(self) -> None:
        with self.assertRaises(DnsError):
            encode_name("bad..example.com")
        with self.assertRaises(DnsError):
            encode_name("a" * 64 + ".example.com")

    def test_decode_compression_pointer_and_cycle_guard(self) -> None:
        # Packet with "example.com" at offset 0 and "www" + pointer(0) at offset 13
        packet = b"\x07example\x03com\x00\x03www\xc0\x00"
        name, next_off = decode_name(packet, 13)
        self.assertEqual(name, "www.example.com")
        self.assertEqual(next_off, len(packet))

        cyclic = b"\xc0\x00"
        with self.assertRaises(DnsError):
            decode_name(cyclic, 0)

    def test_parse_all_supported_record_types(self) -> None:
        txid = 0x1234
        ptr_qname = b"\xc0\x0c"

        # A
        pkt_a = _make_response(txid, "example.com", 1, [(ptr_qname, 1, 300, socket.inet_aton("93.184.216.34"))])
        resp_a, trunc = parse_response(pkt_a, txid, "example.com", "A", "1.1.1.1")
        self.assertFalse(trunc)
        self.assertEqual(resp_a.values, ("93.184.216.34",))

        # AAAA
        v6 = socket.inet_pton(socket.AF_INET6, "2606:2800:220:1:248:1893:25c8:1946")
        pkt_aaaa = _make_response(txid, "example.com", 28, [(ptr_qname, 28, 300, v6)])
        resp_aaaa, _ = parse_response(pkt_aaaa, txid, "example.com", "AAAA", "1.1.1.1")
        self.assertEqual(resp_aaaa.values, ("2606:2800:220:1:248:1893:25c8:1946",))

        # MX
        mx_rdata = struct.pack("!H", 10) + encode_name("mail.example.com")
        pkt_mx = _make_response(txid, "example.com", 15, [(ptr_qname, 15, 600, mx_rdata)])
        resp_mx, _ = parse_response(pkt_mx, txid, "example.com", "MX", "1.1.1.1")
        self.assertEqual(resp_mx.values, ("10 mail.example.com",))

        # TXT (multi-chunk)
        txt_rdata = b"\x07v=spf1 " + b"\x04-all"
        pkt_txt = _make_response(txid, "example.com", 16, [(ptr_qname, 16, 300, txt_rdata)])
        resp_txt, _ = parse_response(pkt_txt, txid, "example.com", "TXT", "1.1.1.1")
        self.assertEqual(resp_txt.values, ("v=spf1 -all",))

        # NS & CNAME
        pkt_ns = _make_response(txid, "example.com", 2, [(ptr_qname, 2, 3600, encode_name("ns1.example.com"))])
        resp_ns, _ = parse_response(pkt_ns, txid, "example.com", "NS", "1.1.1.1")
        self.assertEqual(resp_ns.values, ("ns1.example.com",))

        pkt_cname = _make_response(txid, "www.example.com", 5, [(ptr_qname, 5, 300, encode_name("example.com"))])
        resp_cname, _ = parse_response(pkt_cname, txid, "www.example.com", "CNAME", "1.1.1.1")
        self.assertEqual(resp_cname.values, ("example.com",))

        # CAA
        caa_rdata = bytes([0, 5]) + b"issue" + b"letsencrypt.org"
        pkt_caa = _make_response(txid, "example.com", 257, [(ptr_qname, 257, 300, caa_rdata)])
        resp_caa, _ = parse_response(pkt_caa, txid, "example.com", "CAA", "1.1.1.1")
        self.assertEqual(resp_caa.values, ('0 issue "letsencrypt.org"',))

        # SOA
        soa_rdata = (
            encode_name("ns1.example.com")
            + encode_name("hostmaster.example.com")
            + struct.pack("!IIIII", 2026010101, 7200, 900, 1209600, 300)
        )
        pkt_soa = _make_response(txid, "example.com", 6, [(ptr_qname, 6, 300, soa_rdata)])
        resp_soa, _ = parse_response(pkt_soa, txid, "example.com", "SOA", "1.1.1.1")
        self.assertEqual(resp_soa.values, ("ns1.example.com hostmaster.example.com 2026010101 7200 900 1209600 300",))

    def test_parse_server_address(self) -> None:
        self.assertEqual(parse_server_address("1.1.1.1"), ("1.1.1.1", 53))
        self.assertEqual(parse_server_address("1.1.1.1:5353"), ("1.1.1.1", 5353))
        self.assertEqual(parse_server_address("[2606:4700:4700::1111]:5353"), ("2606:4700:4700::1111", 5353))
        self.assertEqual(parse_server_address("2606:4700:4700::1111"), ("2606:4700:4700::1111", 53))
        with self.assertRaises(DnsError):
            parse_server_address("1.1.1.1:99999")

    def test_udp_truncation_falls_back_to_tcp(self) -> None:
        txid = 0xBEEF
        ptr_qname = b"\xc0\x0c"
        udp_truncated = _make_response(txid, "example.com", 1, [], truncated=True)
        tcp_full = _make_response(txid, "example.com", 1, [(ptr_qname, 1, 300, socket.inet_aton("203.0.113.10"))])

        with (
            patch("dnsdiff.dns.build_query", return_value=(txid, b"query")),
            patch("dnsdiff.dns._exchange_udp", return_value=udp_truncated) as mock_udp,
            patch("dnsdiff.dns._exchange_tcp", return_value=tcp_full) as mock_tcp,
        ):
            resp = query_dns("example.com", "A", "1.1.1.1", timeout=2.0)

        mock_udp.assert_called_once()
        mock_tcp.assert_called_once()
        self.assertIsNone(resp.error)
        self.assertEqual(resp.values, ("203.0.113.10",))

    def test_query_returns_error_on_timeout(self) -> None:
        with patch("dnsdiff.dns._exchange_udp", side_effect=TimeoutError("timed out")):
            resp = query_dns("example.com", "A", "1.1.1.1", timeout=0.5)
        self.assertEqual(resp.rcode, "ERROR")
        self.assertIn("timed out", resp.error or "")

    def test_build_query_rejects_unknown_type(self) -> None:
        with self.assertRaises(DnsError):
            build_query("example.com", "BOGUS")


if __name__ == "__main__":
    unittest.main()
