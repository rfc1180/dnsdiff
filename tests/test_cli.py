"""Unit tests for the dnsdiff CLI argument handling, JSON output, and exit codes."""

from __future__ import annotations

import io
import json
import unittest

from dnsdiff.cli import main
from dnsdiff.dns import DnsRecord, DnsResponse


def _fixture_query(table: dict[tuple[str, str, str], tuple[str, list[str], str | None]]):
    def _query(qname: str, rtype: str, server: str, timeout: float = 3.0, use_tcp: bool = False) -> DnsResponse:
        rcode, vals, err = table.get((server, qname, rtype), ("NOERROR", [], None))
        records = tuple(DnsRecord(name=qname, rtype=rtype, ttl=300, value=v) for v in vals)
        return DnsResponse(qname=qname, rtype=rtype, server=server, rcode=rcode, records=records, error=err)

    return _query


class TestCli(unittest.TestCase):
    def test_diff_exit_0_when_identical(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        q = _fixture_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
            }
        )
        code = main(["example.com", "--old", "1.1.1.1", "--new", "8.8.8.8", "--types", "A"], query_fn=q, stdout=out, stderr=err)
        self.assertEqual(code, 0)
        self.assertIn("identical", out.getvalue())

    def test_diff_exit_1_and_json_when_different(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        q = _fixture_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["198.51.100.1"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["203.0.113.2"], None),
            }
        )
        code = main(
            ["example.com", "--old", "1.1.1.1", "--new", "8.8.8.8", "--types", "A", "--json"],
            query_fn=q,
            stdout=out,
            stderr=err,
        )
        self.assertEqual(code, 1)
        payload = json.loads(out.getvalue())
        self.assertFalse(payload["identical"])
        self.assertEqual(payload["summary"]["added"], 1)
        self.assertEqual(payload["summary"]["removed"], 1)

    def test_diff_exit_2_on_error_and_invalid_type(self) -> None:
        out, err = io.StringIO(), io.StringIO()
        q = _fixture_query({("1.1.1.1", "example.com", "A"): ("ERROR", [], "timed out")})
        code = main(["example.com", "--old", "1.1.1.1", "--new", "8.8.8.8", "--types", "A"], query_fn=q, stdout=out, stderr=err)
        self.assertEqual(code, 2)

        out2, err2 = io.StringIO(), io.StringIO()
        code2 = main(["example.com", "--old", "1.1.1.1", "--new", "8.8.8.8", "--types", "NOPE"], query_fn=q, stdout=out2, stderr=err2)
        self.assertEqual(code2, 2)
        self.assertIn("Unsupported record type", err2.getvalue())

    def test_propagate_converged_and_diverged_exit_codes(self) -> None:
        q_ok = _fixture_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
            }
        )
        out, err = io.StringIO(), io.StringIO()
        code = main(["propagate", "example.com", "--type", "A", "--resolvers", "1.1.1.1,8.8.8.8", "--json"], query_fn=q_ok, stdout=out, stderr=err)
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["converged"])

        q_div = _fixture_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["198.51.100.1"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["203.0.113.2"], None),
            }
        )
        out2, err2 = io.StringIO(), io.StringIO()
        code2 = main(["propagate", "example.com", "--type", "A", "--resolvers", "1.1.1.1,8.8.8.8"], query_fn=q_div, stdout=out2, stderr=err2)
        self.assertEqual(code2, 1)
        self.assertIn("diverged", out2.getvalue())


if __name__ == "__main__":
    unittest.main()
