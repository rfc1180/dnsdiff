"""Unit tests for DNS diff comparison, propagation checks, and formatting."""

from __future__ import annotations

import unittest

from dnsdiff.diff import (
    check_propagation,
    compare_servers,
    expand_targets,
    format_diff_report,
    format_propagation_report,
)
from dnsdiff.dns import DnsRecord, DnsResponse


def _make_mock_query(table: dict[tuple[str, str, str], tuple[str, list[str], str | None]]):
    def _query(qname: str, rtype: str, server: str, timeout: float = 3.0, use_tcp: bool = False) -> DnsResponse:
        rcode, vals, err = table.get((server, qname, rtype), ("NOERROR", [], None))
        records = tuple(DnsRecord(name=qname, rtype=rtype, ttl=300, value=v) for v in vals)
        return DnsResponse(qname=qname, rtype=rtype, server=server, rcode=rcode, records=records, error=err)

    return _query


class TestDiffAndPropagation(unittest.TestCase):
    def test_expand_targets_deduplicates_and_handles_apex(self) -> None:
        targets = expand_targets("Example.COM.", ["@", "www", "mail.example.com", "www", ""])
        self.assertEqual(targets, ["example.com", "www.example.com", "mail.example.com"])

    def test_compare_servers_identical(self) -> None:
        mock_query = _make_mock_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
                ("1.1.1.1", "example.com", "MX"): ("NOERROR", ["10 mail.example.com"], None),
                ("8.8.8.8", "example.com", "MX"): ("NOERROR", ["10 mail.example.com"], None),
            }
        )
        report = compare_servers("example.com", "1.1.1.1", "8.8.8.8", ["A", "MX"], query_fn=mock_query)
        self.assertFalse(report.has_differences)
        self.assertFalse(report.has_errors)
        text = format_diff_report(report)
        self.assertIn("Summary: identical (2 unchanged)", text)

    def test_compare_servers_detects_added_removed_and_subdomains(self) -> None:
        mock_query = _make_mock_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["198.51.100.1"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["203.0.113.2"], None),
                ("1.1.1.1", "www.example.com", "CNAME"): ("NXDOMAIN", [], None),
                ("8.8.8.8", "www.example.com", "CNAME"): ("NOERROR", ["example.com"], None),
            }
        )
        report = compare_servers(
            "example.com",
            "1.1.1.1",
            "8.8.8.8",
            ["A", "CNAME"],
            subdomains=["www"],
            query_fn=mock_query,
        )
        self.assertTrue(report.has_differences)
        self.assertFalse(report.has_errors)
        text = format_diff_report(report)
        self.assertIn("- example.com", text)
        self.assertIn("+ example.com", text)
        self.assertIn("+ www.example.com", text)
        self.assertIn("Summary: 2 added, 1 removed, 0 unchanged", text)

    def test_compare_servers_surfaces_servfail_as_error(self) -> None:
        mock_query = _make_mock_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["198.51.100.1"], None),
                ("8.8.8.8", "example.com", "A"): ("SERVFAIL", [], None),
            }
        )
        report = compare_servers("example.com", "1.1.1.1", "8.8.8.8", ["A"], query_fn=mock_query)
        self.assertTrue(report.has_errors)
        self.assertIn("DNS SERVFAIL", format_diff_report(report))

    def test_propagation_converged_and_diverged(self) -> None:
        converged_query = _make_mock_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
                ("9.9.9.9", "example.com", "A"): ("NOERROR", ["93.184.216.34"], None),
            }
        )
        ok = check_propagation("example.com", "A", ["1.1.1.1", "8.8.8.8", "9.9.9.9"], query_fn=converged_query)
        self.assertTrue(ok.converged)
        self.assertIn("Status: converged", format_propagation_report(ok))

        diverged_query = _make_mock_query(
            {
                ("1.1.1.1", "example.com", "A"): ("NOERROR", ["198.51.100.1"], None),
                ("8.8.8.8", "example.com", "A"): ("NOERROR", ["203.0.113.2"], None),
                ("9.9.9.9", "example.com", "A"): ("NOERROR", ["203.0.113.2"], None),
            }
        )
        div = check_propagation("example.com", "A", ["1.1.1.1", "8.8.8.8", "9.9.9.9"], query_fn=diverged_query)
        self.assertFalse(div.converged)
        self.assertEqual(div.distinct_answers, 2)
        self.assertIn("Status: diverged (2 distinct answers)", format_propagation_report(div))


if __name__ == "__main__":
    unittest.main()
