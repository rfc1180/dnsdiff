"""Command-line interface for dnsdiff."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence, TextIO

from . import __version__
from .diff import (
    QueryFn,
    check_propagation,
    compare_servers,
    format_diff_report,
    format_propagation_report,
)
from .dns import DEFAULT_RESOLVERS, DEFAULT_TYPES, TYPE_TO_CODE, query_dns


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _validate_types(raw_types: Sequence[str]) -> list[str]:
    if not raw_types:
        raise ValueError("At least one record type must be specified.")
    result: list[str] = []
    seen: set[str] = set()
    for item in raw_types:
        rtype = item.upper()
        if rtype not in TYPE_TO_CODE:
            supported = ", ".join(DEFAULT_TYPES)
            raise ValueError(f"Unsupported record type {item!r}. Supported: {supported}")
        if rtype not in seen:
            seen.add(rtype)
            result.append(rtype)
    return result


def _should_use_color(no_color: bool, stream: TextIO) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def _build_diff_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnsdiff",
        description="Compare DNS records between two nameservers or check propagation.",
        epilog=(
            "Subcommands:\n"
            "  dnsdiff propagate DOMAIN [--type A] [--resolvers 1.1.1.1,8.8.8.8,9.9.9.9] [--json]\n\n"
            "Exit codes:\n"
            "  0  Identical (or converged for propagate)\n"
            "  1  Differences found (or diverged for propagate)\n"
            "  2  Error (invalid arguments or DNS query failure)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("domain", help="Domain name to compare (e.g., example.com)")
    parser.add_argument("--old", required=True, metavar="SERVER", help="Old/current nameserver (IP or host[:port])")
    parser.add_argument("--new", required=True, metavar="SERVER", help="New/target nameserver (IP or host[:port])")
    parser.add_argument(
        "--types",
        default=",".join(DEFAULT_TYPES),
        help=f"Comma-separated record types (default: {','.join(DEFAULT_TYPES)})",
    )
    parser.add_argument(
        "--sub",
        default="",
        help="Comma-separated subdomains to include alongside apex (e.g., www,mail,_dmarc)",
    )
    parser.add_argument("--timeout", type=float, default=3.0, help="Query timeout in seconds (default: 3.0)")
    parser.add_argument("--tcp", action="store_true", help="Force TCP instead of UDP with TCP fallback")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output machine-readable JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    return parser


def _build_propagate_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnsdiff propagate",
        description="Check DNS propagation convergence across multiple resolvers.",
    )
    parser.add_argument("domain", help="Domain or record name to check (e.g., example.com)")
    parser.add_argument("--type", default="A", dest="rtype", help="Record type to query (default: A)")
    parser.add_argument(
        "--resolvers",
        default=",".join(DEFAULT_RESOLVERS),
        help=f"Comma-separated resolver addresses (default: {','.join(DEFAULT_RESOLVERS)})",
    )
    parser.add_argument("--timeout", type=float, default=3.0, help="Query timeout in seconds (default: 3.0)")
    parser.add_argument("--tcp", action="store_true", help="Force TCP instead of UDP with TCP fallback")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output machine-readable JSON")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    return parser


def _run_diff(
    argv: Sequence[str],
    query_fn: QueryFn,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    parser = _build_diff_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.timeout <= 0:
        print("Error: --timeout must be positive.", file=stderr)
        return 2

    try:
        types = _validate_types(_split_csv(args.types))
    except ValueError as exc:
        print(f"Error: {exc}", file=stderr)
        return 2

    subdomains = _split_csv(args.sub)
    report = compare_servers(
        domain=args.domain,
        old_server=args.old,
        new_server=args.new,
        types=types,
        subdomains=subdomains,
        query_fn=query_fn,
        timeout=args.timeout,
        use_tcp=args.tcp,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2), file=stdout)
    else:
        use_color = _should_use_color(args.no_color, stdout)
        print(format_diff_report(report, use_color=use_color), file=stdout)

    if report.has_errors:
        return 2
    return 1 if report.has_differences else 0


def _run_propagate(
    argv: Sequence[str],
    query_fn: QueryFn,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    parser = _build_propagate_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if args.timeout <= 0:
        print("Error: --timeout must be positive.", file=stderr)
        return 2

    try:
        rtype = _validate_types([args.rtype])[0]
    except ValueError as exc:
        print(f"Error: {exc}", file=stderr)
        return 2

    resolvers = _split_csv(args.resolvers)
    if not resolvers:
        print("Error: --resolvers must contain at least one server.", file=stderr)
        return 2

    report = check_propagation(
        qname=args.domain,
        rtype=rtype,
        resolvers=resolvers,
        query_fn=query_fn,
        timeout=args.timeout,
        use_tcp=args.tcp,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2), file=stdout)
    else:
        use_color = _should_use_color(args.no_color, stdout)
        print(format_propagation_report(report, use_color=use_color), file=stdout)

    if report.has_errors:
        return 2
    return 0 if report.converged else 1


def main(
    argv: Sequence[str] | None = None,
    query_fn: QueryFn = query_dns,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entrypoint returning process exit code."""
    args = list(sys.argv[1:] if argv is None else argv)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr

    if args and args[0] == "propagate":
        return _run_propagate(args[1:], query_fn, out, err)
    return _run_diff(args, query_fn, out, err)
