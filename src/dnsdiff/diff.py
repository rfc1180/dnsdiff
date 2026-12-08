"""DNS comparison, propagation checks, and output formatting."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Callable, Sequence

from .dns import DnsResponse, normalize_name, query_dns

QueryFn = Callable[[str, str, str, float, bool], DnsResponse]

_GREEN = "\033[32m"
_RED = "\033[31m"
_YELLOW = "\033[33m"
_DIM = "\033[2m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


@dataclass(frozen=True)
class RecordDiff:
    """Diff result for a single (qname, rtype) pair across two nameservers."""

    qname: str
    rtype: str
    added: tuple[str, ...]
    removed: tuple[str, ...]
    unchanged: tuple[str, ...]
    old_error: str | None = None
    new_error: str | None = None

    @property
    def has_differences(self) -> bool:
        return bool(self.added or self.removed)

    @property
    def has_errors(self) -> bool:
        return bool(self.old_error or self.new_error)

    @property
    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.unchanged or self.has_errors)

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "name": self.qname,
            "type": self.rtype,
            "added": list(self.added),
            "removed": list(self.removed),
            "unchanged": list(self.unchanged),
        }
        if self.old_error:
            data["old_error"] = self.old_error
        if self.new_error:
            data["new_error"] = self.new_error
        return data


@dataclass(frozen=True)
class DiffReport:
    """Full comparison report between old and new nameservers."""

    domain: str
    old_server: str
    new_server: str
    entries: tuple[RecordDiff, ...]

    @property
    def has_differences(self) -> bool:
        return any(entry.has_differences for entry in self.entries)

    @property
    def has_errors(self) -> bool:
        return any(entry.has_errors for entry in self.entries)

    def to_dict(self) -> dict[str, object]:
        return {
            "domain": self.domain,
            "old_server": self.old_server,
            "new_server": self.new_server,
            "identical": not self.has_differences and not self.has_errors,
            "has_errors": self.has_errors,
            "summary": {
                "added": sum(len(e.added) for e in self.entries),
                "removed": sum(len(e.removed) for e in self.entries),
                "unchanged": sum(len(e.unchanged) for e in self.entries),
                "errors": sum(int(bool(e.old_error)) + int(bool(e.new_error)) for e in self.entries),
            },
            "records": [e.to_dict() for e in self.entries if not e.is_empty],
        }


@dataclass(frozen=True)
class PropagationEntry:
    """Single resolver's answer in a propagation check."""

    server: str
    values: tuple[str, ...]
    rcode: str = "NOERROR"
    error: str | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "server": self.server,
            "rcode": self.rcode,
            "values": list(self.values),
        }
        if self.error:
            data["error"] = self.error
        return data


@dataclass(frozen=True)
class PropagationReport:
    """Propagation convergence report across multiple resolvers."""

    qname: str
    rtype: str
    entries: tuple[PropagationEntry, ...]

    @property
    def has_errors(self) -> bool:
        return any(e.error is not None for e in self.entries)

    @property
    def distinct_answers(self) -> int:
        return len({e.values for e in self.entries if e.error is None})

    @property
    def converged(self) -> bool:
        return bool(self.entries) and not self.has_errors and self.distinct_answers == 1

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.qname,
            "type": self.rtype,
            "converged": self.converged,
            "has_errors": self.has_errors,
            "distinct_answers": self.distinct_answers,
            "resolvers": [e.to_dict() for e in self.entries],
        }


def expand_targets(domain: str, subdomains: Sequence[str] = ()) -> list[str]:
    """Return deduplicated list of FQDNs starting with apex followed by subdomains."""
    apex = normalize_name(domain)
    targets = [apex]
    seen = {apex}
    for raw in subdomains:
        sub = raw.strip().rstrip(".").lower()
        if not sub or sub == "@":
            fqdn = apex
        elif sub == apex or sub.endswith(f".{apex}"):
            fqdn = sub
        else:
            fqdn = f"{sub}.{apex}"
        if fqdn not in seen:
            seen.add(fqdn)
            targets.append(fqdn)
    return targets


def _response_error(resp: DnsResponse) -> str | None:
    if resp.error:
        return resp.error
    if resp.rcode not in ("NOERROR", "NXDOMAIN"):
        return f"DNS {resp.rcode}"
    return None


def compare_servers(
    domain: str,
    old_server: str,
    new_server: str,
    types: Sequence[str],
    subdomains: Sequence[str] = (),
    query_fn: QueryFn = query_dns,
    timeout: float = 3.0,
    use_tcp: bool = False,
    max_workers: int = 8,
) -> DiffReport:
    """Compare DNS records for domain (+ subdomains) between two nameservers."""
    apex = normalize_name(domain)
    targets = expand_targets(apex, subdomains)
    norm_types = [t.strip().upper() for t in types if t.strip()]
    pairs = [(qname, rtype) for qname in targets for rtype in norm_types]

    def _run_pair(pair: tuple[str, str]) -> RecordDiff:
        qname, rtype = pair
        old_resp = query_fn(qname, rtype, old_server, timeout, use_tcp)
        new_resp = query_fn(qname, rtype, new_server, timeout, use_tcp)
        old_err = _response_error(old_resp)
        new_err = _response_error(new_resp)
        old_set = set(old_resp.values) if old_err is None else set()
        new_set = set(new_resp.values) if new_err is None else set()
        return RecordDiff(
            qname=qname,
            rtype=rtype,
            added=tuple(sorted(new_set - old_set)),
            removed=tuple(sorted(old_set - new_set)),
            unchanged=tuple(sorted(old_set & new_set)),
            old_error=old_err,
            new_error=new_err,
        )

    workers = max(1, min(max_workers, len(pairs)))
    if workers == 1:
        entries = tuple(_run_pair(p) for p in pairs)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            entries = tuple(pool.map(_run_pair, pairs))

    return DiffReport(
        domain=apex,
        old_server=old_server,
        new_server=new_server,
        entries=entries,
    )


def check_propagation(
    qname: str,
    rtype: str,
    resolvers: Sequence[str],
    query_fn: QueryFn = query_dns,
    timeout: float = 3.0,
    use_tcp: bool = False,
    max_workers: int = 8,
) -> PropagationReport:
    """Check whether all resolvers agree on the answer for (qname, rtype)."""
    norm_qname = normalize_name(qname)
    norm_rtype = rtype.strip().upper()

    def _run_one(server: str) -> PropagationEntry:
        resp = query_fn(norm_qname, norm_rtype, server, timeout, use_tcp)
        err = _response_error(resp)
        return PropagationEntry(
            server=server,
            values=resp.values if err is None else (),
            rcode=resp.rcode,
            error=err,
        )

    workers = max(1, min(max_workers, len(resolvers)))
    if workers == 1:
        entries = tuple(_run_one(srv) for srv in resolvers)
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            entries = tuple(pool.map(_run_one, resolvers))

    return PropagationReport(qname=norm_qname, rtype=norm_rtype, entries=entries)


def _paint(text: str, code: str, use_color: bool) -> str:
    return f"{code}{text}{_RESET}" if use_color else text


def format_diff_report(report: DiffReport, use_color: bool = False) -> str:
    """Render a DiffReport as a concise human-readable diff."""
    lines = [
        _paint(
            f"dnsdiff {report.domain} (old: {report.old_server} -> new: {report.new_server})",
            _BOLD,
            use_color,
        )
    ]

    visible = [e for e in report.entries if not e.is_empty]
    if not visible:
        lines.append("  (no records found)")
    else:
        name_w = max(len(e.qname) for e in visible)
        type_w = max(len(e.rtype) for e in visible)
        for entry in visible:
            prefix = f"{entry.qname:<{name_w}}  {entry.rtype:<{type_w}}"
            for val in entry.removed:
                lines.append(_paint(f"- {prefix}  {val}", _RED, use_color))
            for val in entry.added:
                lines.append(_paint(f"+ {prefix}  {val}", _GREEN, use_color))
            for val in entry.unchanged:
                lines.append(_paint(f"= {prefix}  {val}", _DIM, use_color))
            if entry.old_error:
                lines.append(_paint(f"! {prefix}  [old] ERROR: {entry.old_error}", _YELLOW, use_color))
            if entry.new_error:
                lines.append(_paint(f"! {prefix}  [new] ERROR: {entry.new_error}", _YELLOW, use_color))

    added = sum(len(e.added) for e in report.entries)
    removed = sum(len(e.removed) for e in report.entries)
    unchanged = sum(len(e.unchanged) for e in report.entries)
    errors = sum(int(bool(e.old_error)) + int(bool(e.new_error)) for e in report.entries)

    if errors:
        summary = f"Summary: {added} added, {removed} removed, {unchanged} unchanged, {errors} error(s)"
        lines.append(_paint(summary, _YELLOW, use_color))
    elif added or removed:
        lines.append(f"Summary: {added} added, {removed} removed, {unchanged} unchanged")
    else:
        lines.append(f"Summary: identical ({unchanged} unchanged)")
    return "\n".join(lines)


def format_propagation_report(report: PropagationReport, use_color: bool = False) -> str:
    """Render a PropagationReport as a concise human-readable table."""
    lines = [
        _paint(
            f"propagate {report.qname} {report.rtype} ({len(report.entries)} resolvers)",
            _BOLD,
            use_color,
        )
    ]
    width = max((len(e.server) for e in report.entries), default=0)
    for entry in report.entries:
        if entry.error:
            body = _paint(f"ERROR: {entry.error}", _YELLOW, use_color)
        elif entry.values:
            body = ", ".join(entry.values)
        else:
            body = _paint(f"(none, {entry.rcode})", _DIM, use_color)
        lines.append(f"  {entry.server:<{width}}  {body}")

    if report.has_errors:
        failed = sum(1 for e in report.entries if e.error)
        lines.append(_paint(f"Status: error ({failed} resolver(s) failed)", _YELLOW, use_color))
    elif report.converged:
        lines.append(_paint("Status: converged", _GREEN, use_color))
    else:
        lines.append(
            _paint(
                f"Status: diverged ({report.distinct_answers} distinct answers)",
                _RED,
                use_color,
            )
        )
    return "\n".join(lines)
