# dnsdiff

[![CI](https://github.com/rfc1180/dnsdiff/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/dnsdiff/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency CLI to diff DNS records between two nameservers (e.g. before switching NS during a domain migration) and check propagation across public resolvers. Uses a built-in pure-Python RFC 1035 UDP/TCP DNS client (Python 3.10+ stdlib only).

```text
$ dnsdiff example.com --old 198.51.100.53 --new 203.0.113.53 --sub www,mail,_dmarc
dnsdiff example.com (old: 198.51.100.53 -> new: 203.0.113.53)
- example.com         A      198.51.100.10
+ example.com         A      203.0.113.20
= example.com         MX     10 mail.example.com
= example.com         TXT    v=spf1 include:_spf.example.com ~all
= www.example.com     CNAME  example.com
+ _dmarc.example.com  TXT    v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com
Summary: 2 added, 1 removed, 3 unchanged
```

## Install

```bash
# Try instantly without installing (requires uv)
uvx --from git+https://github.com/rfc1180/dnsdiff.git dnsdiff --help

# Or install permanently
pip install git+https://github.com/rfc1180/dnsdiff.git
```

Or run locally without installing:

```bash
PYTHONPATH=src python3 -m dnsdiff --help
```

## Usage

### Compare two nameservers

```bash
dnsdiff example.com --old 1.1.1.1 --new 8.8.8.8
```

Check specific record types, subdomains, or emit JSON:

```bash
dnsdiff example.com \
  --old ns1.old-provider.example \
  --new ns1.new-provider.example \
  --types A,AAAA,MX,TXT,NS,CNAME,CAA,SOA \
  --sub www,mail,_dmarc \
  --json
```

### Check propagation across resolvers

```bash
$ dnsdiff propagate example.com --type A --resolvers 1.1.1.1,8.8.8.8,9.9.9.9
propagate example.com A (3 resolvers)
  1.1.1.1  93.184.216.34
  8.8.8.8  93.184.216.34
  9.9.9.9  93.184.216.34
Status: converged
```

## Supported Record Types

`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `CAA`, `SOA`

## Exit Codes

| Code | `dnsdiff` | `dnsdiff propagate` |
| --- | --- | --- |
| `0` | All compared records are identical | All resolvers converged on the same answer |
| `1` | Differences found | Resolvers diverged |
| `2` | Invalid arguments or DNS/network error | Invalid arguments or resolver error |

## Related

- [mailcheck](https://github.com/rfc1180/mailcheck) — email deliverability DNS auditor (MX, SPF, DKIM, DMARC, PTR)
- [certwatch](https://github.com/rfc1180/certwatch) — bulk TLS/SSL certificate & expiry monitor

## License

MIT — see [LICENSE](LICENSE).
