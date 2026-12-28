#!/usr/bin/env python3
"""Fetch official API IP ranges and render isolated per-UID nftables rules.

Zero external dependencies (Python 3 stdlib only).
Compatible with Linux kernels >= 4.18 (uses numeric `priority -100;` and
separate `table ip` / `table ip6` families for RHEL 8 / nftables v1.0.4+).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import urllib.request
from typing import Iterable, List, Optional, Sequence, Tuple, Union

IPNet = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

GOOGLE_GOOG_URL = "https://www.gstatic.com/ipranges/goog.json"
GOOGLE_CLOUD_URL = "https://www.gstatic.com/ipranges/cloud.json"
GITHUB_META_URL = "https://api.github.com/meta"


def _parse_cidrs(items: Iterable[str]) -> Tuple[List[ipaddress.IPv4Network], List[ipaddress.IPv6Network]]:
    v4: List[ipaddress.IPv4Network] = []
    v6: List[ipaddress.IPv6Network] = []
    for raw in items:
        raw = raw.strip()
        if not raw:
            continue
        net = ipaddress.ip_network(raw, strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    return v4, v6


def subtract_cidrs(include: Sequence[IPNet], exclude: Sequence[IPNet]) -> List[IPNet]:
    """Return collapsed sorted CIDRs representing union(include) - union(exclude)."""
    if not include:
        return []
    inc_collapsed = list(ipaddress.collapse_addresses(include))
    if not exclude:
        return inc_collapsed
    exc_collapsed = list(ipaddress.collapse_addresses(exclude))

    result: List[IPNet] = []
    for net in inc_collapsed:
        current: List[IPNet] = [net]
        for ex in exc_collapsed:
            if ex.version != net.version:
                continue
            next_current: List[IPNet] = []
            for seg in current:
                if seg.overlaps(ex):
                    if ex.supernet_of(seg):
                        continue
                    next_current.extend(seg.address_exclude(ex))
                else:
                    next_current.append(seg)
            current = next_current
            if not current:
                break
        result.extend(current)
    return list(ipaddress.collapse_addresses(result))


def _fetch_json(url: str, proxy: Optional[str] = None, timeout: int = 20) -> dict:
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": "antigravity-sni-proxy/1.0"})
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _fetch_google(proxy: Optional[str]) -> Tuple[List[ipaddress.IPv4Network], List[ipaddress.IPv6Network]]:
    goog = _fetch_json(GOOGLE_GOOG_URL, proxy=proxy)
    cloud = _fetch_json(GOOGLE_CLOUD_URL, proxy=proxy)

    def split_prefixes(doc: dict) -> Tuple[List[ipaddress.IPv4Network], List[ipaddress.IPv6Network]]:
        v4, v6 = [], []
        for entry in doc.get("prefixes", []):
            if "ipv4Prefix" in entry:
                v4.append(ipaddress.IPv4Network(entry["ipv4Prefix"], strict=False))
            elif "ipv6Prefix" in entry:
                v6.append(ipaddress.IPv6Network(entry["ipv6Prefix"], strict=False))
        return v4, v6

    g4, g6 = split_prefixes(goog)
    c4, c6 = split_prefixes(cloud)
    # Subtract Google Cloud customer VM IP ranges so user-owned GCE servers are never redirected.
    return subtract_cidrs(g4, c4), subtract_cidrs(g6, c6)  # type: ignore[return-value]


def _fetch_github(proxy: Optional[str]) -> Tuple[List[ipaddress.IPv4Network], List[ipaddress.IPv6Network]]:
    meta = _fetch_json(GITHUB_META_URL, proxy=proxy)
    raw: List[str] = []
    for key in ("api", "web", "git", "packages"):
        val = meta.get(key)
        if isinstance(val, list):
            raw.extend(val)
    return _parse_cidrs(raw)


def has_ipv6_default_route() -> bool:
    """Detect whether the host has an active non-loopback IPv6 default route."""
    try:
        out = subprocess.check_output(
            ["ip", "-6", "route", "show", "default"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        )
        if out.strip():
            return True
    except (FileNotFoundError, subprocess.SubprocessError):
        pass

    route_path = "/proc/net/ipv6_route"
    if os.path.exists(route_path):
        try:
            with open(route_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split()
                    # dest=::/0, prefix_len=00, gateway not :: or interface != lo
                    if len(parts) >= 10 and parts[0] == "0" * 32 and parts[1] == "00" and parts[9] != "lo":
                        return True
        except OSError:
            pass
    return False


def _format_elements(nets: Sequence[IPNet]) -> str:
    return ",\n".join(f"            {net}" for net in nets)


def render_nft(
    *,
    uid: int,
    relay_port: int,
    ipv4_cidrs: Sequence[ipaddress.IPv4Network],
    ipv6_cidrs: Sequence[ipaddress.IPv6Network],
    table_v4: str = "antigravity_sni",
    table_v6: str = "antigravity_sni6",
    ipv6_reject: bool = False,
    exempt_gid: Optional[int] = None,
    exempt_mark: Optional[str] = None,
    profiles: Sequence[str] = ("google",),
) -> str:
    """Render an isolated nftables ruleset compatible with kernel >= 4.18."""
    v4_sorted = list(ipaddress.collapse_addresses(ipv4_cidrs))
    v6_sorted = list(ipaddress.collapse_addresses(ipv6_cidrs))

    match_parts = [f"meta skuid {uid}"]
    if exempt_gid is not None:
        match_parts.append(f"meta skgid != {exempt_gid}")
    if exempt_mark is not None and exempt_mark.strip() != "":
        match_parts.append(f"meta mark != {exempt_mark.strip()}")
    match_prefix = " ".join(match_parts)

    profile_label = ",".join(profiles)
    lines = [
        f"# Isolated per-UID ({uid}) TCP/443 redirect for antigravity-sni-proxy",
        f"# Profiles: {profile_label} | IPv4 CIDRs: {len(v4_sorted)} | IPv6 CIDRs: {len(v6_sorted)}",
        "# Touches zero firewalld, Docker, SSH, or other-user rules.",
        "# Uses numeric `priority -100;` and separate `table ip` / `table ip6` for kernel >= 4.18 compatibility.",
        f"table ip {table_v4} {{",
        "    set target_v4 {",
        "        type ipv4_addr",
        "        flags interval",
        "        elements = {",
        _format_elements(v4_sorted),
        "        }",
        "    }",
        "",
        "    chain output {",
        "        type nat hook output priority -100; policy accept;",
        f"        {match_prefix} ip protocol tcp tcp dport 443 ip daddr @target_v4 counter redirect to :{relay_port}",
        "    }",
        "}",
    ]

    if ipv6_reject and v6_sorted:
        lines.extend(
            [
                "",
                f"# Reject matching IPv6 TCP/443 so dual-stack clients immediately fall back to IPv4.",
                f"table ip6 {table_v6} {{",
                "    set target_v6 {",
                "        type ipv6_addr",
                "        flags interval",
                "        elements = {",
                _format_elements(v6_sorted),
                "        }",
                "    }",
                "",
                "    chain output {",
                "        type filter hook output priority 0; policy accept;",
                f"        {match_prefix} meta l4proto tcp tcp dport 443 ip6 daddr @target_v6 counter reject with tcp reset",
                "    }",
                "}",
            ]
        )

    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Fetch API CIDR sets and generate isolated nftables rules.")
    p.add_argument("--uid", type=int, required=True, help="Linux UID whose matching TCP/443 connections are redirected")
    p.add_argument("--relay-port", type=int, default=10809, help="Local antigravity-sni-relay port (default: 10809)")
    p.add_argument("--profiles", default="google", help="Comma-separated built-in profiles: google,github (default: google)")
    p.add_argument("--extra-cidr", action="append", default=[], help="Extra IPv4/IPv6 CIDR to include (repeatable)")
    p.add_argument("--exclude-cidr", action="append", default=[], help="IPv4/IPv6 CIDR to exclude (repeatable)")
    p.add_argument(
        "--ipv6-mode",
        choices=("auto", "reject", "ignore"),
        default="auto",
        help="How to handle IPv6 CIDRs: auto (reject if IPv6 default route exists), reject, or ignore",
    )
    p.add_argument("--exempt-gid", type=int, default=None, help="Exempt sockets owned by this GID (self-loop guard)")
    p.add_argument("--exempt-mark", default=None, help="Exempt sockets with this fwmark, e.g. 255 or 0xff (self-loop guard)")
    p.add_argument("--table-v4", default="antigravity_sni", help="nftables IPv4 table name (default: antigravity_sni)")
    p.add_argument("--table-v6", default="antigravity_sni6", help="nftables IPv6 table name (default: antigravity_sni6)")
    p.add_argument("--proxy", default=None, help="Optional HTTP/HTTPS proxy URL for fetching CIDR feeds")
    p.add_argument("--output", default="-", help="Output path (default: stdout)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.uid < 0:
        print("ERROR: --uid must be non-negative", file=sys.stderr)
        return 2
    if not (1 <= args.relay_port <= 65535):
        print("ERROR: --relay-port must be in 1..65535", file=sys.stderr)
        return 2

    profiles = [s.strip().lower() for s in args.profiles.split(",") if s.strip()]
    if not profiles:
        print("ERROR: --profiles cannot be empty", file=sys.stderr)
        return 2

    inc_v4: List[ipaddress.IPv4Network] = []
    inc_v6: List[ipaddress.IPv6Network] = []
    for prof in profiles:
        if prof == "google":
            v4, v6 = _fetch_google(args.proxy)
        elif prof == "github":
            v4, v6 = _fetch_github(args.proxy)
        else:
            print(f"ERROR: unknown profile {prof!r} (supported: google, github)", file=sys.stderr)
            return 2
        inc_v4.extend(v4)
        inc_v6.extend(v6)

    extra_v4, extra_v6 = _parse_cidrs(args.extra_cidr)
    exc_v4, exc_v6 = _parse_cidrs(args.exclude_cidr)
    inc_v4.extend(extra_v4)
    inc_v6.extend(extra_v6)

    final_v4 = subtract_cidrs(inc_v4, exc_v4)
    final_v6 = subtract_cidrs(inc_v6, exc_v6)
    if not final_v4:
        print("ERROR: resulting IPv4 CIDR set is empty", file=sys.stderr)
        return 1

    if args.ipv6_mode == "reject":
        ipv6_reject = True
    elif args.ipv6_mode == "ignore":
        ipv6_reject = False
    else:
        ipv6_reject = has_ipv6_default_route()

    content = render_nft(
        uid=args.uid,
        relay_port=args.relay_port,
        ipv4_cidrs=final_v4,  # type: ignore[arg-type]
        ipv6_cidrs=final_v6,  # type: ignore[arg-type]
        table_v4=args.table_v4,
        table_v6=args.table_v6,
        ipv6_reject=ipv6_reject,
        exempt_gid=args.exempt_gid,
        exempt_mark=args.exempt_mark,
        profiles=profiles,
    )

    if args.output == "-":
        sys.stdout.write(content)
    else:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(content)
        print(
            f"Wrote {args.output} ({len(final_v4)} IPv4 CIDRs, {len(final_v6)} IPv6 CIDRs, ipv6_reject={ipv6_reject})",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
