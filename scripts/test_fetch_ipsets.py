#!/usr/bin/env python3
"""Offline unit tests for scripts/fetch-ipsets.py."""

import importlib.util
import ipaddress
import pathlib
import unittest

SCRIPT_PATH = pathlib.Path(__file__).with_name("fetch-ipsets.py")
SPEC = importlib.util.spec_from_file_location("fetch_ipsets", SCRIPT_PATH)
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


class TestFetchIpsets(unittest.TestCase):
    def test_subtract_cidrs_v4_excludes_cloud_subrange(self):
        inc = [ipaddress.IPv4Network("34.3.0.0/16"), ipaddress.IPv4Network("142.250.0.0/15")]
        exc = [ipaddress.IPv4Network("34.3.106.0/24")]
        out = MOD.subtract_cidrs(inc, exc)
        self.assertTrue(any(ipaddress.IPv4Address("142.250.1.1") in n for n in out))
        self.assertTrue(any(ipaddress.IPv4Address("34.3.105.1") in n for n in out))
        self.assertFalse(any(ipaddress.IPv4Address("34.3.106.10") in n for n in out))

    def test_subtract_cidrs_v6(self):
        inc = [ipaddress.IPv6Network("2600:1900::/28")]
        exc = [ipaddress.IPv6Network("2600:1900:4000::/36")]
        out = MOD.subtract_cidrs(inc, exc)
        self.assertTrue(any(ipaddress.IPv6Address("2600:1900:1::1") in n for n in out))
        self.assertFalse(any(ipaddress.IPv6Address("2600:1900:4000::1") in n for n in out))

    def test_render_nft_rhel8_compat_and_ignore_ipv6(self):
        nft = MOD.render_nft(
            uid=1000,
            relay_port=10809,
            ipv4_cidrs=[ipaddress.IPv4Network("172.217.0.0/16")],
            ipv6_cidrs=[ipaddress.IPv6Network("2001:4860::/32")],
            ipv6_reject=False,
        )
        self.assertIn("table ip antigravity_sni {", nft)
        self.assertIn("type nat hook output priority -100; policy accept;", nft)
        self.assertNotIn("priority dstnat", nft)
        self.assertNotIn("table inet", nft)
        self.assertNotIn("table ip6 antigravity_sni6", nft)
        self.assertIn("meta skuid 1000 ip protocol tcp tcp dport 443 ip daddr @target_v4 counter redirect to :10809", nft)

    def test_render_nft_with_ipv6_reject_and_exemptions(self):
        nft = MOD.render_nft(
            uid=1001,
            relay_port=10819,
            ipv4_cidrs=[ipaddress.IPv4Network("142.250.0.0/15")],
            ipv6_cidrs=[ipaddress.IPv6Network("2001:4860::/32")],
            ipv6_reject=True,
            exempt_gid=999,
            exempt_mark="0xff",
            profiles=("google", "github"),
        )
        self.assertIn("meta skuid 1001 meta skgid != 999 meta mark != 0xff", nft)
        self.assertIn("table ip6 antigravity_sni6 {", nft)
        self.assertIn("counter reject with tcp reset", nft)
        self.assertIn("redirect to :10819", nft)


if __name__ == "__main__":
    unittest.main()
