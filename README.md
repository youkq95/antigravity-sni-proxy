# antigravity-sni-proxy

[English](README.md) | [简体中文](README.zh-CN.md)

A lightweight, **zero-dependency**, **zero-binary-tampering** per-UID transparent proxy workaround for **Google Antigravity** (`2.43.1+`) Remote SSH built-in plugins on Linux (especially multi-user shared servers).

It combines an isolated Linux `nftables` `output` NAT table (scoped to a single UID + official API CIDR ranges on TCP/443) with a tiny userspace **TLS-SNI relay** that extracts the plaintext `ClientHello` SNI hostname—**without decrypting TLS or replacing certificates**—and forwards the raw stream to your existing HTTP `CONNECT` or SOCKS5 proxy.

---

## Why This Exists

When running Antigravity over **Remote SSH** on a Linux host behind a restricted network:

1. **Built-in plugin tunnels ignore `HTTP(S)_PROXY`**: Normal terminal commands, model traffic, and CLI-based skills honor `HTTP_PROXY` / `HTTPS_PROXY`. However, Antigravity's built-in managed-OAuth plugin subsystem (`gdrive`, `gdocs`, `gslides`, `gsheets`, `gmail`, `gcalendar`, etc.) dials `www.googleapis.com:443` directly inside `language_server`, failing with:
   ```text
   502 Backend error: dial tcp <google-ip>:443: i/o timeout (tunnel www.googleapis.com:443)
   ```
2. **Legacy `graftcp` / `LD_PRELOAD` wrappers break in `2.43.1+`**: Replacing `~/.antigravity-hub-server/bin/<ver>/language_server` with a wrapper script triggers Antigravity's SHA256 integrity check on reconnect, which silently re-downloads and overwrites the 285 MB binary. `LD_PRELOAD` + FakeDNS (`198.18.x.x`) can also leak into child processes (`python`, `R`, MCP servers).
3. **Rule-based local proxies need domain names**: Tools like Mihomo / Clash / sing-box route by hostname. Plain kernel `REDIRECT` or naive `connect()` hooks lose the domain name and send raw IPs.

**`antigravity-sni-proxy` avoids all three pitfalls:**
- Never touches `language_server` (immune to SHA256 checks and IDE upgrades).
- Zero `LD_PRELOAD`, zero `ptrace`, zero FakeDNS, zero TLS decryption.
- Isolated `table ip antigravity_sni` scoped strictly to **your UID** and **official API CIDRs**—zero impact on other server users, SSH, Docker, `firewalld`, or traffic already using `HTTP(S)_PROXY`.

---

## Architecture

```text
Antigravity language_server (UID 1000)
  │
  ├── Normal traffic ──▶ 127.0.0.1:7890 (untouched, does not match @target_v4)
  │
  └── Direct TCP/443 to Google API IP (in @target_v4)
        │
        ▼  [Kernel nftables: table ip antigravity_sni, output priority -100]
        │  meta skuid 1000 tcp dport 443 ip daddr @target_v4 -> redirect :10809
        ▼
  antigravity-sni-relay (127.0.0.1:10809, DynamicUser systemd service)
        │  Peeks TLS ClientHello SNI (TLS 1.2/1.3, fragmented, PQ hybrid up to 32 KiB)
        │  Does NOT terminate TLS or modify bytes
        ▼  HTTP CONNECT <sni>:443  (or SOCKS5 ATYP=0x03 <sni>:443)
  Existing local proxy (Mihomo / Clash / sing-box / Xray)
        │
        ▼
  Target API (end-to-end official TLS certificate verified by client)
```

For dual-stack hosts with IPv6 default routes, an optional isolated `table ip6 antigravity_sni6` rejects matching IPv6 TCP/443 connections with `tcp reset` so Go/Node clients fall back to IPv4 immediately instead of timing out.

---

## Which Plugins Does It Cover?

| Category | Plugins | Notes |
| :--- | :--- | :--- |
| **Works out of the box (`--profiles google`)** | `gdrive`, `gdocs`, `gslides`, `gsheets`, `gmail`, `gcalendar`, plus `gemini-api`, `firebase`, `google_maps_platform`, `google-developer-knowledge` | Official Google Workspace and Google API endpoints fall inside `goog.json` minus `cloud.json` (customer GCE VMs are excluded automatically). |
| **Extensible (`--profiles google,github` or `--extra-cidr`)** | Any managed-OAuth or remote HTTPS MCP plugin whose endpoint IP ranges are added to the `nftables` set | The TLS-SNI relay itself works for arbitrary HTTPS hostnames. |
| **Already works without this** | CLI / skill-based plugins and local `stdio` MCP servers | These subprocesses normally obey `HTTP_PROXY` / `HTTPS_PROXY`. |

---

## Prerequisites & Caveats

1. **Linux host with one-time `sudo`**: Uses `nftables` (`output` NAT hook) and `SO_ORIGINAL_DST`. Compatible with **kernel >= 4.18** (including RHEL/Rocky/Alma 8 with `nftables v1.0.4+` because rules emit numeric `priority -100;` and separate `table ip` / `table ip6`).
2. **Existing local proxy**: An HTTP `CONNECT` or SOCKS5 proxy reachable from localhost (e.g. Mihomo, Clash, sing-box, Xray). Supports optional `user:pass@` auth.
3. **Loop prevention (critical)**: The upstream proxy process **must not** run under the same UID that you intercept unless exempted. Otherwise its outbound TCP/443 packets hit the NAT rule and loop back forever.
   - `install` automatically checks loopback proxy PIDs via `ss -tlnp` and **aborts** if a UID collision is found.
   - Safe setups: run the proxy in Docker or a separate system user (recommended), **or** set a `routing-mark` in your proxy and pass `--exempt-mark <MARK>`, **or** run it under a dedicated group and pass `--exempt-gid <GID>`.
4. **Unpoisoned DNS responses**: `nftables` matches destination IPs against real official CIDRs. If your upstream DNS hijacks blocked domains to fake non-Google IPs (DNS poisoning), packets will not match `@target_v4`.
5. **TCP/443 with plaintext SNI only**: Works with TLS 1.2/1.3 (including large post-quantum hybrid `ClientHello`s up to 32 KiB). Does not cover UDP/443 (QUIC) or Encrypted ClientHello (ECH).

---

## Quick Start

### 1. Build and pre-flight check (no root required)

```bash
git clone https://github.com/youkq95/antigravity-sni-proxy.git
cd antigravity-sni-proxy

# Optional: run unit and race tests (Go 1.22+ stdlib only, zero external deps)
make test

# Verify end-to-end SNI relay + real TLS cert verification through your local proxy
PROXY=http://127.0.0.1:7890 make check
# Or SOCKS5:
./scripts/antigravity-sni-proxy.sh check --proxy socks5h://127.0.0.1:1080
```

### 2. Install (one-time `sudo`)

```bash
# Default: redirects your SUDO_UID, profile=google, persists via two coupled systemd units
sudo ./scripts/antigravity-sni-proxy.sh install \
  --proxy http://127.0.0.1:7890 \
  --profiles google
```

Common options:
- `--uid <UID>`: target Linux UID (defaults to `$SUDO_UID`).
- `--proxy <URL>`: `http://[u:p@]host:port`, `socks5://[u:p@]host:port`, or `socks5h://[u:p@]host:port`.
- `--relay-port <PORT>`: local relay port (default `10809`).
- `--profiles <CSV>`: `google` (default), `github`, or `google,github`.
- `--ipv6-mode <auto|reject|ignore>`: `auto` (default) adds `table ip6` `reject with tcp reset` when an IPv6 default route exists.
- `--exempt-mark <MARK>` / `--exempt-gid <GID>`: required only if the upstream proxy shares your UID.
- `--extra-cidr <CIDR>` / `--exclude-cidr <CIDR>`: repeatable CIDR overrides.
- `--no-persist`: apply for the current boot without enabling systemd units on startup.

> Takes effect **immediately** for already-running Antigravity Remote SSH windows—no restart required.

### 3. Status, refresh IP sets, and uninstall

```bash
# Check systemd services and live nftables packet counters
sudo ./scripts/antigravity-sni-proxy.sh status

# Refresh official CIDR snapshots (e.g. quarterly)
sudo ./scripts/antigravity-sni-proxy.sh update-ipsets

# Remove all services, rules, config, and installed binary cleanly
sudo ./scripts/antigravity-sni-proxy.sh uninstall
```

---

## Alternatives Without `sudo`

If you do not have `sudo` access on the remote Linux server:
- Use standalone CLIs that honor `HTTP(S)_PROXY` directly, such as [`rclone`](https://rclone.org/) or [`@googleworkspace/cli`](https://github.com/googleworkspace/cli).
- Or switch your Antigravity window to your local desktop (`This Computer`) if your desktop runs a system-level TUN proxy.

---

## License

MIT — see [LICENSE](LICENSE).
