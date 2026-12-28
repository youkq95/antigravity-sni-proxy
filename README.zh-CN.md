# antigravity-sni-proxy

[English](README.md) | [简体中文](README.zh-CN.md)

面向 **Google Antigravity**（`2.43.1+`）Linux Remote SSH 场景的轻量级、**零外部依赖**、**不修改任何官方二进制**的按 UID 透明代理方案，尤其适合多人共用的科研/开发服务器。

本方案将隔离的 Linux `nftables` `output` NAT 规则表（仅匹配单个 UID + 官方 API 网段的 TCP/443）与一个极简的用户态 **TLS-SNI 中继**（**不解密 TLS、不伪造证书**）结合，从 `ClientHello` 提取明文域名后转发给本机已有的 HTTP `CONNECT` 或 SOCKS5 代理。

---

## 为什么需要这个方案？

在受限网络的 Linux 服务器上通过 Remote SSH 使用 Antigravity 时，通常会遇到三道叠加障碍：

1. **内置插件隧道忽略 `HTTP(S)_PROXY`**：普通终端命令、模型请求和 CLI 类技能都能正常走代理环境变量；但官方托管 OAuth 插件子系统（`gdrive`、`gdocs`、`gslides`、`gsheets`、`gmail`、`gcalendar` 等）在 `language_server` 内部直接裸连 `www.googleapis.com:443`，返回：
   ```text
   502 Backend error: dial tcp <google-ip>:443: i/o timeout (tunnel www.googleapis.com:443)
   ```
2. **传统 `graftcp` / `LD_PRELOAD` 包装方案在 `2.43.1+` 失效**：替换 `~/.antigravity-hub-server/bin/<ver>/language_server` 为 wrapper 脚本会在重连时触发官方 SHA256 完整性校验，导致自动重新下载 285 MB 原版二进制直接覆盖。`LD_PRELOAD` + FakeDNS（`198.18.x.x`）还可能污染子进程（`python`、`R`、MCP）。
3. **本机分流代理需要域名**：Mihomo / Clash / sing-box 等代理通常按域名分流；普通内核 `REDIRECT` 或裸 IP `connect()` 拦截会丢失域名信息。

**`antigravity-sni-proxy` 的优势：**
- 完全不触碰 `language_server` 二进制，免疫 SHA256 校验与 IDE 自动升级。
- 零 `LD_PRELOAD`、零 `ptrace`、零 FakeDNS、零 TLS 解密。
- 独立 `table ip antigravity_sni` 规则表，严格限定**你的 UID** 与 **官方 API 网段**，不影响同机其他用户、SSH、Docker、`firewalld` 以及原本已正常走 `HTTP(S)_PROXY` 的流量。

---

## 架构原理

```text
Antigravity language_server (UID 1000)
  │
  ├── 正常流量 ──▶ 127.0.0.1:7890（目标为回环地址，不命中 @target_v4）
  │
  └── 裸连 Google API IP:443（命中 @target_v4）
        │
        ▼  [内核 nftables: table ip antigravity_sni, output priority -100]
        │  meta skuid 1000 tcp dport 443 ip daddr @target_v4 -> redirect :10809
        ▼
  antigravity-sni-relay (127.0.0.1:10809, DynamicUser 系统级 systemd 服务)
        │  预读 TLS ClientHello SNI（兼容 TLS 1.2/1.3、分片与 PQ 大包，上限 32 KiB）
        │  不终止 TLS，原样双向透传密文
        ▼  HTTP CONNECT <sni>:443（或 SOCKS5 ATYP=0x03 <sni>:443）
  本机已有代理（Mihomo / Clash / sing-box / Xray）
        │
        ▼
  目标 API（端到端保留官方真实 TLS 证书校验）
```

在启用了 IPv6 默认路由的双栈服务器上，可选的独立 `table ip6 antigravity_sni6` 会对匹配的 IPv6 TCP/443 返回 `tcp reset`，迫使客户端毫秒级回退到 IPv4，避免卡在 IPv6 超时。

---

## 适用插件范围

| 类别 | 插件 | 说明 |
| :--- | :--- | :--- |
| **开箱即用（`--profiles google`）** | `gdrive`、`gdocs`、`gslides`、`gsheets`、`gmail`、`gcalendar`，以及 `gemini-api`、`firebase`、`google_maps_platform`、`google-developer-knowledge` | 网段由 Google 官方 `goog.json` 剔除 `cloud.json` 生成，自动排除客户自有 GCE 云主机 IP。 |
| **可扩展（`--profiles google,github` 或 `--extra-cidr`）** | 其他同样走内置隧道或远端 HTTPS MCP、且目标在受阻网段的插件 | TLS-SNI 中继本身对任意 HTTPS 域名通用。 |
| **原本就无需此方案** | CLI / 技能型插件、本地 `stdio` MCP | 这些子进程通常直接继承并遵守 `HTTP_PROXY` / `HTTPS_PROXY`。 |

---

## 前提条件与注意事项

1. **Linux 服务器 + 一次性 `sudo` 权限**：依赖 `nftables` `output` NAT 钩子与 `SO_ORIGINAL_DST`。兼容 **内核 >= 4.18**（包括使用 `nftables v1.0.4` 的 RHEL/Rocky/Alma 8，已使用数值优先级 `priority -100;` 与分离的 `table ip` / `table ip6`）。
2. **本机已有可用的 HTTP `CONNECT` 或 SOCKS5 代理**：支持可选 `user:pass@` 认证。
3. **【关键】防自环要求**：上游代理进程**不能**运行在被拦截的同一 UID 下（除非显式豁免），否则代理自身的出站 TCP/443 会被再次重定向导致无限死循环。
   - `install` 会通过 `ss -tlnp` 自动检测回环代理进程 UID，检测到冲突时**拒绝安装**并给出修复建议。
   - 推荐方式：将代理放在 Docker 或独立系统用户下运行；或在代理配置 `routing-mark` 并传入 `--exempt-mark <MARK>`；或使用独立用户组并传入 `--exempt-gid <GID>`。
4. **宿主机 DNS 未被投毒到假 IP**：`nftables` 靠真实目标 IP 匹配网段。如果上游 DNS 把目标域名抢答解析成了非 Google 网段假 IP，将无法命中 `@target_v4`。
5. **仅覆盖带明文 SNI 的 TCP/443**：支持 TLS 1.2/1.3（含后量子混合 `ClientHello`），不覆盖 UDP/443（QUIC）与 ECH 加密 SNI。

---

## 快速开始

### 1. 构建与预检（无需 root）

```bash
git clone https://github.com/youkq95/antigravity-sni-proxy.git
cd antigravity-sni-proxy

# 可选：运行单元测试与竞态检测（仅依赖 Go 1.22+ 与 Python 3 标准库）
make test

# 端到端实测 SNI 提取与真实 Google TLS 证书握手
PROXY=http://127.0.0.1:7890 make check
# 或使用 SOCKS5 代理：
./scripts/antigravity-sni-proxy.sh check --proxy socks5h://127.0.0.1:1080
```

### 2. 一键安装（一次性 `sudo`）

```bash
# 默认重定向当前 SUDO_UID，使用 google 网段，并绑定两个系统级 systemd 服务实现开机自启
sudo ./scripts/antigravity-sni-proxy.sh install \
  --proxy http://127.0.0.1:7890 \
  --profiles google
```

常用参数：
- `--uid <UID>`：目标 Linux UID（默认 `$SUDO_UID`）。
- `--proxy <URL>`：支持 `http://[u:p@]host:port`、`socks5://[u:p@]host:port`、`socks5h://[u:p@]host:port`。
- `--relay-port <PORT>`：本地中继端口（默认 `10809`）。
- `--profiles <CSV>`：`google`（默认）、`github` 或 `google,github`。
- `--ipv6-mode <auto|reject|ignore>`：`auto`（默认）在检测到 IPv6 默认路由时自动启用 `table ip6` `reject with tcp reset`。
- `--exempt-mark <MARK>` / `--exempt-gid <GID>`：仅在上游代理与目标 UID 相同时需要。
- `--extra-cidr <CIDR>` / `--exclude-cidr <CIDR>`：可重复指定额外包含/排除网段。
- `--no-persist`：仅本次开机生效，不注册开机自启。

> 安装后**无需重启**已打开的 Antigravity Remote SSH 窗口，规则即时生效。

### 3. 查看状态、刷新网段与卸载

```bash
# 查看服务状态与 nftables 实时命中计数
sudo ./scripts/antigravity-sni-proxy.sh status

# 定期刷新官方 CIDR 网段快照
sudo ./scripts/antigravity-sni-proxy.sh update-ipsets

# 彻底卸载（移除服务、nftables 表、配置与二进制）
sudo ./scripts/antigravity-sni-proxy.sh uninstall
```

---

## 无 `sudo` 权限的替代方案

如果你在远程服务器上没有 `sudo` 权限：
- 建议使用直接读取 `HTTP(S)_PROXY` 的独立 CLI 工具替代内置插件，例如 [`rclone`](https://rclone.org/) 或 [`@googleworkspace/cli`](https://github.com/googleworkspace/cli)。
- 或切回开启了系统级 TUN 代理的本地桌面窗口（`This Computer`）调用内置插件。

---

## 许可证

MIT — 详见 [LICENSE](LICENSE)。
