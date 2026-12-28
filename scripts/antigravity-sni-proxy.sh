#!/usr/bin/env bash
# Manage antigravity-sni-proxy: per-UID nftables redirect + zero-decryption TLS-SNI relay.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
FETCH_SCRIPT="$SCRIPT_DIR/fetch-ipsets.py"

INSTALL_BIN="/usr/local/bin/antigravity-sni-relay"
CONF_DIR="/etc/antigravity-sni-proxy"
CONF_ENV="$CONF_DIR/config.env"
RULES_NFT="$CONF_DIR/rules.nft"

RELAY_UNIT="/etc/systemd/system/antigravity-sni-relay.service"
NAT_UNIT="/etc/systemd/system/antigravity-sni-nat.service"

TABLE_V4="antigravity_sni"
TABLE_V6="antigravity_sni6"

NFT_BIN="/usr/sbin/nft"
[[ -x "$NFT_BIN" ]] || NFT_BIN="/sbin/nft"
[[ -x "$NFT_BIN" ]] || NFT_BIN="$(command -v nft || true)"

usage() {
  cat <<'EOF'
Usage:
  sudo ./scripts/antigravity-sni-proxy.sh install [OPTIONS]
  sudo ./scripts/antigravity-sni-proxy.sh update-ipsets
  sudo ./scripts/antigravity-sni-proxy.sh status
       ./scripts/antigravity-sni-proxy.sh check [--proxy URL] [--targets CSV]
  sudo ./scripts/antigravity-sni-proxy.sh uninstall

Install options:
  --uid UID               Linux UID to redirect (default: $SUDO_UID or current UID)
  --proxy URL             Upstream proxy URL (default: http://127.0.0.1:7890)
                          Supports http://, socks5://, socks5h://, or host:port
  --relay-port PORT       Local relay listen port (default: 10809)
  --profiles CSV          Built-in CIDR profiles: google,github (default: google)
  --ipv6-mode MODE        auto | reject | ignore (default: auto)
  --exempt-gid GID        Exempt sockets owned by this GID (self-loop guard)
  --exempt-mark MARK      Exempt sockets carrying this fwmark, e.g. 0xff (self-loop guard)
  --extra-cidr CIDR       Extra IPv4/IPv6 CIDR to include (repeatable)
  --exclude-cidr CIDR     IPv4/IPv6 CIDR to exclude (repeatable)
  --binary PATH           Use a prebuilt antigravity-sni-relay binary instead of compiling
  --no-persist            Apply rules temporarily without enabling systemd boot units
EOF
}

need_root() {
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "ERROR: This command requires root privileges. Run with sudo." >&2
    exit 1
  fi
}

need_nft() {
  if [[ -z "$NFT_BIN" || ! -x "$NFT_BIN" ]]; then
    echo "ERROR: nft binary not found. Install nftables first." >&2
    exit 1
  fi
}

parse_proxy_host_port() {
  python3 - "$1" <<'PY'
import sys, urllib.parse
raw = sys.argv[1].strip()
if "://" not in raw:
    raw = "http://" + raw
u = urllib.parse.urlparse(raw)
host = (u.hostname or "").lower()
port = u.port or ""
print(f"{host} {port}")
PY
}

# Abort if the upstream proxy listens on loopback under the exact same UID
# without a GID or fwmark exemption, because redirecting its outbound traffic
# back into the relay creates an infinite NAT loop.
check_proxy_loop_risk() {
  local target_uid="$1"
  local proxy_url="$2"
  local exempt_gid="$3"
  local exempt_mark="$4"

  if [[ -n "$exempt_gid" || -n "$exempt_mark" ]]; then
    return 0
  fi

  local host port
  read -r host port < <(parse_proxy_host_port "$proxy_url")
  case "$host" in
    127.*|localhost|::1) ;;
    *) return 0 ;;
  esac
  if [[ -z "$port" ]]; then
    return 0
  fi

  if ! command -v ss >/dev/null 2>&1; then
    echo "WARNING: 'ss' not found; skipping automatic proxy UID self-loop check." >&2
    return 0
  fi

  local ss_out pids pid pid_uid conflict_pids=""
  ss_out="$(ss -H -tlnp "sport = :${port}" 2>/dev/null || true)"
  pids="$(printf '%s\n' "$ss_out" | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u || true)"
  for pid in $pids; do
    if [[ -r "/proc/${pid}/status" ]]; then
      pid_uid="$(awk '/^Uid:/{print $2}' "/proc/${pid}/status" 2>/dev/null || true)"
      if [[ "$pid_uid" == "$target_uid" ]]; then
        conflict_pids="${conflict_pids} ${pid}"
      fi
    fi
  done

  if [[ -n "$conflict_pids" ]]; then
    cat >&2 <<EOF
ERROR: Self-loop risk detected!
The upstream proxy on ${host}:${port} is running (PID:${conflict_pids}) under UID ${target_uid},
which is the same UID you asked nftables to intercept. Redirecting its outbound TCP/443 traffic
back into antigravity-sni-relay would create an infinite loop.

Fix this using one of the following options:
  1. Run your proxy under a dedicated system user or container (different UID from ${target_uid}).
  2. Configure a routing mark in your proxy (e.g. Mihomo/Clash: routing-mark: 255) and pass:
       --exempt-mark 255
  3. Run your proxy under a dedicated group (e.g. sg proxy-group ...) and pass:
       --exempt-gid <GID>
EOF
    exit 1
  fi
}

build_binary() {
  local target_out="$1"
  if ! command -v go >/dev/null 2>&1; then
    echo "ERROR: 'go' not found. Install Go 1.22+ or pass --binary /path/to/antigravity-sni-relay." >&2
    exit 1
  fi
  echo "Building antigravity-sni-relay..."
  (
    cd "$REPO_ROOT"
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$target_out" ./cmd/antigravity-sni-relay
  )
}

run_fetch_ipsets() {
  local out_file="$1"
  local uid="$2"
  local relay_port="$3"
  local profiles="$4"
  local ipv6_mode="$5"
  local exempt_gid="$6"
  local exempt_mark="$7"
  local proxy_url="$8"
  local extra_cidrs="$9"
  local exclude_cidrs="${10}"

  local -a args=(
    "$FETCH_SCRIPT"
    "--uid" "$uid"
    "--relay-port" "$relay_port"
    "--profiles" "$profiles"
    "--ipv6-mode" "$ipv6_mode"
    "--table-v4" "$TABLE_V4"
    "--table-v6" "$TABLE_V6"
    "--proxy" "$proxy_url"
    "--output" "$out_file"
  )
  [[ -n "$exempt_gid" ]] && args+=("--exempt-gid" "$exempt_gid")
  [[ -n "$exempt_mark" ]] && args+=("--exempt-mark" "$exempt_mark")

  local cidr
  if [[ -n "$extra_cidrs" ]]; then
    IFS=',' read -r -a _extras <<< "$extra_cidrs"
    for cidr in "${_extras[@]}"; do
      [[ -n "$cidr" ]] && args+=("--extra-cidr" "$cidr")
    done
  fi
  if [[ -n "$exclude_cidrs" ]]; then
    IFS=',' read -r -a _excls <<< "$exclude_cidrs"
    for cidr in "${_excls[@]}"; do
      [[ -n "$cidr" ]] && args+=("--exclude-cidr" "$cidr")
    done
  fi

  python3 "${args[@]}"
}

write_systemd_units() {
  local proxy_url="$1"
  local relay_port="$2"
  local uid="$3"

  cat > "$RELAY_UNIT" <<EOF
[Unit]
Description=Zero-decryption TLS-SNI relay for Antigravity per-UID nftables proxy (UID ${uid})
After=network.target

[Service]
Type=simple
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
ExecStart=${INSTALL_BIN} -listen 127.0.0.1:${relay_port} -proxy ${proxy_url}
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
EOF

  cat > "$NAT_UNIT" <<EOF
[Unit]
Description=Isolated per-UID (${uid}) nftables redirect for antigravity-sni-proxy
Requires=antigravity-sni-relay.service
PartOf=antigravity-sni-relay.service
After=network.target antigravity-sni-relay.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c '${NFT_BIN} delete table ip ${TABLE_V4} 2>/dev/null || true; ${NFT_BIN} delete table ip6 ${TABLE_V6} 2>/dev/null || true; exec ${NFT_BIN} -f ${RULES_NFT}'
ExecStop=/bin/sh -c '${NFT_BIN} delete table ip ${TABLE_V4} 2>/dev/null || true; ${NFT_BIN} delete table ip6 ${TABLE_V6} 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
}

cmd_install() {
  need_root
  need_nft

  local target_uid="${SUDO_UID:-$(id -u)}"
  local proxy_url="http://127.0.0.1:7890"
  local relay_port="10809"
  local profiles="google"
  local ipv6_mode="auto"
  local exempt_gid=""
  local exempt_mark=""
  local extra_cidrs=""
  local exclude_cidrs=""
  local prebuilt_bin=""
  local persist="true"

  while [[ $# -gt 0 ]]; do
    case "$1" in
      --uid) target_uid="$2"; shift 2 ;;
      --proxy) proxy_url="$2"; shift 2 ;;
      --relay-port) relay_port="$2"; shift 2 ;;
      --profiles) profiles="$2"; shift 2 ;;
      --ipv6-mode) ipv6_mode="$2"; shift 2 ;;
      --exempt-gid) exempt_gid="$2"; shift 2 ;;
      --exempt-mark) exempt_mark="$2"; shift 2 ;;
      --extra-cidr) extra_cidrs="${extra_cidrs:+${extra_cidrs},}$2"; shift 2 ;;
      --exclude-cidr) exclude_cidrs="${exclude_cidrs:+${exclude_cidrs},}$2"; shift 2 ;;
      --binary) prebuilt_bin="$2"; shift 2 ;;
      --no-persist) persist="false"; shift ;;
      -h|--help) usage; exit 0 ;;
      *) echo "ERROR: unknown option: $1" >&2; usage; exit 2 ;;
    esac
  done

  check_proxy_loop_risk "$target_uid" "$proxy_url" "$exempt_gid" "$exempt_mark"

  mkdir -p "$CONF_DIR"
  if [[ -n "$prebuilt_bin" ]]; then
    install -m 0755 "$prebuilt_bin" "$INSTALL_BIN"
  else
    local tmp_bin
    tmp_bin="$(mktemp)"
    trap 'rm -f "$tmp_bin"' EXIT
    build_binary "$tmp_bin"
    install -m 0755 "$tmp_bin" "$INSTALL_BIN"
    rm -f "$tmp_bin"
    trap - EXIT
  fi

  local tmp_nft="${RULES_NFT}.tmp"
  run_fetch_ipsets "$tmp_nft" "$target_uid" "$relay_port" "$profiles" "$ipv6_mode" "$exempt_gid" "$exempt_mark" "$proxy_url" "$extra_cidrs" "$exclude_cidrs"
  "$NFT_BIN" -c -f "$tmp_nft"
  mv "$tmp_nft" "$RULES_NFT"
  chmod 0644 "$RULES_NFT"

  cat > "$CONF_ENV" <<EOF
TARGET_UID=${target_uid}
PROXY_URL=${proxy_url}
RELAY_PORT=${relay_port}
PROFILES=${profiles}
IPV6_MODE=${ipv6_mode}
EXEMPT_GID=${exempt_gid}
EXEMPT_MARK=${exempt_mark}
EXTRA_CIDRS=${extra_cidrs}
EXCLUDE_CIDRS=${exclude_cidrs}
EOF
  chmod 0600 "$CONF_ENV"

  write_systemd_units "$proxy_url" "$relay_port" "$target_uid"
  if [[ "$persist" == "true" ]]; then
    systemctl enable antigravity-sni-relay.service antigravity-sni-nat.service
  else
    systemctl disable antigravity-sni-relay.service antigravity-sni-nat.service 2>/dev/null || true
  fi
  systemctl restart antigravity-sni-relay.service
  systemctl restart antigravity-sni-nat.service

  echo "Installed and started antigravity-sni-proxy for UID ${target_uid} (persist=${persist})."
  cmd_status
}

cmd_update_ipsets() {
  need_root
  need_nft
  if [[ ! -r "$CONF_ENV" ]]; then
    echo "ERROR: ${CONF_ENV} not found. Run 'install' first." >&2
    exit 1
  fi
  # shellcheck disable=SC1090
  source "$CONF_ENV"
  check_proxy_loop_risk "$TARGET_UID" "$PROXY_URL" "${EXEMPT_GID:-}" "${EXEMPT_MARK:-}"

  local tmp_nft="${RULES_NFT}.tmp"
  run_fetch_ipsets "$tmp_nft" "$TARGET_UID" "$RELAY_PORT" "$PROFILES" "$IPV6_MODE" "${EXEMPT_GID:-}" "${EXEMPT_MARK:-}" "$PROXY_URL" "${EXTRA_CIDRS:-}" "${EXCLUDE_CIDRS:-}"
  "$NFT_BIN" -c -f "$tmp_nft"
  mv "$tmp_nft" "$RULES_NFT"
  chmod 0644 "$RULES_NFT"
  systemctl restart antigravity-sni-nat.service
  echo "Updated IP sets and reloaded nftables tables."
}

cmd_status() {
  need_root
  need_nft
  echo "=== systemd services ==="
  systemctl --no-pager --lines=0 status antigravity-sni-relay.service antigravity-sni-nat.service 2>&1 || true
  echo "=== nftables IPv4 (${TABLE_V4}) ==="
  if "$NFT_BIN" list table ip "$TABLE_V4" >/dev/null 2>&1; then
    "$NFT_BIN" list chain ip "$TABLE_V4" output
  else
    echo "Not active."
  fi
  echo "=== nftables IPv6 (${TABLE_V6}) ==="
  if "$NFT_BIN" list table ip6 "$TABLE_V6" >/dev/null 2>&1; then
    "$NFT_BIN" list chain ip6 "$TABLE_V6" output
  else
    echo "Not active."
  fi
}

cmd_check() {
  local proxy_url="http://127.0.0.1:7890"
  local targets="www.googleapis.com,oauth2.googleapis.com,slides.googleapis.com,docs.googleapis.com"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --proxy) proxy_url="$2"; shift 2 ;;
      --targets) targets="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "ERROR: unknown option: $1" >&2; usage; exit 2 ;;
    esac
  done

  if [[ -x "$INSTALL_BIN" ]]; then
    "$INSTALL_BIN" -proxy "$proxy_url" -check "$targets"
  elif [[ -x "$REPO_ROOT/build/antigravity-sni-relay" ]]; then
    "$REPO_ROOT/build/antigravity-sni-relay" -proxy "$proxy_url" -check "$targets"
  else
    local tmp_bin
    tmp_bin="$(mktemp)"
    trap 'rm -f "$tmp_bin"' EXIT
    build_binary "$tmp_bin"
    "$tmp_bin" -proxy "$proxy_url" -check "$targets"
  fi
}

cmd_uninstall() {
  need_root
  need_nft
  systemctl disable --now antigravity-sni-nat.service antigravity-sni-relay.service 2>/dev/null || true
  "$NFT_BIN" delete table ip "$TABLE_V4" 2>/dev/null || true
  "$NFT_BIN" delete table ip6 "$TABLE_V6" 2>/dev/null || true
  rm -f "$RELAY_UNIT" "$NAT_UNIT" "$INSTALL_BIN"
  rm -rf "$CONF_DIR"
  systemctl daemon-reload
  echo "Uninstalled antigravity-sni-proxy cleanly."
}

main() {
  local cmd="${1:-help}"
  shift || true
  case "$cmd" in
    install) cmd_install "$@" ;;
    update-ipsets) cmd_update_ipsets "$@" ;;
    status) cmd_status "$@" ;;
    check) cmd_check "$@" ;;
    uninstall) cmd_uninstall "$@" ;;
    -h|--help|help) usage ;;
    *) echo "ERROR: unknown command: $cmd" >&2; usage; exit 2 ;;
  esac
}

main "$@"
