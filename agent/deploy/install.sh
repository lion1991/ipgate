#!/usr/bin/env bash
#
# ipgate-agent 安装脚本（需 root）。
#
# 自动从 Releases（默认 GitHub，可换自建 Forgejo）下载最新 agent 并安装；也可离线指定本地二进制。
#
#   # 一键（仓库已 public）：
#   curl -fsSL https://raw.githubusercontent.com/lion1991/ipgate/main/agent/deploy/install.sh | sudo bash
#   # 脚本与二进制都走 Forgejo 镜像（GitHub 不通时）：
#   curl -fsSL https://<Forgejo 站点>/lion1991/ipgate/raw/branch/main/agent/deploy/install.sh | sudo bash -s -- --server https://<Forgejo 站点>
#
#   # 或下载后运行：
#   sudo ./install.sh [--version vX.Y.Z] [--server URL] [--repo owner/name] [--binary <path>] [--allow IP] [--yes]
#
#   --version   指定版本（默认 latest）
#   --server    Release 所在站点（默认 https://github.com，或 $IPGATE_SERVER；如自建 Forgejo 的 https://<站点>）
#   --repo      指定仓库（默认 lion1991/ipgate，或 $IPGATE_REPO）
#   --binary    用本地二进制，跳过下载（离线/整包安装）
#   --allow     额外放行一个管理来源 IP（防自锁；可叠加在自动探测之上）
#   --force     即使已是目标版本也强制重新下载安装
#   --yes / -y  跳过所有交互确认（无人值守）
#
# 只在首次安装时读取当前 SSH 会话。sudo 清掉相关变量时可用 --allow 显式指定。
#
set -euo pipefail

PREFIX=/usr/local/bin
CONF_DIR=/etc/ipgate
DATA_DIR=/var/lib/ipgate
UNIT_DST=/etc/systemd/system/ipgate-agent.service
# 经 curl|bash 管道运行时 $0 是 "bash"（非文件）→ SCRIPT_DIR 置空，不在 cwd 找二进制，
# 强制走下载（否则会误用 cwd 里残留的旧二进制）。下载/整包(./install.sh)两种场景都正确。
if [ -f "$0" ]; then
  SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
else
  SCRIPT_DIR=""
fi
SERVER="${IPGATE_SERVER:-https://github.com}"
REPO="${IPGATE_REPO:-lion1991/ipgate}"
VERSION="${IPGATE_VERSION:-latest}"
BIN_SRC=""
TMP_BIN=""
STAGED=""
RESUME_SERVICE=0
ASSUME_YES=0
ALLOW_EXTRA=""
FORCE=0

log()  { printf '\033[1;32m[ipgate]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[ipgate] 警告:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ipgate] 错误:\033[0m %s\n' "$*" >&2; exit 1; }

cleanup() {
  [ -z "$TMP_BIN" ] || rm -f "$TMP_BIN" || true
  [ -z "$STAGED" ] || rm -f "$STAGED" || true
  if [ "$RESUME_SERVICE" = 1 ]; then
    systemctl start ipgate-agent.service || warn "请手动恢复 ipgate-agent 服务"
  fi
}
trap cleanup EXIT

# 交互确认：优先读 /dev/tty，使 `curl | bash` 下仍能提问。
confirm() {
  [ "$ASSUME_YES" = 1 ] && return 0
  local ans=""
  if [ -r /dev/tty ]; then
    read -r -p "$1 [y/N] " ans </dev/tty
  else
    read -r -p "$1 [y/N] " ans
  fi
  [ "$ans" = y ] || [ "$ans" = Y ]
}

fetch() { # <url> <dst>
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    return 1
  fi
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else echo ""; fi
}

# 解析 latest 实际指向的 tag（走 releases/latest 的重定向，不耗 API 配额；GitHub 与 Forgejo 同构）。
# 失败返回空。
resolve_latest_tag() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSLI -o /dev/null -w '%{url_effective}\n' \
      "$SERVER/$REPO/releases/latest" 2>/dev/null | sed -n 's#.*/releases/tag/##p'
  else
    wget -q -S -O /dev/null "$SERVER/$REPO/releases/latest" 2>&1 \
      | sed -n 's#.*[Ll]ocation:.*/releases/tag/##p' | tail -n1
  fi
}

# 写入 ipgate-update：记住本次的下载源，之后在服务器上敲 `ipgate-update` 即原地升级，不必再记整条命令。
# 与 install_unit 一样在「无更新」路径也调用，老部署重跑一次脚本就能拿到它。
install_updater() {
  local url
  case "$SERVER" in
    https://github.com) url="https://raw.githubusercontent.com/$REPO/main/agent/deploy/install.sh" ;;
    *)                  url="$SERVER/$REPO/raw/branch/main/agent/deploy/install.sh" ;;
  esac
  {
    printf '#!/usr/bin/env bash\n'
    printf '# 由 ipgate install.sh 生成：从 %s 拉最新安装脚本并原地升级（配置 / 名单 / 已配对设备保留）。\n' "$SERVER/$REPO"
    printf '# 参数原样透传给 install.sh，如 --force、--version vX.Y.Z、-y。\n'
    printf 'SERVER=%q\nREPO=%q\nURL=%q\n' "$SERVER" "$REPO" "$url"
    cat <<'UPDATER'
set -euo pipefail
[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
# 先完整下载再执行：curl | bash 断流时会执行半截脚本。放进空目录，免得 install.sh 把同目录的杂项当成本地二进制。
if command -v curl >/dev/null 2>&1; then
  curl -fsSL "$URL" -o "$dir/install.sh"
else
  wget -qO "$dir/install.sh" "$URL"
fi
bash "$dir/install.sh" --server "$SERVER" --repo "$REPO" "$@"
UPDATER
  } > "$PREFIX/ipgate-update"
  chmod 0755 "$PREFIX/ipgate-update"
  log "已安装 ipgate-update：之后在本机运行它即可升级（来源 ${SERVER}）。"
}

# 写入/刷新 systemd unit（同目录有 .service 用之，否则内置一份）+ daemon-reload。
# 单独成函数：全新装/升级/「二进制无更新」三条路径都要调它，确保 deploy-only 的 unit 改动
# （如 ReadWritePaths）即便二进制同版本也能落地——否则会被「无更新跳过」永久漏掉。
install_unit() {
  log "安装 systemd unit"
  if [ -f "$SCRIPT_DIR/ipgate-agent.service" ]; then
    install -m 0644 "$SCRIPT_DIR/ipgate-agent.service" "$UNIT_DST"
  else
    cat > "$UNIT_DST" <<'UNIT'
[Unit]
Description=ipgate agent — nftables 放行名单管理（default-drop）
Documentation=https://github.com/lion1991/ipgate
# 提前启动不能再隐式排在 basic.target 之后，否则可能与 cloud-init 成环。
DefaultDependencies=no
Conflicts=shutdown.target
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=local-fs.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ipgate-agent --config /etc/ipgate/config.json run
Restart=on-failure
RestartSec=2
TimeoutStartSec=30
NoNewPrivileges=yes
ProtectSystem=strict
# /etc 可写：开关 SSH 密码登录改 /etc/ssh/sshd_config；重置 root 密码 chpasswd 写 /etc/shadow
# 并在 /etc 下建锁/临时/备份文件。缺它 ProtectSystem=strict 会让服务里这些写操作报「只读」。
ReadWritePaths=/var/lib/ipgate /etc
# chpasswd 需整个 /etc 可写，无法只列文件；把本服务从不读写、却「写一下即可提权/持久化」的
# 子树挖空，缩小爆炸半径。刻意不含 ld.so.preload/pam.d//etc/systemd（避免影响 exec/chpasswd/systemctl）。
InaccessiblePaths=-/etc/sudoers -/etc/sudoers.d -/etc/cron.d -/etc/crontab -/etc/cron.daily -/etc/cron.hourly -/etc/cron.weekly -/etc/cron.monthly
ProtectHome=yes
PrivateTmp=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT
    chmod 0644 "$UNIT_DST"
    log "未找到 ipgate-agent.service，已写入内置 unit"
  fi
  install_legacy_sandbox
  systemctl daemon-reload
}

# systemd < 232（CentOS 7 为 219）不认 ProtectSystem=strict / ReadWritePaths / InaccessiblePaths，
# 只告警忽略，等于整个文件系统沙箱失效。用老写法补一份同等限制的 drop-in；systemd 升级后删掉它。
install_legacy_sandbox() {
  local dir="${UNIT_DST}.d" f="${UNIT_DST}.d/legacy-systemd.conf" ver
  ver="$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' || true)"
  case "$ver" in ''|*[!0-9]*) return 0 ;; esac
  if [ "$ver" -ge 232 ]; then
    rm -f "$f"
    rmdir "$dir" 2>/dev/null || true
    return 0
  fi
  mkdir -p "$dir"
  cat > "$f" <<'DROPIN'
# 由 ipgate install.sh 生成：本机 systemd < 232，主 unit 里的 ProtectSystem=strict / ReadWritePaths /
# InaccessiblePaths 不生效，这里用老写法补上同等限制。
# ReadOnlyDirectories=/ 连 /proc 也只读，故单独放开 /proc/sys/net（开 ip_forward 要写）。
# 单个文件只能列进 ReadOnlyDirectories：老版本里 InaccessibleDirectories 指向文件会让整套挂载沙箱静默失效。
[Service]
ReadOnlyDirectories=/
ReadWriteDirectories=/var/lib/ipgate /etc /proc/sys/net
InaccessibleDirectories=-/etc/sudoers.d -/etc/cron.d -/etc/cron.daily -/etc/cron.hourly -/etc/cron.weekly -/etc/cron.monthly
ReadOnlyDirectories=-/etc/sudoers -/etc/crontab
DROPIN
  chmod 0644 "$f"
  log "systemd $ver < 232：已写入兼容沙箱 $f"
}

# 只接受当前会话，残留进程和其它会话的地址不代表管理员授权。
collect_admin_ips() {
  local connection="${SSH_CONNECTION:-${SSH_CLIENT:-}}"
  printf '%s\n' "${connection%% *}" "$ALLOW_EXTRA" | sort -u
}

# Type=simple 的 restart 成功并不表示新进程存活。连续观察同一主进程，拒绝重启循环。
restart_checked() {
  local pid current i
  systemctl restart ipgate-agent.service || return 1
  pid="$(systemctl show -p MainPID ipgate-agent.service)" || return 1
  [[ "$pid" =~ ^MainPID=[1-9][0-9]*$ ]] || return 1
  for i in 1 2 3; do
    sleep 1
    systemctl is-active --quiet ipgate-agent.service || return 1
    current="$(systemctl show -p MainPID ipgate-agent.service)" || return 1
    [ "$current" = "$pid" ] || return 1
  done
}

# 探测本机实际的 SSH 端口（有些主机改了非 22）。ruleset 无条件放行的就是 ssh_port——探错会在
# default-drop 生效后把新 SSH 连接挡在外面。优先级：当前会话连入的服务端口（admin 正在用、最该
# 放行）> sshd 生效配置 Port > ss/netstat 实际监听 > 兜底 22。多端口时取首选一个。
detect_ssh_port() {
  set +e +o pipefail
  local p=""
  # 1) 当前 SSH 会话连入的服务端口（$SSH_CONNECTION 末段）。sudo 会清掉环境 → root 再扫 /proc 找回。
  [ -n "${SSH_CONNECTION:-}" ] && p="$(awk '{print $NF}' <<<"$SSH_CONNECTION")"
  if [ -z "$p" ] && [ "$(id -u)" = 0 ]; then
    p="$(cat /proc/*/environ 2>/dev/null | tr '\0' '\n' | sed -n 's/^SSH_CONNECTION=//p' | awk '{print $NF}' | head -1)"
  fi
  # 2) sshd 生效配置的 Port（权威）。
  if [ -z "$p" ] && command -v sshd >/dev/null 2>&1; then
    p="$(sshd -T 2>/dev/null | awk 'tolower($1)=="port"{print $2; exit}')"
  fi
  # 3) sshd 实际监听端口（ss / netstat 兜底；末段取端口，兼容 IPv6 [::]:N）。
  if [ -z "$p" ] && command -v ss >/dev/null 2>&1; then
    p="$(ss -H -tlnp 2>/dev/null | awk '/sshd/{n=split($4,a,":"); print a[n]; exit}')"
  fi
  if [ -z "$p" ] && command -v netstat >/dev/null 2>&1; then
    p="$(netstat -tlnp 2>/dev/null | awk '/sshd/{n=split($4,a,":"); print a[n]; exit}')"
  fi
  case "$p" in ''|*[!0-9]*) p=22 ;; esac
  { [ "$p" -ge 1 ] && [ "$p" -le 65535 ]; } 2>/dev/null || p=22
  set -e -o pipefail
  printf '%s' "$p"
}

# 列出 sshd 所有监听端口（空格分隔），用于校验既有配置的 ssh_port 是否仍命中真实端口。
ssh_ports_all() {
  set +e +o pipefail
  local out=""
  command -v sshd >/dev/null 2>&1 && out="$(sshd -T 2>/dev/null | awk 'tolower($1)=="port"{print $2}')"
  [ -z "$out" ] && command -v ss >/dev/null 2>&1 \
    && out="$(ss -H -tlnp 2>/dev/null | awk '/sshd/{n=split($4,a,":"); print a[n]}' | sort -u)"
  set -e -o pipefail
  printf '%s' "$(echo $out | tr '\n' ' ')"
}

# 生成「仅转发」SSH 隧道密钥（ADR 0007）。客户端经 SSH 隧道把本机 loopback 的 Noise 口转出去；
# 这把 key 单把共享、强制 command=/bin/false + restrict + 仅 permitopen 到 Noise 口——即便泄露
# 也只换来「到达 Noise 口」，仍须 Noise 设备鉴权才能下命令。私钥存 $DATA_DIR/tunnel_key，由
# `ipgate-agent pair --qr` 嵌进二维码发给客户端。
provision_tunnel_key() {
  local np="${1:-19186}" suser="${2:-root}" key="$DATA_DIR/tunnel_key"
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    warn "未找到 ssh-keygen，跳过隧道密钥生成；客户端需手工配置 SSH 凭据。"
    return 0
  fi
  [ -f "$key" ] || { log "生成 SSH 隧道密钥（仅转发）-> $key"; ssh-keygen -t ed25519 -N "" -C "ipgate-tunnel" -f "$key" >/dev/null; }
  chmod 600 "$key"
  local home akf pub entry
  home="$(getent passwd "$suser" 2>/dev/null | cut -d: -f6)"; [ -n "$home" ] || home="/root"
  akf="$home/.ssh/authorized_keys"
  mkdir -p "$home/.ssh"; chmod 700 "$home/.ssh"
  pub="$(cat "$key.pub")"
  # 受限前缀：强制空命令 + restrict（关 pty/agent/x11/exec）+ port-forwarding 重新开转发
  # （restrict 会关掉转发，permitopen 只过滤不重开，必须显式补 port-forwarding）+ 仅许转发到 Noise 口。
  entry="command=\"/bin/false\",restrict,port-forwarding,permitopen=\"127.0.0.1:$np\" $pub"
  touch "$akf"; chmod 600 "$akf"
  # 幂等：删旧 ipgate-tunnel 条目（公钥注释含 ipgate-tunnel）再写新（端口可能变）。
  grep -vF "ipgate-tunnel" "$akf" 2>/dev/null > "$akf.tmp" || true
  mv "$akf.tmp" "$akf"; chmod 600 "$akf"
  printf '%s\n' "$entry" >> "$akf"
  chown -R "$suser":"$(id -gn "$suser" 2>/dev/null || echo "$suser")" "$home/.ssh" 2>/dev/null || true
  log "已为用户 $suser 安装仅转发隧道公钥（permitopen 127.0.0.1:$np）。"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --binary)  BIN_SRC="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --server)  SERVER="$2"; shift 2 ;;
    --repo)    REPO="$2"; shift 2 ;;
    --allow)   ALLOW_EXTRA="$2"; shift 2 ;;
    --force)   FORCE=1; shift ;;
    --yes|-y)  ASSUME_YES=1; shift ;;
    *) die "未知参数: $1" ;;
  esac
done
SERVER="${SERVER%/}"

[ "$(id -u)" = 0 ] || die "请用 root 运行（sudo）。"

# --- 架构 → release 资产名 ---
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)  ASSET="ipgate-agent-x86_64-unknown-linux-musl" ;;
  aarch64|arm64) ASSET="ipgate-agent-aarch64-unknown-linux-musl" ;;
  *)             ASSET="" ;;
esac

# --- 从 Releases 下载并校验 ---
# 按具体 tag 下载：Forgejo 没有 GitHub 的 releases/latest/download 直链，latest 须先解析成 tag。
download_binary() { # <tag>
  [ -n "$ASSET" ] || die "暂不支持的架构: ${arch}（目前发布 x86_64）。可用 --binary 指定本地二进制。"
  local tag="$1"
  [ -n "$tag" ] || die "解析不到最新版本（$SERVER/$REPO/releases/latest）。检查网络，或用 --version vX.Y.Z 指定。"
  local base="$SERVER/$REPO/releases/download/$tag"
  TMP_BIN="$(mktemp)"
  log "下载 ${ASSET}（${tag}）<- $SERVER/$REPO"
  fetch "$base/$ASSET" "$TMP_BIN" \
    || die "下载失败。检查：仓库是否 public、版本 $tag 是否存在、网络是否可达 ${SERVER}。"
  [ -s "$TMP_BIN" ] || die "下载到空文件。"

  # SHA256 校验（尽力而为）。
  local sums want got
  sums="$(mktemp)"
  if fetch "$base/SHA256SUMS" "$sums" 2>/dev/null && [ -s "$sums" ]; then
    want="$(grep " ${ASSET}\$" "$sums" | awk '{print $1}' | head -n1)"
    got="$(sha256_of "$TMP_BIN")"
    if [ -n "$want" ] && [ -n "$got" ]; then
      [ "$want" = "$got" ] && log "SHA256 校验通过" || { rm -f "$sums"; die "SHA256 不匹配！want=$want got=$got"; }
    else
      warn "无法比对 SHA256（缺校验值或本机无 sha256sum/shasum），跳过。"
    fi
  else
    warn "未取到 SHA256SUMS，跳过校验。"
  fi
  rm -f "$sums"
  chmod +x "$TMP_BIN"
  BIN_SRC="$TMP_BIN"
}

# --- 定位二进制：--binary > 脚本同目录 > （版本判断后）下载 ---
if [ -z "$BIN_SRC" ] && [ -n "$SCRIPT_DIR" ]; then
  for cand in "$SCRIPT_DIR/ipgate-agent" "$SCRIPT_DIR/$ASSET" \
              "$SCRIPT_DIR/ipgate-agent-x86_64-unknown-linux-musl" \
              "$SCRIPT_DIR/ipgate-agent-aarch64-unknown-linux-musl"; do
    [ -f "$cand" ] && { BIN_SRC="$cand"; log "使用同目录二进制 $cand"; break; }
  done
fi

if [ -z "$BIN_SRC" ]; then
  # 没有本地二进制 → 走下载，但先判断「是否真有更新」。
  target="$VERSION"
  [ "$target" = latest ] && target="$(resolve_latest_tag)"
  installed=""
  if [ -x "$PREFIX/ipgate-agent" ]; then
    iv="$("$PREFIX/ipgate-agent" -V 2>/dev/null | awk '{print $2}' || true)"
    [ -n "$iv" ] && installed="v$iv"
  fi
  if [ "$FORCE" != 1 ] && [ -n "$target" ] && [ "$installed" = "$target" ]; then
    log "已是最新版本 $installed —— 无更新，跳过。（--force 可强制重装）"
    # 自愈：缺仅转发隧道 key 则补（ADR 0007；手动 swap / 早退路径漏生成时重跑也能补齐）。
    if [ ! -f "$DATA_DIR/tunnel_key" ] && [ -f "$CONF_DIR/config.json" ]; then
      mkdir -p "$DATA_DIR"; chmod 0700 "$DATA_DIR"
      sh_np="$(grep -o '"mgmt_port"[^,]*' "$CONF_DIR/config.json" 2>/dev/null | grep -o '[0-9][0-9]*' | head -1 || true)"
      sh_su="$(grep -o '"ssh_user"[^,]*' "$CONF_DIR/config.json" 2>/dev/null | sed 's/.*: *"//; s/".*//' || true)"
      provision_tunnel_key "${sh_np:-19186}" "${sh_su:-root}"
    fi
    # 二进制无更新 ≠ 不刷新部署：unit 可能有 deploy-only 改动（如 ReadWritePaths），仍重写并
    # 重启使其生效（daemon-reload 不会重启已在跑的实例，故必须 restart 而非仅 is-active 兜底）。
    install_unit
    install_updater
    systemctl enable ipgate-agent.service >/dev/null 2>&1 || true
    restart_checked || die "刷新服务失败，请检查 journalctl -u ipgate-agent -e"
    exit 0
  fi
  if [ -n "$installed" ]; then
    log "当前 ${installed}，目标 ${target:-latest} → 开始更新。"
  else
    log "未安装 → 安装 ${target:-latest}。"
  fi
  download_binary "$target"
fi
[ -n "$BIN_SRC" ] && [ -f "$BIN_SRC" ] || die "找不到也下载不到 ipgate-agent 二进制。"

# --- 前置检查 ---
command -v nft >/dev/null 2>&1 || die "未找到 nft。请先安装 nftables。"

# 与现有防火墙共存警告（ADR 0002：default-drop 应独占，drop 裁决终局）。
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "Status: active"; then
  warn "检测到 ufw 处于启用状态，会与 ipgate 的 default-drop 冲突。建议: ufw disable"
  confirm "仍要继续安装吗?" || die "已取消。"
fi
if systemctl is-active --quiet firewalld 2>/dev/null; then
  warn "检测到 firewalld 处于启用状态，会与 ipgate 的 default-drop 冲突。建议: systemctl disable --now firewalld"
  confirm "仍要继续安装吗?" || die "已取消。"
fi

# --- 安装文件 ---
log "安装二进制 -> $PREFIX/ipgate-agent"
STAGED="$(mktemp "$PREFIX/.ipgate-agent.XXXXXXXX")"
install -m 0755 "$BIN_SRC" "$STAGED"
"$STAGED" -V >/dev/null || die "新二进制无法运行，请核对架构。未覆盖现有程序。"
had_binary=0
if [ -f "$PREFIX/ipgate-agent" ]; then
  had_binary=1
  install -m 0755 "$PREFIX/ipgate-agent" "$PREFIX/ipgate-agent.prev"
fi
mv -f "$STAGED" "$PREFIX/ipgate-agent"
STAGED=""

mkdir -p "$CONF_DIR"
ssh_port_detected="$(detect_ssh_port)"
config_fresh=0
if [ -f "$CONF_DIR/config.json" ]; then
  log "保留已有配置 $CONF_DIR/config.json"
  # 不动既有配置，但若其 ssh_port 已不在 sshd 实际监听端口里 → 提醒（default-drop 后 ruleset
  # 只无条件放行 ssh_port，错了会把新 SSH 连接挡在外面，且管理隧道也走 SSH）。
  cur_sp="$(grep -o '"ssh_port"[^,]*' "$CONF_DIR/config.json" 2>/dev/null | grep -o '[0-9][0-9]*' | head -1 || true)"
  all_sp="$(ssh_ports_all)"
  if [ -n "$cur_sp" ] && [ -n "$all_sp" ] && ! printf ' %s ' "$all_sp" | grep -q " $cur_sp "; then
    warn "配置 ssh_port=$cur_sp，但 sshd 实际监听端口为: $all_sp。default-drop 后新 SSH 连接可能被挡在外！"
    warn "建议改 $CONF_DIR/config.json 的 ssh_port 为其中之一再重启："
    warn "  sed -i 's/\"ssh_port\"[^,]*/\"ssh_port\": ${ssh_port_detected}/' $CONF_DIR/config.json && systemctl restart ipgate-agent"
  fi
elif [ -f "$SCRIPT_DIR/config.example.json" ]; then
  install -m 0644 "$SCRIPT_DIR/config.example.json" "$CONF_DIR/config.json"
  config_fresh=1
  log "写入默认配置 $CONF_DIR/config.json"
else
  # 同目录没有模板（如 curl|bash 或只下了二进制）→ 内置默认，保持自包含。
  cat > "$CONF_DIR/config.json" <<'JSON'
{
  "bind": "127.0.0.1:19186",
  "mgmt_port": 19186,
  "ssh_port": 22,
  "ssh_user": "root",
  "public_tcp": [],
  "public_udp": [],
  "data_dir": "/var/lib/ipgate",
  "rate_limit_per_min": 120,
  "dnat": { "enabled": true, "base_dir": "/etc/dnat", "bin": "/usr/local/bin/dnat" }
}
JSON
  chmod 0644 "$CONF_DIR/config.json"
  config_fresh=1
  log "未找到 config.example.json，已写入内置默认配置 $CONF_DIR/config.json"
fi

# 新建的配置：把 ssh_port 写成探测到的实际 SSH 端口（有些主机非 22；探错会在 default-drop 后锁死 SSH）。
if [ "$config_fresh" = 1 ]; then
  if [ -n "$ssh_port_detected" ] && [ "$ssh_port_detected" != 22 ]; then
    sed -i 's/"ssh_port"[[:space:]]*:[[:space:]]*[0-9]*/"ssh_port": '"$ssh_port_detected"'/' "$CONF_DIR/config.json" \
      && log "已将 ssh_port 设为探测到的实际 SSH 端口 $ssh_port_detected"
  else
    log "SSH 端口探测为 $ssh_port_detected（ruleset 据此无条件放行）"
  fi
fi

mkdir -p "$DATA_DIR"
chmod 0700 "$DATA_DIR"

# --- 生成仅转发 SSH 隧道密钥（ADR 0007）---
# `|| true`：老 config 可能没有 ssh_user，grep 无匹配返回 1，会被 set -euo pipefail 误当致命错而中止。
np_cfg="$(grep -o '"mgmt_port"[^,]*' "$CONF_DIR/config.json" 2>/dev/null | grep -o '[0-9][0-9]*' | head -1 || true)"
suser_cfg="$(grep -o '"ssh_user"[^,]*' "$CONF_DIR/config.json" 2>/dev/null | sed 's/.*: *"//; s/".*//' || true)"
provision_tunnel_key "${np_cfg:-19186}" "${suser_cfg:-root}"

# 升级不自动授权。只有全新安装才从当前 SSH 会话提取来源。
eff_ssh_port="$(grep -o '"ssh_port"[^,]*' "$CONF_DIR/config.json" 2>/dev/null | grep -o '[0-9][0-9]*' | head -1 || true)"
[ -n "$eff_ssh_port" ] || eff_ssh_port=22
admin_ips="$ALLOW_EXTRA"
if [ "$config_fresh" = 1 ] && [ "$had_binary" = 0 ] && [ ! -e "$DATA_DIR/state.json" ]; then
  admin_ips="$(collect_admin_ips)"
elif [ -n "$admin_ips" ] && systemctl is-active --quiet ipgate-agent.service; then
  # 显式 --allow 走离线 CLI，先释放写锁。中途失败也要恢复原服务。
  systemctl stop ipgate-agent.service
  RESUME_SERVICE=1
fi
if [ -n "$admin_ips" ]; then
  while IFS= read -r aip; do
    [ -z "$aip" ] && continue
    case "$aip" in *:*) c="$aip/128" ;; *) c="$aip/32" ;; esac
    "$PREFIX/ipgate-agent" --config "$CONF_DIR/config.json" allow "$c" --note "installer: admin" \
      && log "已额外放行管理来源 $c" || warn "跳过无法识别的来源: $aip"
  done <<<"$admin_ips"
fi
warn "SSH 管理端口为 $eff_ssh_port。请保留当前会话，确认新连接可用后再断开。"

# 全新安装默认开转发名单门（ADR 0008）：端口转发与 Docker 映射端口同样只放名单与公开端口。
# 保留了既有配置的（升级）主机不动，免得突然掐断在用的转发；内核不支持则保持全开，不阻断安装。
if [ "$config_fresh" = 1 ]; then
  if gate_out="$("$PREFIX/ipgate-agent" --config "$CONF_DIR/config.json" forward-expose --allowlist 2>&1)"; then
    log "已开启转发名单门：端口转发与 Docker 映射端口同样只放行名单内 IP 与公开端口。"
  else
    warn "转发名单门未开启，转发（含 Docker 映射）保持对全网开放：$gate_out"
  fi
fi
warn '若要对外提供 Web 等服务（含 Docker 映射端口），请在客户端添加公开端口。手动配置示例："public_tcp": [{"start":80,"end":80},{"start":443,"end":443}]'

# --- 安装 systemd unit + 升级命令 ---
install_unit
install_updater
systemctl enable ipgate-agent.service >/dev/null 2>&1 || true
RESUME_SERVICE=0
if ! restart_checked; then
  if [ "$had_binary" = 1 ]; then
    warn "新版本未稳定运行，尝试恢复旧二进制。"
    systemctl stop ipgate-agent.service || true
    STAGED="$(mktemp "$PREFIX/.ipgate-agent.XXXXXXXX")"
    install -m 0755 "$PREFIX/ipgate-agent.prev" "$STAGED"
    mv -f "$STAGED" "$PREFIX/ipgate-agent"
    STAGED=""
    if restart_checked; then
      die "升级失败，已恢复旧程序。请检查 journalctl -u ipgate-agent -e"
    fi
  fi
  die "服务启动失败，请检查 journalctl -u ipgate-agent -e"
fi
log "服务已启动。"

echo
# 已有配对设备 = 升级场景，不再生成新配对码；否则首装，打印一个。
dev_count="$("$PREFIX/ipgate-agent" --config "$CONF_DIR/config.json" status 2>/dev/null \
  | sed -n 's/.*设备：\([0-9]*\).*/\1/p')"
[ -z "$dev_count" ] && dev_count=0
if [ "$dev_count" -gt 0 ] 2>/dev/null; then
  log "升级完成（已有 $dev_count 个已配对设备）。"
  warn "若是从 TLS 版升级到 Noise 版（ADR 0007），所有设备需用新客户端重新配对。"
else
  log "生成首个配对口令（供客户端入网）:"
  "$PREFIX/ipgate-agent" --config "$CONF_DIR/config.json" pair || true
  echo
  log "把上面整串「访问密钥.配对码」粘到客户端「配对码」栏（Noise 公钥校验自动完成）。"
  log "扫码配对（移动端一步入网，含隧道凭据）: ipgate-agent pair --qr --host <你的服务器地址>"
  log "（随时重印访问密钥: ipgate-agent access-key；重置: ipgate-agent access-key --reset 后 restart）"
fi
echo
log "完成。校验 ruleset: nft list table inet ipgate；以后升级: ipgate-update"
