#!/usr/bin/env bash
#
# ipgate-agent 卸载脚本（需 root）。
#
#   sudo ./uninstall.sh [--yes] [--purge]
#
# --purge 删除配置与数据（密钥/名单）。--yes 跳过确认，默认保留数据。
#
set -euo pipefail

PREFIX=/usr/local/bin
CONF_DIR=/etc/ipgate
DATA_DIR=/var/lib/ipgate
UNIT_DST=/etc/systemd/system/ipgate-agent.service
ASSUME_YES=0
PURGE=0

log()  { printf '\033[1;32m[ipgate]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[ipgate] 警告:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ipgate] 错误:\033[0m %s\n' "$*" >&2; exit 1; }
confirm() { [ "$ASSUME_YES" = 1 ] && return 0; read -r -p "$1 [y/N] " a; [ "$a" = y ] || [ "$a" = Y ]; }

while [ $# -gt 0 ]; do
  case "$1" in
    --yes|-y) ASSUME_YES=1; shift ;;
    --purge)  PURGE=1; shift ;;
    *) die "未知参数: $1" ;;
  esac
done

[ "$(id -u)" = 0 ] || die "请用 root 运行（sudo）。"

warn "拆除 ipgate 防火墙和端口转发后，主机不再受 ipgate 保护。"
confirm "停止服务并卸载 ipgate？" || die "已取消，未作更改"
if [ -e "$UNIT_DST" ] || systemctl is-active --quiet ipgate-agent.service; then
  systemctl stop ipgate-agent.service || die "无法停止服务，已取消卸载"
fi
# 旧版本的 uninstall 只删过滤表。一次事务先清转发，表本来不存在也能重复执行。
nft 'add table ip ipgate_nat; delete table ip ipgate_nat; add table inet ipgate; delete table inet ipgate' \
  || die "清理防火墙失败，保留程序和数据，请检查 nft"
log "已删除 ip ipgate_nat 和 inet ipgate。"
systemctl disable ipgate-agent.service 2>/dev/null || true
rm -f "$UNIT_DST"
rm -f "${UNIT_DST}.d/legacy-systemd.conf"
rmdir "${UNIT_DST}.d" 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true

rm -f "$PREFIX/ipgate-agent" "$PREFIX/ipgate-agent.prev" "$PREFIX/ipgate-update"
log "已删除二进制与 ipgate-update。"

# 移除安装时写入的「仅转发」SSH 隧道公钥（标记 ipgate-tunnel，ADR 0007）。趁 config 还在先读 ssh_user。
suser="$(grep -o '"ssh_user"[^,]*' "$CONF_DIR/config.json" 2>/dev/null | sed 's/.*: *"//; s/".*//' || true)"
suser="${suser:-root}"
home="$(getent passwd "$suser" 2>/dev/null | cut -d: -f6 || true)"
akf="$home/.ssh/authorized_keys"
if [ -n "$home" ] && [ -f "$akf" ] && grep -qF "ipgate-tunnel" "$akf" 2>/dev/null; then
  tmp="$(mktemp "$home/.ssh/.ipgate-keys.XXXXXXXX")"
  awk '!index($0, "ipgate-tunnel")' "$akf" > "$tmp"
  chown --reference="$akf" "$tmp"
  mv "$tmp" "$akf"
  log "已从 $suser 的 authorized_keys 移除仅转发隧道公钥。"
fi

if [ "$PURGE" = 1 ] || { [ "$ASSUME_YES" = 0 ] && confirm "删除配置与数据（$CONF_DIR, $DATA_DIR：含密钥/名单）?"; }; then
  rm -rf "$CONF_DIR" "$DATA_DIR"
  log "已删除配置与数据。"
else
  log "保留 $CONF_DIR 与 $DATA_DIR。"
fi

log "卸载完成。"
