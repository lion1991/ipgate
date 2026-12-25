//! 业务 handler：纯同步函数，由 `api::dispatch` 按 RPC op 调用（ADR 0007）。
//!
//! 逻辑沿用 0003 版（放行 / 转发 / dnat 适配），只是脱掉了 axum 的 `State`/`Json`/
//! 抽取器外壳——鉴权已由 Noise 握手在连接层完成，这里直接拿 `&AppState` + 已认证
//! 的 `DeviceId`。返回 proto `ApiError`（无 HTTP 状态码）。

use super::error::{internal, ApiResult};
use super::AppState;
use crate::nft::{Applied, Gate};
use crate::reconcile;
use crate::store::{AllowError, LockExt, OpenAll, RulesetFlags};
use chrono::Utc;
use ipgate_proto::{
    AddForwardRequest, AgentSettings, AllowRequest, Allowlist, ApiError, Device,
    DeviceId, Diff, Entry, ErrorCode, ForwardCaps, ForwardId, ForwardOrigin, ForwardRule,
    ForwardProto, ForwardView, InterfaceInfo, PortRange, PublicPort, PublicPortRequest, OPEN_ALL_MAX_SECS,
    RevokeRequest, UnifiedForwardList, UnifiedForwardView, WhoamiResponse,
};
use std::net::IpAddr;
use std::sync::atomic::Ordering;

// ---- 放行名单 ----

pub fn list_allowlist(st: &AppState) -> ApiResult<Allowlist> {
    let store = st.store.lock_safe();
    Ok(Allowlist {
        entries: store.entries().to_vec(),
        revision: store.revision(),
    })
}

pub fn allow(st: &AppState, by: DeviceId, req: AllowRequest) -> ApiResult<Entry> {
    let now = Utc::now();
    // 存储为期望态权威：先持久化，再落内核（落内核失败也会被对账循环补上）。
    let entry = {
        let mut store = st.store.lock_safe();
        let entry = store
            .allow(req, by, now)
            .map_err(|e| {
                let code = match e {
                    AllowError::AllAddresses => ErrorCode::BadRequest,
                    _ => ErrorCode::Conflict,
                };
                ApiError::new(code, e.to_string())
            })?;
        store.save().map_err(internal)?;
        entry
    };
    st.backend
        .add(&entry)
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;
    Ok(entry)
}

pub fn revoke(st: &AppState, req: RevokeRequest) -> ApiResult<()> {
    let (target, in_kernel) = {
        let mut store = st.store.lock_safe();
        let target = match req {
            RevokeRequest::Target(t) => t,
            RevokeRequest::Id(id) => store
                .find_by_id(id)
                .map(|e| e.target)
                .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "条目不存在"))?,
        };
        // 被外层条目覆盖的（旧版本存下的重叠）本就没落内核，delete element 会报不存在。
        let in_kernel = reconcile::effective(store.entries(), Utc::now())
            .iter()
            .any(|e| e.target == target);
        if !store.revoke_by_target(&target) {
            return Err(ApiError::new(ErrorCode::NotFound, "条目不存在"));
        }
        store.save().map_err(internal)?;
        (target, in_kernel)
    };
    if in_kernel {
        st.backend
            .remove(&target)
            .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;
    }
    Ok(())
}

/// 回报主机实际看到的客户端 IP：隧道下为 sshd 的对端（经 `sshpeer` 反查），
/// 反查不到时为 loopback，客户端据此回退外部 echo。
pub fn whoami(peer_ip: IpAddr) -> WhoamiResponse {
    WhoamiResponse { ip: peer_ip }
}

pub fn sync(st: &AppState) -> ApiResult<Diff> {
    let now = Utc::now();
    let kernel = st
        .backend
        .list()
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;
    let store = st.store.lock_safe();
    Ok(reconcile::diff(store.entries(), &kernel, now))
}

// ---- agent 设置（SSH 端口暴露模式 / 转发名单门）----

/// 组装 [`AgentSettings`]：运行期开关 + 静态端口 + best-effort 的 sshd 认证态势。
/// `sshd -T` 探测失败（无 root/无 sshd）时各认证项为 `None`，不影响其余字段。
fn build_settings(st: &AppState) -> AgentSettings {
    let (flags, open_all) = {
        let store = st.store.lock_safe();
        (store.ruleset_flags(), store.open_all().cloned())
    };
    let now = Utc::now();
    let auth = crate::sshd::probe();
    AgentSettings {
        ssh_allowlist_only: flags.ssh_allowlist_only,
        ssh_port: st.cfg.ssh_port,
        ssh_password_auth: auth.password,
        ssh_kbd_interactive_auth: auth.kbd_interactive,
        ssh_permit_root_login: auth.permit_root,
        forward_allowlist_only: Some(flags.forward_allowlist_only),
        forward_gate_active: Some(st.live.gate.load(Ordering::SeqCst)),
        ssh_knock_port: st.cfg.ssh_knock.as_ref().map(|k| k.port),
        ssh_knock_active: Some(st.live.knock.load(Ordering::SeqCst)),
        open_all: Some(open_all.is_some()),
        open_all_expires_in_secs: open_all
            .and_then(|o| o.until)
            .map(|t| (t - now).num_seconds().max(0) as u64),
    }
}

pub fn get_settings(st: &AppState) -> AgentSettings {
    build_settings(st)
}

/// 按给定开关整表重建 ruleset，并回写转发门 / 敲门的实际生效态。
///
/// 调用方须持 store 锁直到开关落盘：整表重建因此与对账兜底重建、另一开关串行，
/// 不会有人拿过期的开关把刚落地的 ruleset 覆盖掉。
fn reapply_ruleset(st: &AppState, flags: RulesetFlags, entries: &[Entry]) -> ApiResult<Applied> {
    let applied = crate::nft::apply_ruleset(&*st.backend, &st.cfg.ruleset_with(flags), entries)
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;
    st.live.record(&applied);
    Ok(applied)
}

/// 内核已先提交。磁盘失败时 Store 会恢复旧状态，须在释放锁之前同步撤回内核变更。
fn save_ruleset(st: &AppState, store: &mut crate::store::Store) -> ApiResult<()> {
    if let Err(e) = store.save() {
        if let Err(rollback) = reapply_ruleset(st, store.ruleset_flags(), store.entries()) {
            tracing::error!(%e, ?rollback, "落盘与内核回滚均失败");
            return Err(internal(format!("保存失败：{e}，且恢复内核规则失败，请立即检查防火墙")));
        }
        return Err(internal(e));
    }
    Ok(())
}

/// 切换 SSH 端口暴露模式并整表重建 ruleset。
///
/// 开启「仅名单」前的自锁防护：名单为空必然把所有人（含发起方自己）挡在 SSH 外（连管理
/// 隧道也走 SSH），直接拒绝。名单非空时仍可能漏掉发起方的真实出口 IP——那一层由可信客户端
/// 在调用前核对「当前外网 IP ∈ 名单」兜底（agent 经隧道只见 loopback，无法自证）。
pub fn set_ssh_exposure(st: &AppState, allowlist_only: bool) -> ApiResult<AgentSettings> {
    let now = Utc::now();
    {
        let mut store = st.store.lock_safe();
        if allowlist_only {
            let live = store.entries().iter().filter(|e| !e.is_expired(now)).count();
            if live == 0 {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "放行名单为空：开启「SSH 仅名单可连」会把所有人（含你自己）挡在外。请先放行你的 IP 再开启。",
                ));
            }
        }
        // SSH 暴露是 input 链结构变更（非 set 元素）：必须整表原子重建。对账循环只增删 set 元素、
        // 不重渲染链，故此变更落地后不会被它 revert（仅 list() 失败时的兜底重建会读 store 同步本值）。
        // 先落内核再落盘：apply 失败时内核仍是旧表，设置也不变。
        let flags = RulesetFlags { ssh_allowlist_only: allowlist_only, ..store.ruleset_flags() };
        if allowlist_only {
            if let Some(p) = st.cfg.public_port_covering_ssh(&flags) {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "公开端口 {} 包含 SSH 端口 {}，开启「仅名单可连」不会生效。请先移除该公开端口{}。",
                        port_label(p.ports),
                        st.cfg.ssh_port,
                        if p.from_config { "（它来自主机的 config.json，需在主机上改配置文件）" } else { "" },
                    ),
                ));
            }
        }
        let applied = reapply_ruleset(st, flags, store.entries())?;
        if let Gate::Rejected(e) = applied.knock {
            // 没有敲门的「仅名单」会把不在名单里的设备（常换网络的手机）挡在外：恢复原 ruleset，不改设置。
            reapply_ruleset(st, store.ruleset_flags(), store.entries())?;
            return Err(ApiError::new(
                ErrorCode::NftFailure,
                format!("SSH 敲门规则加载失败，SSH 保持原状（常见原因：内核/nft 不支持 @th 载荷匹配或动态 set）：{e}"),
            ));
        }
        store.set_ssh_allowlist_only(allowlist_only);
        save_ruleset(st, &mut store)?;
    }
    Ok(build_settings(st))
}

// ---- 公开端口（对全部 IP 放行）----

fn port_label(p: PortRange) -> String {
    if p.start == p.end {
        p.start.to_string()
    } else {
        format!("{}-{}", p.start, p.end)
    }
}

pub fn list_public_ports(st: &AppState) -> Vec<PublicPort> {
    let mut out = st.cfg.config_public_ports();
    out.extend(st.store.lock_safe().public_ports().iter().cloned());
    out
}

/// 新增公开端口：先落内核再落盘，失败不改存储。已有同 `(proto, ports)` 时只改备注。
///
/// SSH 已「仅名单可连」时拒绝覆盖 SSH 端口——SSH 暴露只在「安全」里管，两处设置不互相打架。
pub fn add_public_port(st: &AppState, req: PublicPortRequest) -> ApiResult<Vec<PublicPort>> {
    if req.ports.start == 0 || !req.ports.is_valid() {
        return Err(ApiError::new(ErrorCode::BadRequest, "端口须在 1–65535 之间，且起始不大于结束"));
    }
    let note = req.note.trim().to_string();
    {
        let mut store = st.store.lock_safe();
        let mut ports = store.public_ports().to_vec();
        if let Some(p) = ports.iter_mut().find(|p| p.proto == req.proto && p.ports == req.ports) {
            p.note = note;
        } else {
            ports.push(PublicPort { proto: req.proto, ports: req.ports, note, from_config: false });
            let flags = RulesetFlags { public_ports: ports.clone(), ..store.ruleset_flags() };
            // 只看这次新增的：config.json 里遗留的冲突不该拦无关端口。
            if flags.ssh_allowlist_only && st.cfg.covers_ssh(req.proto, req.ports) {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    format!(
                        "SSH 已设为「仅名单可连」，不能把 SSH 端口 {} 设为公开端口。要对全网开放 SSH，请在「安全」中关闭「仅名单可连」。",
                        st.cfg.ssh_port
                    ),
                ));
            }
            reapply_ruleset(st, flags, store.entries())?;
        }
        store.set_public_ports(ports);
        save_ruleset(st, &mut store)?;
    }
    Ok(list_public_ports(st))
}

/// 移除客户端添加的公开端口；config.json 里的不在存储中，报 NotFound 并说明去处。
pub fn remove_public_port(
    st: &AppState,
    proto: ForwardProto,
    range: PortRange,
) -> ApiResult<Vec<PublicPort>> {
    {
        let mut store = st.store.lock_safe();
        let mut ports = store.public_ports().to_vec();
        let before = ports.len();
        ports.retain(|p| !(p.proto == proto && p.ports == range));
        if ports.len() == before {
            let in_config = st.cfg.config_public_ports().iter().any(|p| p.proto == proto && p.ports == range);
            let msg = if in_config {
                "该公开端口来自主机的 config.json，需在主机上改配置文件后重启 agent"
            } else {
                "公开端口不存在"
            };
            return Err(ApiError::new(ErrorCode::NotFound, msg));
        }
        let flags = RulesetFlags { public_ports: ports.clone(), ..store.ruleset_flags() };
        reapply_ruleset(st, flags, store.entries())?;
        store.set_public_ports(ports);
        save_ruleset(st, &mut store)?;
    }
    Ok(list_public_ports(st))
}

/// 切换转发名单门（ADR 0008）并整表重建 ruleset。
///
/// 名单为空也允许开启：门只在 forward hook，管理入口走 input 链的 SSH，不会自锁。
///
/// 先落内核再落盘，任何失败都不改设置：apply 失败时内核仍是旧表；门被拒时内核已退回无门，
/// 原本关着的仍是关，原本开着但未生效的（重试）继续显示「未生效」。
pub fn set_forward_exposure(st: &AppState, allowlist_only: bool) -> ApiResult<AgentSettings> {
    {
        let mut store = st.store.lock_safe();
        let flags = RulesetFlags { forward_allowlist_only: allowlist_only, ..store.ruleset_flags() };
        if let Gate::Rejected(e) = reapply_ruleset(st, flags, store.entries())?.gate {
            return Err(ApiError::new(
                ErrorCode::NftFailure,
                format!(
                    "转发名单门加载失败，转发保持对全网开放（常见原因：内核/nft 不支持 ct status / ct original 匹配）：{e:#}"
                ),
            ));
        }
        store.set_forward_allowlist_only(allowlist_only);
        save_ruleset(st, &mut store)?;
    }
    Ok(build_settings(st))
}

/// 开 / 关「放行所有 IP」（ADR 0013）：先落内核再落盘，失败不改设置。
pub fn set_open_all(
    st: &AppState,
    enabled: bool,
    duration_secs: Option<u64>,
) -> ApiResult<AgentSettings> {
    let open = if enabled {
        if let Some(secs) = duration_secs {
            if secs == 0 || secs > OPEN_ALL_MAX_SECS {
                return Err(ApiError::new(
                    ErrorCode::BadRequest,
                    "时长须在 1 秒到 24 小时之间；更长请选永久",
                ));
            }
        }
        let now = Utc::now();
        Some(OpenAll { until: duration_secs.map(|s| now + chrono::Duration::seconds(s as i64)) })
    } else {
        None
    };
    {
        let mut store = st.store.lock_safe();
        let flags = RulesetFlags { open_all: open.is_some(), ..store.ruleset_flags() };
        reapply_ruleset(st, flags, store.entries())?;
        store.set_open_all(open);
        save_ruleset(st, &mut store)?;
    }
    Ok(build_settings(st))
}

/// 开/关系统 sshd 的密码登录（改 sshd_config + reload），返回刷新后的设置。
/// `{e:#}` 带出完整 anyhow 因果链（含底层 io 错误，如 “Operation not permitted”），便于排障。
pub fn set_ssh_password_auth(st: &AppState, enabled: bool) -> ApiResult<AgentSettings> {
    crate::sshd::set_password_auth(enabled)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("{e:#}")))?;
    Ok(build_settings(st))
}

/// 重置 root 密码。明文经 Noise 隧道送达，此处不落盘、不记日志，直接交 chpasswd。
pub fn reset_root_password(password: String) -> ApiResult<()> {
    if password.chars().count() < 8 {
        return Err(ApiError::new(ErrorCode::BadRequest, "密码至少 8 位"));
    }
    crate::sshd::reset_root_password(&password)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("{e:#}")))?;
    Ok(())
}

// ---- 端口转发（独立 `ip ipgate_nat` 表）----

/// 构造单条转发的客户端视图：附上当前解析 IP 与是否生效。
fn forward_view(store: &crate::store::Store, rule: ForwardRule) -> ForwardView {
    let resolved_ip = store.resolved_ip(rule.id);
    let fo = store.failover(rule.id);
    ForwardView {
        targets: crate::failover::statuses(&rule, fo.selected),
        last_switch: fo.last_switch,
        rule,
        resolved_ip,
        active: resolved_ip.is_some(),
    }
}

/// 规则的有效网卡：显式 `iface`，否则默认路由网卡（与 native 落地口径一致）。
fn effective_iface(iface: &Option<String>) -> Option<String> {
    iface.clone().or_else(crate::netinfo::default_route_iface)
}

/// native 规则 → 统一视图（origin=ipgate，全增删改）。
fn native_unified(store: &crate::store::Store, rule: ForwardRule) -> UnifiedForwardView {
    let resolved_ip = store.resolved_ip(rule.id);
    let fo = store.failover(rule.id);
    UnifiedForwardView {
        targets: crate::failover::statuses(&rule, fo.selected),
        last_switch: fo.last_switch,
        extra_targets: rule.extra_targets,
        probe_port: rule.probe_port,
        origin: ForwardOrigin::Ipgate,
        proto: rule.proto,
        listen: rule.listen,
        dest_port: rule.dest_port,
        source: rule.source,
        resolved_ip,
        active: resolved_ip.is_some(),
        caps: ForwardCaps { can_edit: true, can_delete: true, can_migrate: false },
        conflict: false,
        id: Some(rule.id),
        dnat_key: None,
        iface: rule.iface,
        dest_host: rule.dest_host,
        note: rule.note,
    }
}

/// 统一转发列表：native（`ip ipgate_nat`）+ dnat（`dnat_utils`，启用时），跨来源标冲突。
pub fn list_forwards(st: &AppState) -> ApiResult<UnifiedForwardList> {
    let (mut forwards, revision) = {
        let store = st.store.lock_safe();
        let native: Vec<UnifiedForwardView> = store
            .forwards()
            .iter()
            .cloned()
            .map(|r| native_unified(&store, r))
            .collect();
        (native, store.forward_revision())
    };

    let mut dnat_views: Vec<UnifiedForwardView> =
        if st.dnat.present() { st.dnat.list() } else { Vec::new() };

    // 跨来源回填 conflict：同（有效网卡, 端口区间重叠）即过渡期碰撞。
    if !dnat_views.is_empty() {
        let default_iface = crate::netinfo::default_route_iface();
        let eff = |v: &UnifiedForwardView| v.iface.clone().or_else(|| default_iface.clone());
        for n in forwards.iter_mut() {
            let (ni, nl) = (eff(n), n.listen);
            if ni.is_some()
                && dnat_views
                    .iter()
                    .any(|d| eff(d) == ni && nl.overlaps(&d.listen))
            {
                n.conflict = true;
            }
        }
        for d in dnat_views.iter_mut() {
            let (di, dl) = (eff(d), d.listen);
            if di.is_some()
                && forwards
                    .iter()
                    .any(|n| eff(n) == di && dl.overlaps(&n.listen))
            {
                d.conflict = true;
            }
        }
    }

    forwards.append(&mut dnat_views);
    Ok(UnifiedForwardList { forwards, revision })
}

/// 转发入参安全校验（即时反馈）：
/// - 网卡名白名单，杜绝注入 `nft -f`（见 [`ipgate_proto::valid_iface_name`]）。
/// - 目标若是 IPv4 **字面量**，挡掉环回/链路本地等禁区（SSRF / 暴露管理面）。
///
/// 域名目标的禁区校验放在落地解析处（[`crate::forward`] 的 `resolve_one`），因为要对
/// **每次重解析**复检以覆盖 DNS 重绑定——这里只能查到当下字面量。两道闸互补。
fn validate_forward_input(iface: &Option<String>, dest_host: &str) -> ApiResult<()> {
    if let Some(i) = iface {
        if !ipgate_proto::valid_iface_name(i) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                "网卡名非法（仅允许字母数字与 . _ -，≤15 字符）",
            ));
        }
    }
    if let Ok(ip) = dest_host.trim().parse::<std::net::Ipv4Addr>() {
        if let Some(why) = ipgate_proto::forbidden_forward_target(ip) {
            return Err(ApiError::new(
                ErrorCode::BadRequest,
                format!("目标地址不允许：{why}"),
            ));
        }
    }
    Ok(())
}

/// 新增 / 修改共用的入参校验：端口区间、目标、安全闸，以及与本机 dnat 规则的碰撞。
fn check_forward_request(st: &AppState, req: &AddForwardRequest) -> ApiResult<()> {
    st.cfg.validate_forward_ports(req.proto, req.listen, req.dest_port)
        .map_err(|e| ApiError::new(ErrorCode::BadRequest, e))?;
    if req.dest_host.trim().is_empty() {
        return Err(ApiError::new(ErrorCode::BadRequest, "目标主机为空"));
    }
    validate_forward_input(&req.iface, &req.dest_host)?;
    req.validate_targets().map_err(|e| ApiError::new(ErrorCode::BadRequest, e))?;
    for t in &req.extra_targets {
        validate_forward_input(&None, &t.host)?;
    }

    // 碰撞检测（ADR 0006 排空模型）：监听端口被本机 dnat 规则占用则拒，引导先迁移。
    if st.dnat.present() {
        if let Some(eff_iface) = effective_iface(&req.iface) {
            let clash = st
                .dnat
                .rules()
                .into_iter()
                .any(|d| d.iface == eff_iface && req.listen.overlaps(&d.listen));
            if clash {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "监听端口已被本机 dnat 规则占用，请先迁移该 dnat 规则或改用其它端口",
                ));
            }
        }
    }
    Ok(())
}

pub fn add_forward(st: &AppState, by: DeviceId, req: AddForwardRequest) -> ApiResult<ForwardView> {
    check_forward_request(st, &req)?;

    let now = Utc::now();
    let rule = {
        let mut store = st.store.lock_safe();
        if store.forward_conflict(&req, None, true, crate::netinfo::default_route_iface().as_deref()) {
            return Err(ApiError::new(ErrorCode::Conflict, "监听端口与另一条转发重叠"));
        }
        let rule = store.add_forward(req, by, now);
        store.save().map_err(internal)?;
        rule
    };
    let id = rule.id;

    // 立即解析 + 落地（best-effort：解析失败的条目会被跳过、留待周期循环重试）。
    crate::forward::apply_now(&st.store, &st.nat)
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;

    let store = st.store.lock_safe();
    Ok(forward_view(&store, rule_by_id(&store, id).unwrap_or(rule)))
}

/// 落地后重新取一遍规则（拿到最新 resolved 状态）。
fn rule_by_id(store: &crate::store::Store, id: ForwardId) -> Option<ForwardRule> {
    store.find_forward(id).cloned()
}

/// 编辑不得覆盖其它规则，TCP 和 UDP 可以在同一网卡使用同一端口。
pub fn update_forward(st: &AppState, id: ForwardId, req: AddForwardRequest) -> ApiResult<ForwardView> {
    check_forward_request(st, &req)?;

    let rule = {
        let mut store = st.store.lock_safe();
        if store.forward_conflict(&req, Some(id), false, crate::netinfo::default_route_iface().as_deref()) {
            return Err(ApiError::new(ErrorCode::Conflict, "监听端口与另一条转发重叠"));
        }
        let rule = store
            .update_forward(id, req)
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "转发规则不存在"))?;
        store.save().map_err(internal)?;
        rule
    };

    crate::forward::apply_now(&st.store, &st.nat)
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;

    let store = st.store.lock_safe();
    Ok(forward_view(&store, rule_by_id(&store, id).unwrap_or(rule)))
}

pub fn remove_forward(st: &AppState, id: ForwardId) -> ApiResult<()> {
    {
        let mut store = st.store.lock_safe();
        if !store.remove_forward(id) {
            return Err(ApiError::new(ErrorCode::NotFound, "转发规则不存在"));
        }
        store.save().map_err(internal)?;
    }
    crate::forward::apply_now(&st.store, &st.nat)
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;
    Ok(())
}

// ---- dnat 适配（ADR 0006 排空模型）：删除 / 迁移 dnat 规则 ----

/// 解码 dnat key（base64url 的 PrefixKey），并确认本机启用了 dnat 适配。
fn dnat_prefix_from_key(st: &AppState, key: &str) -> Result<String, ApiError> {
    if !st.dnat.present() {
        return Err(ApiError::new(ErrorCode::NotFound, "本机未启用 dnat 适配"));
    }
    crate::dnat::decode_key(key).ok_or_else(|| ApiError::new(ErrorCode::BadRequest, "非法 dnat 键"))
}

/// 删除一条 dnat 规则（改 dnat conf + 触发 `dnat apply`，不动 native）。
pub fn remove_dnat_forward(st: &AppState, key: &str) -> ApiResult<()> {
    let prefix = dnat_prefix_from_key(st, key)?;
    let removed = st
        .dnat
        .remove_prefix(&prefix)
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;
    if !removed {
        return Err(ApiError::new(ErrorCode::NotFound, "dnat 规则不存在"));
    }
    Ok(())
}

/// 迁移一条 dnat 规则到 native（先建 native(-90) 再撤 dnat(-100)，零瞬断，ADR 0006）。
pub fn migrate_dnat_forward(st: &AppState, by: DeviceId, key: &str) -> ApiResult<ForwardView> {
    let prefix = dnat_prefix_from_key(st, key)?;
    let rule = st
        .dnat
        .find_rule_by_prefix(&prefix)
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "dnat 规则不存在"))?;
    let req = crate::dnat::dnat_rule_to_add_request(&rule);

    // dnat 允许、但 native 表达不了的映射（如单监听→目标区间）不能迁移。
    st.cfg.validate_forward_ports(req.proto, req.listen, req.dest_port).map_err(|e| {
        ApiError::new(
            ErrorCode::BadRequest,
            format!("该 dnat 规则的端口映射 native 不支持，无法迁移：{e}"),
        )
    })?;
    // 防御性：dnat conf 里的网卡名/字面量目标同样过安全闸（正常都是真网卡名，恒通过）。
    validate_forward_input(&req.iface, &req.dest_host)?;

    // 检查与新增在同一把锁内，避免迁移覆盖并发添加的规则。
    let now = Utc::now();
    let new_rule = {
        let mut store = st.store.lock_safe();
        if store.forward_conflict(&req, None, false, crate::netinfo::default_route_iface().as_deref()) {
            return Err(ApiError::new(ErrorCode::Conflict, "已有转发与待迁移端口重叠"));
        }
        let r = store.add_forward(req, by, now);
        store.save().map_err(internal)?;
        r
    };
    let id = new_rule.id;
    crate::forward::apply_now(&st.store, &st.nat)
        .map_err(|e| ApiError::new(ErrorCode::NftFailure, e.to_string()))?;

    // 确认 native 真生效（解析成功＝已进内核）；否则回滚僵尸规则、保留 dnat。
    let live = st.store.lock_safe().resolved_ip(id).is_some();
    if !live {
        {
            let mut store = st.store.lock_safe();
            store.remove_forward(id);
            let _ = store.save();
        }
        let _ = crate::forward::apply_now(&st.store, &st.nat);
        return Err(ApiError::new(
            ErrorCode::NftFailure,
            "native 规则未能解析/生效（如目标域名暂时解析失败），已保留原 dnat 规则，请稍后重试迁移",
        ));
    }

    // native 已生效，再撤原 dnat。撤失败不回滚：native 已接管。
    if let Err(e) = st.dnat.remove_prefix(&prefix) {
        return Err(ApiError::new(
            ErrorCode::NftFailure,
            format!("native 已建好并生效，但移除原 dnat 规则失败（dnat 仍在服务，可重试迁移或手动 dnat-rm）：{e}"),
        ));
    }

    let store = st.store.lock_safe();
    Ok(forward_view(&store, rule_by_id(&store, id).unwrap_or(new_rule)))
}

// ---- 杂项 ----

/// 列主机网卡（客户端做下拉 + 源 IP 提示）。
pub fn list_interfaces() -> Vec<InterfaceInfo> {
    crate::netinfo::interfaces()
}

pub fn list_devices(st: &AppState) -> Vec<Device> {
    st.store.lock_safe().devices().to_vec()
}

pub fn revoke_device(st: &AppState, id: DeviceId) -> ApiResult<()> {
    let mut store = st.store.lock_safe();
    if !store.remove_device(id) {
        return Err(ApiError::new(ErrorCode::NotFound, "设备不存在"));
    }
    store.save().map_err(internal)?;
    Ok(())
}
