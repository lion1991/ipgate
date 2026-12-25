//! ipgate agent —— 运行在远程 Linux 主机上，落地 nftables 放行名单，并对客户端暴露 TLS API。
//!
//! - 面向内核的半边（ADR 0002）：ruleset 落地 + 对账（`nft`、`config`、`store`、`reconcile`）。
//! - 面向客户端的半边（ADR 0003）：TLS + 鉴权 + REST API（`tls`、`auth`、`api`）。

mod api;
mod auth;
mod config;
mod conntrack;
mod dnat;
mod egress;
mod failover;
mod forward;
mod netinfo;
mod nft;
mod noise;
mod reconcile;
mod relay;
mod resolve;
mod sshd;
mod sshpeer;
mod store;
mod util;

#[cfg(test)]
mod e2e;

use anyhow::{Context, Result};
use auth::AuthState;
use chrono::{Duration as ChronoDuration, Utc};
use clap::{Parser, Subcommand};
use config::AgentConfig;
use ipgate_proto::{
    AddForwardRequest, AllowRequest, DeviceId, ForwardId, ForwardProto, ForwardSource, ForwardTarget,
    PortRange,
    PAIRING_CODE_TTL_SECS,
};
use ipnet::IpNet;
use nft::{NatBackend, NftBackend, NftCli};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use store::{LockExt, Store};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "ipgate-agent", version, about)]
struct Cli {
    /// 配置文件路径。
    #[arg(long, default_value = "/etc/ipgate/config.json")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 全功能守护进程：应用 ruleset + 后台对账 + TLS API 服务。
    Run {
        /// 对账间隔（秒）。
        #[arg(long, default_value_t = 30)]
        interval: u64,
    },
    /// 生成一次性配对码（供新设备入网），并打印服务端指纹。
    Pair {
        /// 额外渲染配对二维码（移动端「扫码配对」一步入网，含指纹 + 口令）。
        #[arg(long)]
        qr: bool,
        /// 写进二维码的主机地址（域名或 IP，客户端用它连接）。`--qr` 时必填。
        #[arg(long)]
        host: Option<String>,
        /// 写进二维码的端口；缺省取 config 的 mgmt_port。
        #[arg(long)]
        port: Option<u16>,
    },
    /// 离线放行一个 IP/CIDR（写存储；服务未运行时用，如安装时防自锁）。
    Allow {
        /// 目标 IP 或 CIDR，如 203.0.113.7/32。
        target: String,
        #[arg(long, default_value = "")]
        note: String,
        /// 过期秒数（默认永久）。
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    /// 离线撤销一个 IP/CIDR。
    Revoke {
        /// 目标 IP 或 CIDR。
        target: String,
    },
    /// 打印（或重置）管理端口访问密钥。
    AccessKey {
        /// 重置为新密钥（旧客户端需用新密钥重配对；运行中的服务需 restart 才生效）。
        #[arg(long)]
        reset: bool,
    },
    /// 列出端口转发规则（存储态 + 当前解析 IP）。
    Forwards,
    /// 新增/更新端口转发（离线写存储 + 尽力即时落地）。同网卡、协议和监听区间完全相同才覆盖。
    ForwardAdd {
        /// 本地监听端口或区间，如 443 或 8000-8010。
        #[arg(long)]
        listen: String,
        /// 目标 host:port，如 10.0.0.9:8443 或 ex.com:9000-9010（host 可为域名）。
        #[arg(long)]
        dest: String,
        /// 额外目标 host[:port]，可重复；缺省端口同 --dest。有额外目标时 agent 按延迟选一个（ADR 0014）。
        #[arg(long = "alt")]
        alt: Vec<String>,
        /// TCP 探测端口；缺省用各目标端口段的第一个。纯 UDP 多目标规则必填。
        #[arg(long)]
        probe_port: Option<u16>,
        /// 协议：tcp | udp | both。
        #[arg(long, default_value = "tcp")]
        proto: String,
        /// 入口网卡；缺省用默认路由网卡。
        #[arg(long)]
        iface: Option<String>,
        /// SNAT 源：auto 或具体 IPv4。
        #[arg(long, default_value = "auto")]
        source: String,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// 删除端口转发（按 id，见 `forwards` 输出）。
    ForwardRm {
        /// 规则 id（uuid）。
        id: String,
    },
    /// 列出本机 dnat 工具创建的转发（ADR 0006 排空模型）。
    DnatForwards,
    /// 迁移一条 dnat 规则到 native（先建 native(-90) 再删 dnat(-100)，零瞬断）。
    DnatMigrate {
        /// 本地监听端口或区间，如 443 或 8000-8010。
        #[arg(long)]
        listen: String,
        /// 入口网卡（dnat 规则总带具体网卡名）。
        #[arg(long)]
        iface: String,
    },
    /// 删除一条 dnat 规则（改 dnat conf + 触发 `dnat apply`）。
    DnatRm {
        /// 本地监听端口或区间。
        #[arg(long)]
        listen: String,
        /// 入口网卡。
        #[arg(long)]
        iface: String,
    },
    /// 切换 SSH 端口暴露模式（控制台救援用）：写存储 + 立刻重建 ruleset。
    ///
    /// 自锁恢复：若误把 SSH 收成「仅名单」而当前 IP 不在名单、连不上了，从 VPS 控制台跑
    /// `ipgate-agent ssh-expose --open` 即可放开。服务运行时会先停服，改完自动拉起。
    SshExpose {
        /// 对所有人开放 SSH（解除「仅名单」自锁）。
        #[arg(long, conflicts_with = "allowlist")]
        open: bool,
        /// 仅放行名单内源 IP 可连 SSH。
        #[arg(long)]
        allowlist: bool,
    },
    /// 切换转发名单门（ADR 0008，控制台救援用）：写存储 + 立刻重建 ruleset。
    ///
    /// 开门后被 DNAT 进来的新建连接（native 转发 / dnat 工具 / Docker `-p`）仅放行名单内源 IP
    /// 与公开端口。误拦了在用的转发时 `ipgate-agent forward-expose --open` 立即放开。
    ForwardExpose {
        /// 转发对所有人开放（关门）。
        #[arg(long, conflicts_with = "allowlist")]
        open: bool,
        /// 转发仅放行名单内源 IP 与公开端口（开门）。
        #[arg(long)]
        allowlist: bool,
    },
    /// 打印将要应用的 nftables ruleset（不改内核，便于审计）。
    PrintRuleset,
    /// 显示存储条目与内核 set 当前状态。
    Status,
    /// 停服后清除 native 转发表和过滤表。
    Uninstall,
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let cli = Cli::parse();
    if matches!(cli.cmd, Cmd::Run { .. }) {
        if let Err(e) = nft::bootstrap() {
            // 仍尝试正常加载，避免临时保护失败反而阻止完整防火墙启动。
            tracing::error!(error = %e, "启动保护不可用，继续尝试完整规则");
        }
    }
    let cfg = AgentConfig::load(&cli.config)?;
    // 锁住稳定的目录 inode，state.json 本身每次保存都会被 rename 替换。
    let _writer = match cli.cmd {
        Cmd::Run { .. } | Cmd::Allow { .. } | Cmd::Revoke { .. } | Cmd::ForwardAdd { .. }
        | Cmd::ForwardRm { .. } | Cmd::DnatMigrate { .. } | Cmd::Uninstall => {
            Some(lock_writer(&cfg)?)
        }
        _ => None,
    };
    // 要整表落 ruleset 的命令带上敲门参数（ADR 0012）；其余命令不必读 access key。
    let cfg = match &cli.cmd {
        // 开「仅名单」必须有敲门参数，否则会落下不带敲门的「仅名单」。
        Cmd::Run { .. } | Cmd::SshExpose { allowlist: true, .. } => cfg.with_knock()?,
        Cmd::SshExpose { .. } | Cmd::ForwardExpose { .. } | Cmd::PrintRuleset | Cmd::Status => {
            cfg.try_with_knock()
        }
        _ => cfg,
    };

    match cli.cmd {
        Cmd::Run { interval } => run(cfg, interval)?,
        Cmd::Pair { qr, host, port } => pair(&cfg, qr, host, port)?,
        Cmd::Allow {
            target,
            note,
            ttl_secs,
        } => allow_cli(&cfg, &target, &note, ttl_secs)?,
        Cmd::Revoke { target } => revoke_cli(&cfg, &target)?,
        Cmd::AccessKey { reset } => {
            let key = if reset {
                auth::access::reset(&cfg.data_dir)?
            } else {
                auth::access::load_or_generate(&cfg.data_dir)?
            };
            println!("{key}");
            if reset {
                eprintln!(
                    "已重置访问密钥（= Noise 握手 PSK，ADR 0007）。运行中的服务需 \
                     `systemctl restart ipgate-agent` 才生效；所有设备需用新口令重新配对。"
                );
            } else {
                eprintln!(
                    "此密钥即 Noise 握手 PSK：不持有它连握手都完不成。配对口令 = 此密钥.配对码\
                     （见 `ipgate-agent pair`）。"
                );
            }
        }
        Cmd::Forwards => forwards_cli(&cfg)?,
        Cmd::ForwardAdd {
            listen,
            dest,
            alt,
            probe_port,
            proto,
            iface,
            source,
            note,
        } => forward_add_cli(
            &cfg,
            &listen,
            &dest,
            ForwardOpts { alt: &alt, probe_port, proto: &proto, iface, source: &source, note: &note },
        )?,
        Cmd::ForwardRm { id } => forward_rm_cli(&cfg, &id)?,
        Cmd::DnatForwards => dnat_forwards_cli(&cfg)?,
        Cmd::DnatMigrate { listen, iface } => dnat_migrate_cli(&cfg, &listen, &iface)?,
        Cmd::DnatRm { listen, iface } => dnat_rm_cli(&cfg, &listen, &iface)?,
        Cmd::PrintRuleset => {
            let store = Store::load(&cfg.store_path())?;
            print!(
                "{}",
                nft::render_apply(
                    &cfg.ruleset_with(store.ruleset_flags()),
                    store.entries(),
                    Utc::now()
                )
            );
        }
        Cmd::SshExpose { open, allowlist } => rescue(&cfg, || ssh_expose_cli(&cfg, open, allowlist))?,
        Cmd::ForwardExpose { open, allowlist } => rescue(&cfg, || forward_expose_cli(&cfg, open, allowlist))?,
        Cmd::Status => status(&cfg)?,
        Cmd::Uninstall => {
            let nft = NftCli::new(cfg.ssh_port);
            nft.flush_nat()?;
            nft.flush()?;
            println!("已删除 ip ipgate_nat 和 inet ipgate 表");
        }
    }
    Ok(())
}

fn pair(cfg: &AgentConfig, qr: bool, host: Option<String>, port: Option<u16>) -> Result<()> {
    let identity = noise::NoiseIdentity::load_or_generate(&cfg.data_dir)?;
    let nk = identity.public_b64();
    let code = auth::pairing::create(&cfg.data_dir, PAIRING_CODE_TTL_SECS, Utc::now())?;
    let ttl_min = PAIRING_CODE_TTL_SECS / 60;
    println!("服务端 Noise 公钥（客户端自动钉死）：{}", nk);
    // join 串 = 访问密钥.配对码。访问密钥同时是 Noise 握手 PSK（ADR 0007）；客户端粘一次自动拆分。
    let access = auth::access::load_or_generate(&cfg.data_dir)?;
    let join = format!("{}.{}", access, code.as_str());
    println!(
        "配对口令（{ttl_min} 分钟内有效、单次，粘贴到客户端「配对码」栏）：\n  {join}"
    );

    if qr {
        let host = host.context("--qr 需配合 --host <地址>（写进二维码、供客户端经 SSH 连接）")?;
        let port = port.unwrap_or(cfg.mgmt_port);
        print_pair_qr(cfg, &host, port, nk.as_str(), &join)?;
    } else {
        println!("在客户端输入主机地址 + 上面的口令即可（Noise 公钥校验自动完成）。");
    }
    Ok(())
}

/// 把配对信息编码成 `ipgate://pair#<base64url(json)>` 并在终端渲染二维码。
///
/// payload = `{v,h,p,fp,c}`：版本 / 主机 / 端口 / 指纹（冒号大写）/ join 串。客户端「扫码配对」
/// 解析后直接 pin `fp`——指纹经二维码（agent 自己屏幕这条可信通道）传达，取代肉眼逐位核对。
/// 二维码含单次配对码，与上面终端明文打印的 join 串同等敏感（单次 + TTL 失效即作废）。
fn print_pair_qr(cfg: &AgentConfig, host: &str, np: u16, noise_pub: &str, join: &str) -> Result<()> {
    use base64::Engine;
    use qrcode::{render::unicode, EcLevel, QrCode};

    // payload v2（ADR 0007）：版本 / 主机 / SSH 端口(ssh) / SSH 用户(u) / loopback 上的
    // Noise 端口(np) / Noise 静态公钥(nk) / join 串(c, 含 PSK+配对码) / 受限转发 SSH 私钥的
    // 32 字节 ed25519 种子(sk, base64, 存在时)。客户端：以 u@h:ssh 用受限 key 建隧道转发到
    // 127.0.0.1:np → Noise 握手钉死 nk → 从 join 拆出 PSK 与配对码。
    // 只放种子（而非整段 PEM）让二维码小一大半——客户端用 from_seed 重建同一把私钥。
    let mut payload = serde_json::json!({
        "v": 2,
        "h": host,
        "ssh": cfg.ssh_port,
        "u": cfg.ssh_user,
        "np": np,
        "nk": noise_pub,
        "c": join,
    });
    match std::fs::read_to_string(cfg.data_dir.join("tunnel_key")) {
        Ok(pem) => match crate::util::extract_ed25519_seed(&pem) {
            Ok(seed) => {
                let sk = base64::engine::general_purpose::STANDARD_NO_PAD.encode(seed);
                payload["sk"] = serde_json::Value::String(sk);
            }
            Err(e) => eprintln!(
                "提示：解析 {}/tunnel_key 失败（{e}）—— 二维码不含 SSH 隧道私钥；\
                 请确保客户端已配置隧道凭据（见 deploy/install.sh）。",
                cfg.data_dir.display()
            ),
        },
        Err(_) => eprintln!(
            "提示：未找到 {}/tunnel_key —— 二维码不含 SSH 隧道私钥；\
             请确保客户端已配置隧道凭据（见 deploy/install.sh）。",
            cfg.data_dir.display()
        ),
    }
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
    let uri = format!("ipgate://pair#{b64}");

    // EcLevel::L：内容是单次短时口令、又显示在可信屏幕上，用最低纠错换更小（更易扫）的码。
    let code = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::L)
        .context("生成配对二维码失败")?;
    let img = code.render::<unicode::Dense1x2>().quiet_zone(true).build();
    println!("\n用 ipgate 客户端「扫码配对」扫下面的二维码（移动端，含 Noise 公钥 + 口令 + 隧道凭据，单次有效）：\n{img}");
    // 桌面端无摄像头：把整条 uri 粘进客户端「添加主机」即可（与二维码同等敏感、单次有效）。
    println!("桌面端（无摄像头）：把下面这条配对链接整条粘到客户端「添加主机」：\n  {uri}");
    Ok(())
}

/// 离线放行：写存储 + 尽力即时落内核（服务未启动/表不存在则忽略）。
///
/// 注意：服务**运行中**请走 API；CLI 写的是磁盘存储，运行中的进程看不到，
/// 且其对账循环会把 CLI 直接加进内核的元素当作 stale 撤掉。本命令仅供离线/安装期。
fn allow_cli(cfg: &AgentConfig, target: &str, note: &str, ttl_secs: Option<u64>) -> Result<()> {
    let net: IpNet = target
        .parse()
        .with_context(|| format!("非法 IP/CIDR: {target}"))?;
    let now = Utc::now();
    let mut store = Store::load(&cfg.store_path())?;
    let expires_at = ttl_secs.map(|s| now + ChronoDuration::seconds(s as i64));
    // created_by 用 nil uuid 表示「控制台/离线」来源。
    let entry = store.allow(
        AllowRequest {
            target: net,
            note: note.to_owned(),
            expires_at,
        },
        DeviceId(Uuid::nil()),
        now,
    )
    .map_err(|o| anyhow::anyhow!("{o}"))?;
    store.save()?;
    let _ = NftCli::new(cfg.ssh_port).add(&entry);
    println!("已放行 {net}");
    Ok(())
}

fn revoke_cli(cfg: &AgentConfig, target: &str) -> Result<()> {
    let net: IpNet = target
        .parse()
        .with_context(|| format!("非法 IP/CIDR: {target}"))?;
    let mut store = Store::load(&cfg.store_path())?;
    if store.revoke_by_target(&net) {
        store.save()?;
        let _ = NftCli::new(cfg.ssh_port).remove(&net);
        println!("已撤销 {net}");
    } else {
        println!("名单中无 {net}");
    }
    Ok(())
}

// ---- 端口转发 CLI（离线/装机/排障；运行中的服务请走客户端 API）----
//
// 写命令与常驻服务共用状态目录锁。读命令无需停服。

fn parse_port_range(s: &str) -> Result<PortRange> {
    let s = s.trim();
    let pr = if let Some((a, b)) = s.split_once('-') {
        let start: u16 = a.trim().parse().with_context(|| format!("非法端口: {a}"))?;
        let end: u16 = b.trim().parse().with_context(|| format!("非法端口: {b}"))?;
        PortRange { start, end }
    } else {
        let p: u16 = s.parse().with_context(|| format!("非法端口: {s}"))?;
        PortRange::single(p)
    };
    if pr.start == 0 || !pr.is_valid() {
        anyhow::bail!("非法端口区间: {s}");
    }
    Ok(pr)
}

fn parse_proto(s: &str) -> Result<ForwardProto> {
    match s.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(ForwardProto::Tcp),
        "udp" => Ok(ForwardProto::Udp),
        "both" | "tcp+udp" | "all" => Ok(ForwardProto::Both),
        other => anyhow::bail!("非法协议（tcp|udp|both）: {other}"),
    }
}

fn parse_source(s: &str) -> Result<ForwardSource> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("auto") {
        Ok(ForwardSource::Auto)
    } else {
        let ip: std::net::Ipv4Addr = s.parse().with_context(|| format!("非法源 IPv4: {s}"))?;
        Ok(ForwardSource::Ip(ip))
    }
}

fn fmt_ports(p: &PortRange) -> String {
    if p.start == p.end {
        p.start.to_string()
    } else {
        format!("{}-{}", p.start, p.end)
    }
}

fn proto_label(p: ForwardProto) -> &'static str {
    match p {
        ForwardProto::Tcp => "tcp",
        ForwardProto::Udp => "udp",
        ForwardProto::Both => "tcp+udp",
    }
}

fn forwards_cli(cfg: &AgentConfig) -> Result<()> {
    let store = Store::load(&cfg.store_path())?;
    println!(
        "端口转发规则：{}（修订 {}）",
        store.forwards().len(),
        store.forward_revision()
    );
    for f in store.forwards() {
        let iface = f.iface.clone().unwrap_or_else(|| "auto".into());
        let src = match f.source {
            ForwardSource::Auto => "auto".to_string(),
            ForwardSource::Ip(ip) => ip.to_string(),
        };
        let resolved = store
            .resolved_ip(f.id)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "未解析".into());
        let fo = store.failover(f.id);
        let cur = f.target(fo.selected).unwrap_or_else(|| f.target(0).expect("目标 0 恒在"));
        println!(
            "  [{}] {} :{} → {}:{}  源={} 解析={}  id={}",
            proto_label(f.proto),
            iface,
            fmt_ports(&f.listen),
            cur.host,
            fmt_ports(&cur.port),
            src,
            resolved,
            f.id
        );
        if f.target_count() > 1 {
            // 实时延迟与存活只在服务进程内存里，这里只能看到持久化的选择。
            for i in 0..f.target_count() {
                let t = f.target(i).expect("下标在范围内");
                let mark = if i == fo.selected { "*" } else { " " };
                println!("      {mark} {}:{}", t.host, fmt_ports(&t.port));
            }
            if let Some(p) = f.probe_port {
                println!("      探测端口 {p}");
            }
            if let Some(sw) = fo.last_switch {
                let why = match sw.reason {
                    ipgate_proto::SwitchReason::Down => "原目标判挂",
                    ipgate_proto::SwitchReason::Latency => "另一目标更快",
                };
                println!(
                    "      上次切换 {}：目标 {} → {}（{why}）",
                    sw.at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S"),
                    sw.from,
                    sw.to
                );
            }
        }
    }
    Ok(())
}

/// `forward-add` 除监听与主目标外的选项。
struct ForwardOpts<'a> {
    alt: &'a [String],
    probe_port: Option<u16>,
    proto: &'a str,
    iface: Option<String>,
    source: &'a str,
    note: &'a str,
}

fn forward_add_cli(cfg: &AgentConfig, listen: &str, dest: &str, opts: ForwardOpts) -> Result<()> {
    let ForwardOpts { alt, probe_port, proto, iface, source, note } = opts;
    let listen = parse_port_range(listen)?;
    let (host, dport) = dest
        .rsplit_once(':')
        .context("目标需 host:port 形式，如 10.0.0.9:8443")?;
    let dest_port = parse_port_range(dport)?;
    let extra_targets = alt
        .iter()
        .map(|a| -> Result<ForwardTarget> {
            // 不带端口的 host 用 --dest 的端口；IPv4 与域名里都没有冒号，rsplit 不会误切。
            Ok(match a.rsplit_once(':') {
                Some((h, p)) => ForwardTarget { host: h.trim().to_string(), port: parse_port_range(p)? },
                None => ForwardTarget { host: a.trim().to_string(), port: dest_port },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let req = AddForwardRequest {
        proto: parse_proto(proto)?,
        iface,
        listen,
        dest_host: host.trim().to_string(),
        dest_port,
        source: parse_source(source)?,
        note: note.to_string(),
        extra_targets,
        probe_port,
    };
    cfg.validate_forward_ports(req.proto, req.listen, req.dest_port).map_err(|e| anyhow::anyhow!(e))?;
    req.validate_targets().map_err(|e| anyhow::anyhow!(e))?;
    if req.dest_host.is_empty() {
        anyhow::bail!("目标主机为空");
    }
    // 安全闸：与 HTTP add_forward 对齐（评审：CLI 此前漏了入参校验，落地期 resolve_one 仍兜
    // 底跳过，但此处即时报错体验更好）。网卡名防 nft 注入；字面量目标挡环回/元数据等禁区。
    if let Some(i) = &req.iface {
        if !ipgate_proto::valid_iface_name(i) {
            anyhow::bail!("网卡名非法（仅允许字母数字与 . _ -，≤15 字符）");
        }
    }
    for t in req.targets() {
        if let Ok(ip) = t.host.parse::<std::net::Ipv4Addr>() {
            if let Some(why) = ipgate_proto::forbidden_forward_target(ip) {
                anyhow::bail!("目标地址 {ip} 不允许：{why}");
            }
        }
    }

    // 碰撞检测：与 HTTP add_forward 对齐（评审：CLI 此前漏了这道闸，破坏「同端口不双权威」不变量）。
    let adapter = dnat::DnatAdapter::new(cfg.dnat.clone());
    if adapter.present() {
        if let Some(eff) = req.iface.clone().or_else(netinfo::default_route_iface) {
            if adapter
                .rules()
                .into_iter()
                .any(|d| d.iface == eff && req.listen.overlaps(&d.listen))
            {
                anyhow::bail!("监听端口已被本机 dnat 规则占用，请先 `dnat-migrate` 或换端口");
            }
        }
    }

    let store = Arc::new(Mutex::new(Store::load(&cfg.store_path())?));
    let rule = {
        let mut s = store.lock_safe();
        if s.forward_conflict(&req, None, true, netinfo::default_route_iface().as_deref()) {
            anyhow::bail!("监听端口与另一条转发重叠");
        }
        let r = s.add_forward(req, DeviceId(Uuid::nil()), Utc::now());
        s.save()?;
        r
    };
    // 尽力即时落地（装机期把转发拉起）。失败不致命：已写存储，服务启动会接管。
    let nat: Arc<dyn NatBackend + Send + Sync> = Arc::new(NftCli::new(cfg.ssh_port));
    if let Err(e) = forward::apply_now(&store, &nat) {
        eprintln!("已写存储，但即时落地失败（服务运行后会自动同步）: {e}");
    }
    println!(
        "已添加转发 [{}] :{} → {}:{}",
        proto_label(rule.proto),
        fmt_ports(&rule.listen),
        rule.dest_host,
        fmt_ports(&rule.dest_port)
    );
    println!("  id={}", rule.id);
    Ok(())
}

fn forward_rm_cli(cfg: &AgentConfig, id: &str) -> Result<()> {
    let id = ForwardId(Uuid::parse_str(id.trim()).context("非法 id（应为 uuid）")?);
    let store = Arc::new(Mutex::new(Store::load(&cfg.store_path())?));
    let removed = {
        let mut s = store.lock_safe();
        let r = s.remove_forward(id);
        if r {
            s.save()?;
        }
        r
    };
    if !removed {
        println!("无此转发规则: {id}");
        return Ok(());
    }
    let nat: Arc<dyn NatBackend + Send + Sync> = Arc::new(NftCli::new(cfg.ssh_port));
    let _ = forward::apply_now(&store, &nat);
    println!("已删除转发 {id}");
    Ok(())
}

// ---- dnat 适配 CLI（ADR 0006 排空模型；离线操作 conf + 触发 dnat apply）----

fn dnat_forwards_cli(cfg: &AgentConfig) -> Result<()> {
    let adapter = dnat::DnatAdapter::new(cfg.dnat.clone());
    let rules = adapter.rules();
    println!(
        "dnat 转发规则：{}（{}）",
        rules.len(),
        if adapter.present() {
            "适配已启用"
        } else {
            "适配未启用，仅离线读 conf"
        }
    );
    for r in &rules {
        let src = match r.source {
            ForwardSource::Auto => "auto".to_string(),
            ForwardSource::Ip(ip) => ip.to_string(),
        };
        println!(
            "  [tcp+udp] {} :{} → {}:{}  源={}  键={}",
            r.iface,
            fmt_ports(&r.listen),
            r.remote_host,
            fmt_ports(&r.dest_port),
            src,
            dnat::encode_key(&r.prefix_key()),
        );
    }
    Ok(())
}

/// 离线找一条 dnat 规则（按监听端口 + 网卡）。
fn find_dnat_rule(adapter: &dnat::DnatAdapter, listen: &str, iface: &str) -> Result<dnat::DnatRule> {
    let listen = parse_port_range(listen)?;
    adapter
        .rules()
        .into_iter()
        .find(|r| r.listen == listen && r.iface == iface)
        .with_context(|| format!("无匹配的 dnat 规则：{iface} :{}", fmt_ports(&listen)))
}

fn dnat_rm_cli(cfg: &AgentConfig, listen: &str, iface: &str) -> Result<()> {
    let adapter = dnat::DnatAdapter::new(cfg.dnat.clone());
    let rule = find_dnat_rule(&adapter, listen, iface)?;
    if adapter.remove_prefix(&rule.prefix_key())? {
        println!("已删除 dnat 规则 {} :{}", iface, fmt_ports(&rule.listen));
    } else {
        println!("无此 dnat 规则");
    }
    Ok(())
}

fn dnat_migrate_cli(cfg: &AgentConfig, listen: &str, iface: &str) -> Result<()> {
    let adapter = dnat::DnatAdapter::new(cfg.dnat.clone());
    let rule = find_dnat_rule(&adapter, listen, iface)?;
    let req = dnat::dnat_rule_to_add_request(&rule);

    // native 表达不了的映射不能迁移；目标 (网卡,端口) 已有 native 规则则拒（避免静默覆盖）。评审。
    cfg.validate_forward_ports(req.proto, req.listen, req.dest_port)
        .map_err(|e| anyhow::anyhow!("该 dnat 规则的端口映射 native 不支持，无法迁移：{e}"))?;
    let store = Arc::new(Mutex::new(Store::load(&cfg.store_path())?));
    {
        let s = store.lock_safe();
        if s.forward_conflict(&req, None, false, netinfo::default_route_iface().as_deref()) {
            anyhow::bail!("目标 (网卡,端口) 已有 native 转发，迁移会覆盖它；请先处理后再迁移");
        }
    }

    // 先建 native（-90，dnat -100 仍赢→零抖动）→ 落地 → 核实生效 → 再删 dnat（零瞬断）。
    let new_rule = {
        let mut s = store.lock_safe();
        let r = s.add_forward(req, DeviceId(Uuid::nil()), Utc::now());
        s.save()?;
        r
    };
    let nat: Arc<dyn NatBackend + Send + Sync> = Arc::new(NftCli::new(cfg.ssh_port));
    forward::apply_now(&store, &nat).context("native 落地失败（已写存储，未撤 dnat）")?;
    // native 未解析生效则回滚僵尸规则、保留 dnat（评审：避免在 native 没生效时撤 dnat 致转发全黑）。
    if store.lock_safe().resolved_ip(new_rule.id).is_none() {
        {
            let mut s = store.lock_safe();
            s.remove_forward(new_rule.id);
            let _ = s.save();
        }
        let _ = forward::apply_now(&store, &nat);
        anyhow::bail!("native 规则未能解析/生效（如域名暂时解析失败），已保留原 dnat，请稍后重试");
    }
    adapter
        .remove_prefix(&rule.prefix_key())
        .context("native 已生效，但撤原 dnat 规则失败（dnat 仍在服务，可重试或手动 dnat-rm）")?;

    println!(
        "已迁移 dnat → native：{} :{} → {}:{}  (native id={})",
        iface,
        fmt_ports(&new_rule.listen),
        new_rule.dest_host,
        fmt_ports(&new_rule.dest_port),
        new_rule.id,
    );
    Ok(())
}

fn run(cfg: AgentConfig, interval: u64) -> Result<()> {
    cfg.validate()?;

    let identity = noise::NoiseIdentity::load_or_generate(&cfg.data_dir)?;
    info!(noise_pubkey = %identity.public_b64(), "服务端 Noise 公钥（客户端首次配对时钉死）");

    let cli = Arc::new(NftCli::new(cfg.ssh_port));
    let backend: Arc<dyn NftBackend + Send + Sync> = cli.clone();
    let nat: Arc<dyn NatBackend + Send + Sync> = cli;
    let store = Arc::new(Mutex::new(Store::load(&cfg.store_path())?));

    // 启动即清过期 + 全量原子重建（坐实 default-drop 与管理端口放行不变量）。
    let live = Arc::new(nft::Live::default());
    {
        let mut s = store.lock_safe();
        let now = Utc::now();
        let mut dirty = !s.prune_expired(now).is_empty();
        if s.open_all_expired(now) {
            s.set_open_all(None);
            dirty = true;
            info!("放行所有 IP 已到期，按关闭重建");
        }
        if dirty {
            s.save()?;
        }
        live.record(&nft::apply_ruleset(&*backend, &cfg.ruleset_with(s.ruleset_flags()), s.entries())?);
    }
    info!("ruleset 已应用");

    // 端口转发：启动期解析 + 落地一次（独立 `ip ipgate_nat` 表，与上面互不相干）。
    match forward::apply_now(&store, &nat) {
        Ok((n, _)) => {
            if n > 0 {
                info!(applied = n, "端口转发已应用");
            }
        }
        // 转发落地失败绝不拖垮主服务（放行名单/管理端口才是命脉）：记日志、继续。
        Err(e) => warn!(error = %e, "端口转发启动落地失败（不影响放行名单与管理端口）"),
    }

    // 访问密钥转生为 Noise 握手 PSK（psk0，ADR 0007）：无此密钥连握手都完不成。
    let auth = AuthState::load_or_generate(&cfg.data_dir)?;
    let psk = noise::derive_psk(&auth.access_key);
    let cfg = Arc::new(cfg);

    // 后台对账线程（阻塞式，独立于 async server）。
    {
        let (store, backend, cfg) = (store.clone(), backend.clone(), cfg.clone());
        let live = live.clone();
        std::thread::spawn(move || reconcile_loop(cfg, store, backend, live, interval));
    }
    // 端口转发周期重解析线程（域名 IP 漂移自愈，独立于对账）。
    {
        let (store, nat) = (store.clone(), nat.clone());
        std::thread::spawn(move || forward::resolve_loop(store, nat, interval));
    }
    // 多目标转发的探测与按延迟选择（ADR 0014）；没有多目标规则时每轮空转。
    {
        let (store, nat) = (store.clone(), nat.clone());
        std::thread::spawn(move || failover::probe_loop(store, nat));
    }

    // ADR 0007：只在 loopback 监听 Noise；唯一入口是 SSH 隧道，对外零开放端口。
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cfg.mgmt_port));
    let dnat = Arc::new(dnat::DnatAdapter::new(cfg.dnat.clone()));
    let state = api::AppState {
        cfg: cfg.clone(),
        store,
        backend,
        nat,
        dnat,
        rate: Arc::new(api::RateLimiter::new(
            cfg.rate_limit_per_min,
            Duration::from_secs(60),
        )),
        live,
    };
    info!(%addr, "启动 Noise JSON-RPC 服务（仅 loopback；经 SSH 隧道访问）");

    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(api::serve(state, identity, psk, addr))
}

/// 「放行所有 IP」到期则整表重建关掉（ADR 0013）。先落内核再落盘：失败时保持开着，下轮重试。
/// 调用方持 store 锁，与 RPC 开关的「apply + 落盘」串行。
pub(crate) fn close_expired_open_all(
    cfg: &AgentConfig,
    s: &mut Store,
    backend: &dyn NftBackend,
    live: &nft::Live,
    now: chrono::DateTime<Utc>,
) {
    if !s.open_all_expired(now) {
        return;
    }
    let flags = store::RulesetFlags { open_all: false, ..s.ruleset_flags() };
    match nft::apply_ruleset(backend, &cfg.ruleset_with(flags), s.entries()) {
        Ok(applied) => {
            live.record(&applied);
            s.set_open_all(None);
            if let Err(e) = s.save() {
                warn!(error = %e, "放行所有 IP 已关闭，但落盘失败");
            }
            info!("放行所有 IP 已到期关闭");
        }
        Err(e) => warn!(error = %e, "放行所有 IP 到期关闭失败，下轮重试"),
    }
}

fn reconcile_loop(
    cfg: Arc<AgentConfig>,
    store: Arc<Mutex<Store>>,
    backend: Arc<dyn NftBackend + Send + Sync>,
    live: Arc<nft::Live>,
    interval: u64,
) {
    loop {
        std::thread::sleep(Duration::from_secs(interval));
        let now = Utc::now();
        let entries = {
            let mut s = store.lock_safe();
            if !s.prune_expired(now).is_empty() {
                let _ = s.save();
            }
            close_expired_open_all(&cfg, &mut s, &*backend, &live, now);
            s.entries().to_vec()
        };
        match backend.list() {
            Ok(kernel) => {
                let d = reconcile::diff(&entries, &kernel, now);
                if !d.is_empty() {
                    info!(
                        missing = d.missing_in_kernel.len(),
                        stale = d.stale_in_kernel.len(),
                        "对账：修正内核差异"
                    );
                }
                // 先删后补：外层条目过期后，它还在内核时补被包含的会因重叠被拒。
                for target in &d.stale_in_kernel {
                    let _ = backend.remove(target);
                }
                for target in &d.missing_in_kernel {
                    if let Some(entry) = entries.iter().find(|e| &e.target == target) {
                        let _ = backend.add(entry);
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "对账读取内核失败，全量重建");
                // 持锁重建：开关取此刻最新值，并与 RPC 开关的「apply + 落盘」串行，不会用过期开关覆盖。
                let s = store.lock_safe();
                if let Ok(applied) = nft::apply_ruleset(&*backend, &cfg.ruleset_with(s.ruleset_flags()), s.entries()) {
                    live.record(&applied);
                }
            }
        }
    }
}

/// 控制台救援：切换 SSH 暴露模式，写存储并立刻重建 ruleset（服务在跑与否都可用）。
fn ssh_expose_cli(cfg: &AgentConfig, open: bool, allowlist: bool) -> Result<()> {
    let on = match (open, allowlist) {
        (true, false) => false, // --open => 不限名单
        (false, true) => true,  // --allowlist => 仅名单
        _ => anyhow::bail!("请二选一指定 --open（对所有人开放）或 --allowlist（仅放行名单）"),
    };
    let mut store = Store::load(&cfg.store_path())?;
    if on {
        if !store.entries().iter().any(|e| !e.is_expired(Utc::now())) {
            anyhow::bail!("放行名单为空，请先放行管理来源 IP");
        }
        if let Some(p) = cfg.public_port_covering_ssh(&store.ruleset_flags()) {
            let src = if p.from_config { "config.json" } else { "客户端添加" };
            anyhow::bail!(
                "公开端口 {}-{}（{src}）包含 SSH 端口 {}，开启仅名单不会生效。请先移除该公开端口。",
                p.ports.start,
                p.ports.end,
                cfg.ssh_port
            );
        }
    }
    let before = store.ruleset_flags();
    store.set_ssh_allowlist_only(on);
    // 直接落内核（救援场景：可能没有运行中的服务来对账）。
    let applied = nft::apply_ruleset(&NftCli::new(cfg.ssh_port), &cfg.ruleset_with(store.ruleset_flags()), store.entries())?;
    if let nft::Gate::Rejected(e) = applied.knock {
        // 与 RPC 一致：没有敲门的「仅名单」会挡住常换网络的设备，恢复原 ruleset、不落盘。
        nft::apply_ruleset(&NftCli::new(cfg.ssh_port), &cfg.ruleset_with(before), store.entries())?;
        anyhow::bail!("SSH 敲门规则加载失败，SSH 保持原状（常见原因：内核/nft 不支持 @th 载荷匹配或动态 set）：{e}");
    }
    save_exposure(cfg, &mut store)?;
    if on {
        let port = cfg.ssh_knock.as_ref().map(|k| k.port).unwrap_or_default();
        println!("已设为：SSH 端口仅放行名单内源 IP 与敲过门的已配对设备可连（敲门端口 UDP {port}，云安全组须放行）。");
    } else {
        println!("已设为：SSH 端口对所有人开放。");
    }
    Ok(())
}

/// 控制台救援 / 装机：切换转发名单门，写存储并立刻重建 ruleset。
fn forward_expose_cli(cfg: &AgentConfig, open: bool, allowlist: bool) -> Result<()> {
    let on = match (open, allowlist) {
        (true, false) => false,
        (false, true) => true,
        _ => anyhow::bail!("请二选一指定 --open（转发对所有人开放）或 --allowlist（仅放行名单）"),
    };
    let mut store = Store::load(&cfg.store_path())?;
    store.set_forward_allowlist_only(on);
    let gate =
        nft::apply_ruleset(&NftCli::new(cfg.ssh_port), &cfg.ruleset_with(store.ruleset_flags()), store.entries())?;
    if let nft::Gate::Rejected(e) = gate.gate {
        // 内核已退回无门 ruleset：不落盘开关，免得存储与内核不一致。
        anyhow::bail!(
            "转发名单门加载失败，转发保持对全网开放（常见原因：内核/nft 不支持 ct status / ct original 匹配）：{e:#}"
        );
    }
    save_exposure(cfg, &mut store)?;
    if on {
        println!("已设为：转发（含 Docker 映射端口）仅放行名单内源 IP 与公开端口。");
    } else {
        println!("已设为：转发对所有人开放。");
    }
    Ok(())
}

struct WriterLock(std::fs::File);

impl Drop for WriterLock {
    fn drop(&mut self) {
        // 其它线程刚 fork 的子进程可能仍持有 fd，显式解锁后才可重启服务。
        let _ = self.0.unlock();
    }
}

fn lock_writer(cfg: &AgentConfig) -> Result<WriterLock> {
    std::fs::create_dir_all(&cfg.data_dir)?;
    let dir = std::fs::File::open(&cfg.data_dir)?;
    dir.try_lock().context("无法独占状态目录：服务运行时请使用客户端，或先停止服务再执行离线操作")?;
    Ok(WriterLock(dir))
}

/// 只有控制台救援允许自动停服，且只操作标准部署。即便修改失败也要尝试恢复服务。
fn rescue(cfg: &AgentConfig, action: impl FnOnce() -> Result<()>) -> Result<()> {
    let systemctl = |verb| std::process::Command::new("systemctl")
        .args([verb, "--quiet", "ipgate-agent.service"]).status();
    let restart = cfg.data_dir == AgentConfig::default().data_dir
        && systemctl("is-active").is_ok_and(|s| s.success());
    if restart && !systemctl("stop")?.success() {
        anyhow::bail!("停止 ipgate-agent 失败，未修改状态");
    }
    let result = lock_writer(cfg).and_then(|_guard| action());
    if restart && !systemctl("start")?.success() {
        anyhow::bail!("无法重新启动 ipgate-agent，请查看服务日志。设置修改结果：{result:?}");
    }
    result
}

fn save_exposure(cfg: &AgentConfig, store: &mut Store) -> Result<()> {
    if let Err(e) = store.save() {
        nft::apply_ruleset(&NftCli::new(cfg.ssh_port), &cfg.ruleset_with(store.ruleset_flags()), store.entries())
            .with_context(|| format!("保存失败（{e}），恢复防火墙也失败"))?;
        return Err(e);
    }
    Ok(())
}

fn status(cfg: &AgentConfig) -> Result<()> {
    let store = Store::load(&cfg.store_path())?;
    println!(
        "存储条目：{}（修订 {}），设备：{}",
        store.entries().len(),
        store.revision(),
        store.devices().len()
    );
    let flags = store.ruleset_flags();
    println!(
        "SSH：{}；转发名单门：{}",
        if flags.ssh_allowlist_only { "仅名单" } else { "对所有人开放" },
        if flags.forward_allowlist_only { "开（转发仅名单/公开端口）" } else { "关（转发对所有人开放）" },
    );
    if let Some(o) = store.open_all() {
        let until = o.until.map(|t| t.to_rfc3339()).unwrap_or_else(|| "永久".to_owned());
        if flags.open_all {
            println!("放行所有 IP：开（SSH 除外），到期={until}");
        } else {
            println!("放行所有 IP：已于 {until} 到期，下次整表重建按关闭落地（服务运行时 30 秒内）");
        }
    }
    if let Some(k) = &cfg.ssh_knock {
        println!("SSH 敲门端口：UDP {}（仅名单时生效；云安全组须放行）；敲门日志：journalctl -k -g 'ipgate knock'", k.port);
    }
    for p in cfg.config_public_ports().iter().chain(store.public_ports()) {
        let src = if p.from_config { "config.json" } else { "客户端添加" };
        println!("  公开端口 {:?} {}-{} [{}] {src}", p.proto, p.ports.start, p.ports.end, p.note);
    }
    for e in store.entries() {
        let exp = e
            .expires_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "永久".to_owned());
        println!("  {} [{}] 到期={}", e.target, e.note, exp);
    }

    match NftCli::new(cfg.ssh_port).list() {
        Ok(kernel) => {
            println!("内核元素：{}", kernel.len());
            for el in kernel {
                println!("  {}", el.target);
            }
        }
        Err(e) => println!("读取内核失败（需 root + nftables）：{e}"),
    }
    Ok(())
}
