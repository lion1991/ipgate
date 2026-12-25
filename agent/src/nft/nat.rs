//! 端口转发 nftables 渲染（独立 `ip ipgate_nat` 表）。纯函数，可单测。
//!
//! DNAT 先于 input，必须在本表保留 SSH 入口，不能只靠放行名单表。
//!
//! 优先级用**数字**而非 `dstnat`/`srcnat`/`filter` 命名：命名优先级要 nft 0.9+，
//! 数字在 el7 的 0.8 也认（与 `ruleset.rs` 的兼容口径一致）。
//!
//! prerouting `-90`、postrouting `110`（**刻意错开** dnat 工具的标准 `-100`/`100`，
//! ADR 0006 排空模型）：两表过渡期并存时，dnat 的链优先级更靠前 → dnat 在就 dnat 赢，
//! 共存行为确定（非未定义）；逐条迁移时「先建 native(-90) 再删 dnat(-100)」零瞬断。

use ipgate_proto::{ForwardProto, PortRange, NFT_NAT_TABLE};
use std::net::Ipv4Addr;

/// 解析后的转发规则：域名/auto 已落实为具体 IP 与网卡，可直接渲染成 nft 规则。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedForward {
    pub proto: ForwardProto,
    pub iface: String,
    pub listen: PortRange,
    pub remote_ip: Ipv4Addr,
    pub dest_port: PortRange,
    pub source_ip: Ipv4Addr,
}

fn table() -> String {
    format!("ip {NFT_NAT_TABLE}")
}

/// 端口段：单端口 `443`，区间 `8000-8010`。
fn port_spec(p: &PortRange) -> String {
    if p.start == p.end {
        p.start.to_string()
    } else {
        format!("{}-{}", p.start, p.end)
    }
}

/// 渲染完整原子事务：幂等重建 `ip ipgate_nat` 表并载入所有转发规则。
///
/// `table; delete table; table {…}` 是 nftables 标准幂等重置惯用法，整份在一个
/// 事务里，因此转发规则整体原子切换、无中间窗口。
pub fn render_nat_apply(forwards: &[ResolvedForward], ssh_port: u16) -> String {
    let t = table();
    let mut s = String::new();
    s.push_str(&format!("table {t}\n"));
    s.push_str(&format!("delete table {t}\n"));
    s.push_str(&format!("table {t} {{\n"));

    // prerouting：DNAT —— 本机入向包改写目的地址/端口到远端。
    s.push_str("    chain prerouting {\n");
    s.push_str("        type nat hook prerouting priority -90; policy accept;\n");
    // 同时保护旧规则、全端口转发和 dnat 迁移。accept 只结束本链，input 仍决定能否访问 SSH。
    s.push_str(&format!("        tcp dport {ssh_port} accept\n"));
    for f in forwards {
        for proto in f.proto.l4_protos() {
            let prefix = format!("        iifname \"{}\" {proto} dport", f.iface);
            let ip = f.remote_ip;
            let dest = f.dest_port;
            if dest.start == dest.end {
                s.push_str(&format!(
                    "{prefix} {} dnat to {ip}:{}\n",
                    port_spec(&f.listen),
                    dest.start
                ));
            } else if f.listen == dest {
                s.push_str(&format!("{prefix} {} dnat to {ip}\n", port_spec(&f.listen)));
            } else {
                // nft 的目标区间是端口池。显式按偏移映射，分块限制单条 map 的大小。
                let mut start = f.listen.start;
                loop {
                    let end = start.saturating_add(511).min(f.listen.end);
                    let entries = (start..=end)
                        .map(|p| format!("{p} : {}", dest.start + (p - f.listen.start)))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let range = port_spec(&PortRange { start, end });
                    s.push_str(&format!(
                        "{prefix} {range} dnat to {ip} : {proto} dport map {{ {entries} }}\n"
                    ));
                    if end == f.listen.end {
                        break;
                    }
                    start = end + 1;
                }
            }
        }
    }
    s.push_str("    }\n");

    // 同一目标也可能由本机直连或被不同入口转发。先匹配协议，nft 才能推断原端口类型。
    s.push_str("    chain postrouting {\n");
    s.push_str("        type nat hook postrouting priority 110; policy accept;\n");
    for f in forwards {
        for proto in f.proto.l4_protos() {
            s.push_str(&format!(
                "        iifname \"{iface}\" ip daddr {ip} {proto} dport {dport} ct status dnat ct original proto-dst {listen} snat to {src}\n",
                ip = f.remote_ip,
                dport = port_spec(&f.dest_port),
                iface = f.iface,
                listen = port_spec(&f.listen),
                src = f.source_ip,
            ));
        }
    }
    s.push_str("    }\n");

    // forward：放行被转发流量。policy accept（多数 VPS 默认即转发可达），显式 accept 仅表意。
    // 「只放名单内源 IP」的门在 `inet ipgate` 的 forward 链（ADR 0008），不在本表。
    s.push_str("    chain forward {\n");
    s.push_str("        type filter hook forward priority 0; policy accept;\n");
    s.push_str("        ct state established,related accept\n");
    for f in forwards {
        for proto in f.proto.l4_protos() {
            // DNAT 在 prerouting 已改写目的，故此处按改写后的 remote_ip/dest_port 匹配新建连接。
            s.push_str(&format!(
                "        iifname \"{iface}\" ip daddr {ip} {proto} dport {dport} ct state new accept\n",
                iface = f.iface,
                ip = f.remote_ip,
                dport = port_spec(&f.dest_port),
            ));
        }
    }
    s.push_str("    }\n");

    s.push_str("}\n");
    s
}

/// 渲染「清空转发」：幂等删除整张 `ip ipgate_nat` 表（无转发时用）。
///
/// ensure-then-delete：表不存在时先建空表再删，避免裸 `delete` 报「No such file」。
pub fn render_nat_flush() -> String {
    let t = table();
    format!("table {t}\ndelete table {t}\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rf(proto: ForwardProto, listen: PortRange, dport: PortRange) -> ResolvedForward {
        ResolvedForward {
            proto,
            iface: "eth0".into(),
            listen,
            remote_ip: "10.0.0.9".parse().unwrap(),
            dest_port: dport,
            source_ip: "192.168.1.5".parse().unwrap(),
        }
    }

    #[test]
    fn single_port_tcp_renders_all_three_chains() {
        let s = render_nat_apply(
            &[rf(
                ForwardProto::Tcp,
                PortRange::single(443),
                PortRange::single(8443),
            )],
            22,
        );
        assert!(s.contains("table ip ipgate_nat {"));
        // 优先级刻意错开 dnat 的 -100/100（ADR 0006 排空模型）。
        assert!(s.contains("type nat hook prerouting priority -90"));
        assert!(s.contains("type nat hook postrouting priority 110"));
        assert!(s.contains("type filter hook forward priority 0"));
        assert!(s.contains("iifname \"eth0\" tcp dport 443 dnat to 10.0.0.9:8443"));
        assert!(s.contains("ip daddr 10.0.0.9 tcp dport 8443 ct status dnat ct original proto-dst 443 snat to 192.168.1.5"));
        assert!(s.contains("iifname \"eth0\" ip daddr 10.0.0.9 tcp dport 8443 ct state new accept"));
        // 幂等重置惯用法
        assert!(s.contains("delete table ip ipgate_nat"));
        // 绝不触碰放行名单表
        assert!(!s.contains("inet ipgate"));
    }

    #[test]
    fn management_port_precedes_all_dnat() {
        let all = PortRange {
            start: 1,
            end: 65535,
        };
        let s = render_nat_apply(&[rf(ForwardProto::Both, all, all)], 22222);
        let guard = s.find("tcp dport 22222 accept").unwrap();
        assert!(guard < s.find("dnat to").unwrap());
        assert!(s.contains("udp dport 1-65535 dnat to 10.0.0.9"));
        assert!(!s.contains("udp dport 22222 accept"));
        assert!(s.len() < 2000);
    }

    #[test]
    fn both_proto_renders_tcp_and_udp() {
        let s = render_nat_apply(
            &[rf(
                ForwardProto::Both,
                PortRange::single(53),
                PortRange::single(53),
            )],
            22,
        );
        assert!(s.contains("tcp dport 53 dnat to 10.0.0.9:53"));
        assert!(s.contains("udp dport 53 dnat to 10.0.0.9:53"));
    }

    #[test]
    fn shifted_range_maps_by_offset() {
        let s = render_nat_apply(
            &[rf(
                ForwardProto::Tcp,
                PortRange {
                    start: 8000,
                    end: 8010,
                },
                PortRange {
                    start: 9000,
                    end: 9010,
                },
            )],
            22,
        );
        for port in 8000..=8010 {
            assert!(s.contains(&format!("{port} : {}", port + 1000)));
        }
        assert!(!s.contains("dnat to 10.0.0.9:9000-9010"));
        assert!(s.contains("ip daddr 10.0.0.9 tcp dport 9000-9010 ct status dnat ct original proto-dst 8000-8010 snat to 192.168.1.5"));
    }

    #[test]
    fn map_chunks_cover_last_port_without_wraparound() {
        let s = render_nat_apply(
            &[rf(
                ForwardProto::Both,
                PortRange {
                    start: 65023,
                    end: 65535,
                },
                PortRange {
                    start: 65022,
                    end: 65534,
                },
            )],
            22,
        );
        for proto in ["tcp", "udp"] {
            assert!(s.contains(&format!("{proto} dport 65023-65534 dnat")));
            assert!(s.contains(&format!("{proto} dport 65535 dnat")));
        }
        assert_eq!(s.matches("65535 : 65534").count(), 2);
    }

    #[test]
    fn range_to_single_dest() {
        let s = render_nat_apply(
            &[rf(
                ForwardProto::Udp,
                PortRange {
                    start: 7000,
                    end: 7005,
                },
                PortRange::single(7000),
            )],
            22,
        );
        assert!(s.contains("udp dport 7000-7005 dnat to 10.0.0.9:7000"));
    }

    #[test]
    fn flush_is_idempotent_delete() {
        assert_eq!(
            render_nat_flush(),
            "table ip ipgate_nat\ndelete table ip ipgate_nat\n"
        );
    }

    #[test]
    fn empty_forwards_still_valid_table() {
        let s = render_nat_apply(&[], 22);
        assert!(s.contains("table ip ipgate_nat {"));
        assert!(s.contains("chain prerouting"));
        // 没有具体规则
        assert!(!s.contains("dnat to"));
    }
}
