//! `nft` 子进程后端：[`NftBackend`] 的真实实现。

use super::{
    add_element_script, delete_element_script, parse_set_elements, parse_set_elements_text,
    render_apply, render_nat_apply, render_nat_flush, NatBackend, NftBackend, ResolvedForward,
};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use ipgate_proto::{
    Entry, KernelElement, RulesetConfig, NFT_SET_ALLOW4, NFT_SET_ALLOW6, NFT_TABLE,
};
use ipnet::IpNet;
use std::process::Command;

/// 保证脚本以单个换行终止（满足 nft `-f` 解析器；已以 \n 结尾则原样返回）。
fn with_trailing_newline(script: &str) -> String {
    if script.ends_with('\n') {
        script.to_owned()
    } else {
        format!("{script}\n")
    }
}

// 不依赖配置、密钥、状态文件或可写的临时目录。create 排他创建，已有链时整个事务回滚。
// 正常启动时由完整规则原子替换。无法判断原 SSH 策略时只保留既有连接。
fn bootstrap_script() -> String {
    let t = format!("inet {NFT_TABLE}");
    format!(
        "add table {t}; \
         create chain {t} input {{ type filter hook input priority 0; policy drop; }}; \
         add rule {t} input iifname \"lo\" accept; \
         add rule {t} input ct state established,related accept; \
         add rule {t} input ip6 nexthdr icmpv6 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, packet-too-big }} accept; \
         create chain {t} boot_forward {{ type filter hook forward priority -10; policy drop; }}; \
         add rule {t} boot_forward ct state established,related accept"
    )
}

pub fn bootstrap() -> Result<()> {
    let out = Command::new("nft")
        .arg(bootstrap_script())
        .output()
        .context("启动保护：无法执行 nft")?;
    if out.status.success() {
        tracing::info!("已建立启动保护，等待完整规则");
        return Ok(());
    }
    // 热重启通常已有 input 链，保留上次成功加载的规则；不要把含敲门口令的内容写入日志。
    let existing = Command::new("nft")
        .args(["list", "chain", "inet", NFT_TABLE, "input"])
        .output()?;
    if !existing.status.success() {
        bail!(
            "无法建立启动保护：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// 通过 `nft` 命令行操作内核（ADR 0002）。绝不经过 shell，杜绝注入。
pub struct NftCli {
    bin: String,
    ssh_port: u16,
}

impl NftCli {
    pub fn new(ssh_port: u16) -> Self {
        Self {
            bin: "nft".to_owned(),
            ssh_port,
        }
    }

    /// 把一段 ruleset 脚本写入临时文件后 `nft -f <file>`（整段仍原子）。
    ///
    /// 用临时文件而非 stdin（`-f -`）：老版本 nft（如 el7 的 0.8）不支持从 stdin 读，
    /// 临时文件在新旧版本上都可用。
    fn run_script(&self, script: &str) -> Result<()> {
        let path = std::env::temp_dir().join(format!(
            "ipgate-nft-{}.nft",
            crate::util::to_hex(&crate::util::random_bytes::<8>())
        ));
        // nft 的 -f 解析器要求语句以换行终止，否则末尾语句报
        // "unexpected end of file, expecting comma or '}'"。整表 apply 本就以 \n 结尾，
        // 但增量 add/delete/flush 是单行无换行 —— 这里统一补上。
        let content = with_trailing_newline(script);
        crate::util::write_private(&path, content.as_bytes())
            .with_context(|| format!("写临时 ruleset 失败: {}", path.display()))?;
        let out = Command::new(&self.bin)
            .arg("-f")
            .arg(&path)
            .output()
            .with_context(|| format!("无法执行 {}", self.bin));
        let _ = std::fs::remove_file(&path);
        let out = out?;
        if !out.status.success() {
            bail!(
                "nft -f 失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    /// 跑一条 `nft` 命令并捕获 stdout（用于读取/list）。
    fn run_capture(&self, args: &[&str]) -> Result<String> {
        let out = Command::new(&self.bin)
            .args(args)
            .output()
            .with_context(|| format!("无法执行 {}", self.bin))?;
        if !out.status.success() {
            bail!(
                "nft {} 失败: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl NftBackend for NftCli {
    fn apply(&self, cfg: &RulesetConfig, entries: &[Entry]) -> Result<()> {
        self.run_script(&render_apply(cfg, entries, Utc::now()))
    }

    fn add(&self, entry: &Entry) -> Result<()> {
        self.run_script(&add_element_script(
            &entry.target,
            entry.expires_at,
            Utc::now(),
        ))
    }

    fn remove(&self, target: &IpNet) -> Result<()> {
        self.run_script(&delete_element_script(target))
    }

    fn list(&self) -> Result<Vec<KernelElement>> {
        let now = Utc::now();
        let mut all = Vec::new();
        for set in [NFT_SET_ALLOW4, NFT_SET_ALLOW6] {
            match self.run_capture(&["-j", "list", "set", "inet", NFT_TABLE, set]) {
                Ok(json) => all.extend(parse_set_elements(&json, now)?),
                // 老 nft（el7 的 0.8）不认 `-j` → 退化解析纯文本输出。
                Err(_) => {
                    let text = self.run_capture(&["list", "set", "inet", NFT_TABLE, set])?;
                    all.extend(parse_set_elements_text(&text, now)?);
                }
            }
        }
        Ok(all)
    }

    fn flush(&self) -> Result<()> {
        self.run_script(&format!("table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}"))
    }
}

impl NatBackend for NftCli {
    fn apply_nat(&self, forwards: &[ResolvedForward]) -> Result<()> {
        self.run_script(&render_nat_apply(forwards, self.ssh_port))
    }

    fn nat_present(&self) -> Result<bool> {
        // flush table 会留下空链，单看表名和解析缓存会误报已生效。
        let rules = self.run_capture(&["-n", "list", "table", "ip", ipgate_proto::NFT_NAT_TABLE])?;
        Ok(rules.contains("dnat to ") && rules.contains("snat to "))
    }

    fn flush_nat(&self) -> Result<()> {
        self.run_script(&render_nat_flush())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_script_gets_newline_terminated() {
        // 复现 bug：增量 add 脚本本身无换行，喂给 nft -f 会 EOF 报错；补换行后修复。
        let raw = add_element_script(&"203.0.113.7/32".parse().unwrap(), None, Utc::now());
        assert!(!raw.ends_with('\n'), "脚本生成器仍是纯单行");
        assert_eq!(with_trailing_newline(&raw), format!("{raw}\n"));
    }

    #[test]
    fn bootstrap_is_exclusive_and_does_not_open_ssh() {
        let script = bootstrap_script();
        assert!(script.contains("create chain inet ipgate input"));
        assert!(script.contains("hook input priority 0; policy drop"));
        assert!(script.contains("ct state established,related accept"));
        assert!(script.contains("hook forward"));
        assert!(!script.contains("tcp dport"));
        assert!(!script.contains("delete"));
        assert!(!script.contains("flush"));
    }

    /// 在独立网络命名空间加载真实规则，避免字符串断言漏掉 nft 的类型检查。
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "需要 Linux、unshare、nft 和创建网络命名空间的权限"]
    fn kernel_accepts_bootstrap_and_shifted_nat() {
        use ipgate_proto::{ForwardProto, PortRange};
        use std::io::Write;
        use std::process::Stdio;

        let rule = ResolvedForward {
            proto: ForwardProto::Both,
            iface: "eth0".into(),
            listen: PortRange {
                start: 8000,
                end: 8512,
            },
            dest_port: PortRange {
                start: 9000,
                end: 9512,
            },
            remote_ip: "192.0.2.10".parse().unwrap(),
            source_ip: "192.0.2.1".parse().unwrap(),
        };
        let mut child = Command::new("unshare")
            .args(["--net", "--", "nft", "-f", "-"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let script = format!(
            "{}\n{}",
            bootstrap_script(),
            render_nat_apply(&[rule], 8022)
        );
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn existing_newline_not_doubled() {
        // apply 整表已以 \n 结尾，不应再加。
        assert_eq!(
            with_trailing_newline("table inet ipgate {\n}\n"),
            "table inet ipgate {\n}\n"
        );
        assert_eq!(with_trailing_newline("x"), "x\n");
    }
}
