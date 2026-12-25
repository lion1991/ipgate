# ADR 0004：agent 部署形态

状态：已定案
日期：2026-06-24
关联：ADR 0002（nftables / default-drop）、ADR 0003（TLS/鉴权）

## 背景

agent 要部署到任意 Linux VPS 上长期运行。default-drop 模型（ADR 0002）带来一个**致命运维风险**：一旦应用 ruleset，除管理端口（19186）+ established + 放行名单 + 公开端口外**一律拒**——包括 **SSH**。在远程主机上裸装会把管理员锁在门外。

## 决策

| 维度 | 选择 |
|------|------|
| 运行身份 | **root**（最省事、兼容性最好；遇 cap 问题无需排查 ambient capability） |
| 分发 | **静态 musl 单二进制**（x86_64 / aarch64-unknown-linux-musl），无运行时依赖，拷贝即用 |
| 开机顺序 | systemd unit 在本地文件系统就绪后、network-pre.target 前启动进程，尽早加载防火墙 |
| 持久化 | 不写 `/etc/nftables.conf`；agent 启动即原子重建 + 对账循环兜底（内核被外部清掉会在一个 interval 内自愈） |
| 防自锁 | 全新安装只从当前 SSH 会话读取来源，也可显式指定 `--allow <IP>` |

## 文件布局

| 路径 | 内容 |
|------|------|
| `/usr/local/bin/ipgate-agent` | 二进制 |
| `/etc/ipgate/config.json` | 配置（bind / mgmt_port / public_tcp,udp / data_dir） |
| `/var/lib/ipgate/` | 数据：`state.json`、`cert.pem`/`key.pem`、`secret.bin`、`pairing.json`（0700） |
| `/etc/systemd/system/ipgate-agent.service` | systemd unit |

## systemd unit 要点

- `Type=simple`，`ExecStart=… run`，`Restart=on-failure`。启动即应用 ruleset；失败则退出非 0 → 重启重试。
- `run` 在读取配置和密钥前用一条独立 nft 事务创建启动保护，无需写临时文件。已有 input 链时保留运行中的策略。冷启动时暂时拒绝新的外部连接和转发，保留回环、已建立连接和基本 IPv6 邻居发现。正常规则原子替换保护表。无法加载时不猜测 SSH 策略，需从现有会话或控制台修复。
- `DefaultDependencies=no` 避免隐式依赖 basic.target 与 cloud-init 形成排序环。显式配置 `After=local-fs.target`、`Before=network-pre.target shutdown.target` 和 `Conflicts=shutdown.target`。`Type=simple` 不等待 nft 完成，不能保证网络就绪前已加载规则。保护依赖 nft 可用且 agent 能执行。
- 加硬（root 下仍尽量收敛）：`NoNewPrivileges`、`ProtectSystem=strict` + `ReadWritePaths=/var/lib/ipgate /etc` + `InaccessiblePaths` 挖空 sudoers/cron、`ProtectHome`、`PrivateTmp`。
  - **不可过严**：nft 需 netlink，故 `RestrictAddressFamilies` 必须含 `AF_NETLINK`（及 AF_UNIX/AF_INET/AF_INET6）；不启用会屏蔽 netlink 的 `ProtectKernelTunables` 等。
  - **老 systemd（< 232，如 CentOS 7 的 219）**：不认 `ProtectSystem=strict`、`ReadWritePaths`、`InaccessiblePaths`，只告警后忽略，文件系统沙箱整个失效。`install.sh` 按 `systemctl --version` 判断，低于 232 时写 `ipgate-agent.service.d/legacy-systemd.conf`，用老指令补同等限制：`ReadOnlyDirectories=/` + `ReadWriteDirectories=/var/lib/ipgate /etc /proc/sys/net` + `InaccessibleDirectories` 挖空 sudoers.d/cron 目录；`/etc/sudoers`、`/etc/crontab` 两个单文件改列进 `ReadOnlyDirectories`。systemd 升到 232 及以上后，重跑 install.sh 会删掉这个 drop-in；版本号解析不出来时不写也不删。卸载时 uninstall.sh 一并删除。
    - 实测（自用测试机，systemd 219）：`InaccessibleDirectories` 一旦指向单个文件，整套挂载沙箱静默失效，服务照常启动、全盘可写，所以单文件不能放进它。
    - `ReadOnlyDirectories=/` 会连 /proc 一起只读，`/proc/sys/net` 要单独放开：开 ip_forward 要写这里。比新版 strict 更严，/proc/sys 其余部分仍只读。
    - 没补 `ProtectKernelLogs`：219 没有对应指令。
- 不设 `After=nftables.service`：避免与系统 nft 加载的排序死结；改由对账循环兜底。

## 安装脚本（install.sh）职责

1. 需 root；定位二进制（`--binary` 或脚本同目录的 `ipgate-agent[-<arch>]`）。
2. **前置检查**：`nft` 存在；探测 **ufw/firewalld** 启用 → 醒目警告（ADR 0002：default-drop 应独占，drop 裁决终局）。
3. 装二进制 → 建 `/etc/ipgate`（写默认配置，若无）→ 建 `/var/lib/ipgate`（0700）。
4. 全新安装从当前 `SSH_CONNECTION` 或 `SSH_CLIENT` 读取来源，以单地址加入名单。升级不自动授权，保留既有备注和到期时间。
5. 安装 unit，重新加载并启用服务。重启后检查主进程是否稳定运行。更换二进制后若启动检查失败，尝试恢复旧程序并报错。该检查不验证远程连通性，也不回滚数据。
6. 首次配对时打印配对码和指纹。

## 卸载脚本（uninstall.sh）职责

- 停用服务、删除 unit 并重新加载 systemd。
- 删除 `inet ipgate` 和 `ip ipgate_nat` 两张表，拆除防火墙和转发规则。
- 清理二进制和隧道公钥。单独传 `--yes` 保留配置与数据，显式传 `--purge` 时删除。

## 构建（build-release.sh）

用 `cross`（容器化，免搭 musl 工具链）交叉编译两个 target 到 `dist/`。workspace 根使得 `../proto` 路径依赖在容器挂载内可解析（本 ADR 顺带把 ipgate 收进 Cargo workspace）。

## 影响 / 后续

- 引入离线 CLI：`ipgate-agent allow/revoke <CIDR>`（写存储 + 尽力落内核）。**仅供离线/安装期**：服务持有数据目录写锁，运行中请走 API。
- root 运行是 v1 取舍；后续可选「专用用户 + AmbientCapabilities=CAP_NET_ADMIN」收敛权限。
- 加硬项（限速/锁定、审计日志，ADR 0003）仍待补。
