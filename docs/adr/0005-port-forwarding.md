# ADR 0005：端口转发（DNAT/SNAT）

状态：已定案
日期：2026-06-25
关联：ADR 0002（nftables 落地）、ADR 0003（传输与鉴权）

## 背景

agent 除了放行名单，还要能把本机某端口的流量转发到另一台 host:port（经典的 `本地端口>网卡>目标:端口>源` 端口转发）。已有一个独立工具 `dnat`（Go）做这件事，但把它当二进制联动会带来「双语言、双发布、机器接口偏弱、做不到与放行名单联动」的代价。决定 **agent 原生实现**，把 `dnat` 的实战经验（域名重解析、范围映射、source=auto、ip_forward）移植过来。

## 决策

| 维度 | 选择 |
|------|------|
| 落地机制 | **`nft` 子进程文本**（复用 ADR 0002 的 `nft -f` 路径），不走 netlink |
| 表布局 | **独立 `ip ipgate_nat` 表**，与放行名单的 `inet ipgate` **彻底隔离** |
| 应用方式 | **整表全量原子重建**（`table; delete table; table {…}`），规则少且 DNS 重解析后需整体换 |
| 域名 | `dest_host` 可为域名，agent **周期重解析**；解析失败**回退上次成功 IP**（动态域名不断流） |
| SNAT 源 | `source=auto` 按目标路由取首选 IPv4。显式 IP 可来自任一本机网卡，地址不存在时跳过该条并告警 |
| 抽象 | 落地层封装为 `NatBackend` trait（`apply_nat` / `flush_nat`），与 `NftBackend` 并列、互不耦合 |

## 为什么独立表（最关键）

nftables 的 set/chain **按表隔离**。把转发放进**独立的 `ip ipgate_nat` 表**，意味着：

- 两表独立提交，但 DNAT 先于 input。native 在 prerouting 首条保留 TCP 管理端口，覆盖旧配置和迁移规则。单独转发该 TCP 端口会被拒绝。区间自动跳过它，UDP 不受此例外影响。更早执行的外部 DNAT 仍须单独检查。
- 同号段只改目标 IP，错位等长段用端口 map 逐项映射，区间到单端口仍合并到指定端口。
- 转发落地失败**绝不拖垮主服务**：启动期 `forward::apply_now` 失败只记日志，放行名单与管理端口照常工作。

## 详细设计

### 表结构（`ip ipgate_nat`）

```
chain prerouting  { type nat hook prerouting  priority -90; policy accept;
  tcp dport <ssh_port> accept
  iifname "eth0" tcp dport 443 dnat to 192.0.2.10:8443 }
chain postrouting { type nat hook postrouting priority 110;  policy accept;
  iifname "eth0" ip daddr 192.0.2.10 tcp dport 8443 ct status dnat ct original proto-dst 443 snat to <源IP> }
chain forward     { type filter hook forward  priority 0;    policy accept;
  ct state established,related accept
  iifname "eth0" ip daddr 192.0.2.10 tcp dport 8443 ct state new accept }
```

优先级用**数字**（-90/110/0）而非 `dstnat`/`srcnat` 命名 —— 命名优先级要 nft 0.9+，数字在 el7 的 0.8 也认（与放行名单表口径一致）。`forward` 链 policy accept；显式 accept 仅作表意（「只放名单内源 IP」的门不放在这里，见 ADR 0008）。

### 解析 / 落地编排（`forward.rs`）

1. `resolve_all`：读 store.forwards → 每条解析（网卡 = 显式或默认路由；目标 IP = 解析或回退上次；源 = 自动选路或显式指定）。
2. `commit`：空则 `flush_nat`；否则 `ensure_ip_forward`（写 `/proc` + sysctl.d 持久化）+ `apply_nat`；成功后回写解析缓存（**失败不回写**，保留上次良态）。
3. `apply_now`（API/启动期）：立即解析 + 落地一次。
4. `resolve_loop`（独立线程）：周期重解析。解析未变时也检查转发表是否仍含 DNAT 和 SNAT 规则。表丢失或被清空会触发重建，未逐条比对内核规则。

### API / CLI

```
GET/POST /v1/forwards        列出 / 新增（需 Bearer）
PUT      /v1/forwards/{id}   原地修改（0.2.7+，RPC op `update_forward`）：保留 id 与创建信息；
                             与其它 native 规则在同一有效网卡上协议和监听端口同时重叠则拒；目标变更时清该条解析缓存
DELETE   /v1/forwards/{id}   删除（需 Bearer）
GET      /v1/interfaces      列网卡（客户端下拉/源 IP 提示，需 Bearer）

ipgate-agent forwards | forward-add | forward-rm    离线/装机/排障（同 allow/revoke 语义）
```

存储：`State` 增 `forwards`、`forward_revision`、`resolved`（解析缓存，供 DNS 失败回退跨重启）。

## 安全注记

- **转发端口默认对全网开放**：流量走 forward hook，**不过** `inet ipgate` 的 INPUT 名单。这是端口转发的标准语义。
- **「只放名单内源 IP」已由 ADR 0008 实现**：可选的转发名单门挂在 `inet ipgate` 表的 forward 链上，直接引用同表的名单 set，不需要在 `ip ipgate_nat` 里复制名单。它按 `ct status dnat` 匹配，所以 native、dnat 工具和 Docker 映射都受约束。

## v1 范围

IPv4；单端口 + 等长区间 + 区间→单端口；TCP/UDP/Both；IP 与域名目标。IPv6、mTLS 纵深留后续（名单门见 ADR 0008）。
