//! 中转（ADR 0015）：已认证的 Noise 连接收到 `RelayOpen` 后，agent 连上目标主机的 SSH 端口，
//! 之后这条连接变成客户端与目标之间的裸字节管道。客户端在管道上跟目标做 SSH 握手，
//! 本机只看到加密的 SSH 字节。

use ipgate_proto::SshKnock;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// 解析 + 连接目标的总时限。目标开了「仅名单」时，第一次 SYN 可能先于敲门包到达被丢，
/// TCP 约 1 秒后重传，所以要留出几轮重传的余地。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// 每个解析出的地址各自的连接时限：首个地址（常是 IPv6）不通时，不能把总时限耗光。
const PER_ADDR_TIMEOUT: Duration = Duration::from_secs(5);

/// 管道期间多久检查一次撤销与空闲。
pub const CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// 管道双向都没有字节超过这么久就断开。agent 这端接的是 sshd 的 loopback 连接，客户端设备
/// 掉线时它不会断，只能靠流量判断；客户端的 SSH 心跳每 10 秒一次，正常连接碰不到这个上限。
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// drop 时 abort 任务（`JoinHandle` 自己 drop 只会脱离、不会取消）。
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 连接目标；`knock` 给了就在连接期间代发敲门包。错误是给用户看的提示。
pub async fn connect(host: &str, port: u16, knock: Option<SshKnock>) -> Result<TcpStream, String> {
    let host = host.trim();
    if host.is_empty() || port == 0 {
        return Err("中转目标地址或端口无效".into());
    }
    let work = async {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| format!("中转机解析 {host} 失败：{e}"))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("中转机解析 {host} 没有得到地址"));
        }
        let _knocker = knock.map(|k| AbortOnDrop(tokio::spawn(knock_loop(addrs.clone(), k))));
        if _knocker.is_some() {
            // 让第一个敲门包先到，免得 SYN 先到被丢、多等一轮重传。
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let mut last = String::new();
        for a in &addrs {
            match tokio::time::timeout(PER_ADDR_TIMEOUT, TcpStream::connect(a)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    return Ok(s);
                }
                Ok(Err(e)) => last = e.to_string(),
                Err(_) => last = "超时".into(),
            }
        }
        Err(format!("中转机连不上 {host}:{port}：{last}"))
    };
    tokio::time::timeout(CONNECT_TIMEOUT, work)
        .await
        .map_err(|_| format!("中转机连接 {host}:{port} 超时"))?
}

/// 与客户端直连时的敲门节奏一致：立刻敲一次，之后每秒补一次，最多 6 轮。
async fn knock_loop(addrs: Vec<SocketAddr>, k: SshKnock) {
    for round in 1..=6 {
        if round > 1 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        for a in &addrs {
            let to = SocketAddr::new(a.ip(), k.port);
            let bind: SocketAddr = if to.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
            let sent = match tokio::net::UdpSocket::bind(bind).await {
                Ok(s) => s.send_to(&k.token, to).await.map(|_| ()),
                Err(e) => Err(e),
            };
            if let Err(e) = sent {
                tracing::debug!(%to, error = %e, "代发敲门包失败");
            }
        }
    }
}

/// 读到字节就记下时刻，供空闲判断。
struct Tracked<S> {
    inner: S,
    last: Arc<Mutex<Instant>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            *self.last.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 双向转发直到任一端关闭；每 `check` 检查一次：设备被撤销（`still_authorized` 为假）
/// 或双向空闲超过 `idle` 即断开。
pub async fn pipe<A, B>(a: A, b: B, still_authorized: impl Fn() -> bool, check: Duration, idle: Duration)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let last = Arc::new(Mutex::new(Instant::now()));
    let mut a = Tracked { inner: a, last: last.clone() };
    let mut b = Tracked { inner: b, last: last.clone() };
    let copy = tokio::io::copy_bidirectional(&mut a, &mut b);
    tokio::pin!(copy);
    let mut tick = tokio::time::interval(check);
    tick.tick().await; // interval 第一次立即触发，跳过。
    loop {
        tokio::select! {
            r = &mut copy => {
                if let Err(e) = r {
                    tracing::debug!(error = %e, "中转管道结束");
                }
                return;
            }
            _ = tick.tick() => {
                if !still_authorized() {
                    tracing::info!("设备已被撤销，关闭其中转管道");
                    return;
                }
                if last.lock().unwrap_or_else(|p| p.into_inner()).elapsed() > idle {
                    tracing::info!("中转管道空闲超时，关闭");
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const MS: Duration = Duration::from_millis(1);

    #[tokio::test]
    async fn pipe_closes_when_device_revoked() {
        let (a, _a_peer) = tokio::io::duplex(64);
        let (b, _b_peer) = tokio::io::duplex(64);
        let ok = Arc::new(AtomicBool::new(true));
        let flag = ok.clone();
        let t = tokio::spawn(pipe(a, b, move || flag.load(Ordering::SeqCst), 20 * MS, Duration::from_secs(60)));
        tokio::time::sleep(80 * MS).await;
        assert!(!t.is_finished(), "未撤销时不应断开");
        ok.store(false, Ordering::SeqCst);
        tokio::time::timeout(Duration::from_secs(1), t).await.expect("撤销后应断开").unwrap();
    }

    #[tokio::test]
    async fn pipe_closes_when_idle_but_not_while_traffic_flows() {
        let (a, mut a_peer) = tokio::io::duplex(64);
        let (b, mut b_peer) = tokio::io::duplex(64);
        let t = tokio::spawn(pipe(a, b, || true, 10 * MS, 100 * MS));
        // 持续有流量：超过空闲上限也不断。
        for _ in 0..8 {
            a_peer.write_all(b"x").await.unwrap();
            let mut c = [0u8; 1];
            b_peer.read_exact(&mut c).await.unwrap();
            tokio::time::sleep(30 * MS).await;
        }
        assert!(!t.is_finished(), "有流量时不应断开");
        tokio::time::timeout(Duration::from_secs(1), t).await.expect("空闲后应断开").unwrap();
    }
}
