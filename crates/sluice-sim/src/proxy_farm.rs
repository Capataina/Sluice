use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize)]
pub struct ProxyInfo {
    pub id: usize,
    pub url: String,
    pub base_connect_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProxyStats {
    pub id: usize,
    pub url: String,
    pub connect_tunnels_total: u64,
    pub connect_errors: u64,
    pub bytes_proxied: u64,
}

#[derive(Debug, Default)]
pub struct ProxyCounters {
    pub connect_tunnels_total: AtomicU64,
    pub connect_errors: AtomicU64,
    pub bytes_proxied: AtomicU64,
    pub inject_502: AtomicBool,
}

impl ProxyCounters {
    pub fn reset(&self) {
        self.connect_tunnels_total.store(0, Ordering::Relaxed);
        self.connect_errors.store(0, Ordering::Relaxed);
        self.bytes_proxied.store(0, Ordering::Relaxed);
        self.inject_502.store(false, Ordering::Relaxed);
    }
}

pub struct ProxyFarm {
    pub proxies: Vec<ProxyInfo>,
    counters: Vec<Arc<ProxyCounters>>,
    tasks: Vec<JoinHandle<()>>,
}

impl ProxyFarm {
    pub async fn start(
        count: usize,
        min_connect_ms: u64,
        max_connect_ms: u64,
        seed: u64,
    ) -> std::io::Result<Self> {
        let mut proxies = Vec::with_capacity(count);
        let mut counters = Vec::with_capacity(count);
        let mut tasks = Vec::with_capacity(count);

        for id in 0..count {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr: SocketAddr = listener.local_addr()?;
            let span = max_connect_ms.saturating_sub(min_connect_ms);
            let base_connect_ms = if count <= 1 || span == 0 {
                min_connect_ms
            } else {
                min_connect_ms + (span * id as u64) / ((count - 1) as u64)
            };

            let url = format!("http://127.0.0.1:{}", addr.port());
            let counter = Arc::new(ProxyCounters::default());
            let rng = Arc::new(Mutex::new(ChaCha8Rng::seed_from_u64(
                seed.wrapping_add((id as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            )));

            let c_clone = Arc::clone(&counter);
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let c = Arc::clone(&c_clone);
                    let r = Arc::clone(&rng);
                    tokio::spawn(async move {
                        let _ = handle_connect_client(stream, base_connect_ms, c, r).await;
                    });
                }
            });

            proxies.push(ProxyInfo {
                id,
                url,
                base_connect_ms,
            });
            counters.push(counter);
            tasks.push(handle);
        }

        Ok(Self {
            proxies,
            counters,
            tasks,
        })
    }

    pub fn stats(&self) -> Vec<ProxyStats> {
        self.proxies
            .iter()
            .zip(self.counters.iter())
            .map(|(info, c)| ProxyStats {
                id: info.id,
                url: info.url.clone(),
                connect_tunnels_total: c.connect_tunnels_total.load(Ordering::Relaxed),
                connect_errors: c.connect_errors.load(Ordering::Relaxed),
                bytes_proxied: c.bytes_proxied.load(Ordering::Relaxed),
            })
            .collect()
    }

    pub fn total_connect_tunnels(&self) -> u64 {
        self.counters
            .iter()
            .map(|c| c.connect_tunnels_total.load(Ordering::Relaxed))
            .sum()
    }

    pub fn reset(&self) {
        for c in &self.counters {
            c.reset();
        }
    }

    pub fn set_inject_502(&self, proxy_id: usize, enabled: bool) {
        if let Some(c) = self.counters.get(proxy_id) {
            c.inject_502.store(enabled, Ordering::Relaxed);
        }
    }

    pub fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for ProxyFarm {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn handle_connect_client(
    mut client: TcpStream,
    base_connect_ms: u64,
    counters: Arc<ProxyCounters>,
    rng: Arc<Mutex<ChaCha8Rng>>,
) -> std::io::Result<()> {
    let mut header_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(idx) = find_double_crlf(&header_buf) {
            break idx;
        }
        if header_buf.len() > 8192 {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        }
    };

    let req_head = std::str::from_utf8(&header_buf[..header_end]).unwrap_or("");
    let first_line = req_head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") || target.is_empty() {
        counters.connect_errors.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    if counters.inject_502.load(Ordering::Relaxed) {
        counters.connect_errors.fetch_add(1, Ordering::Relaxed);
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        return Ok(());
    }

    if base_connect_ms > 0 {
        let jitter_range = (base_connect_ms / 10).max(1);
        let delay_ms = {
            let mut g = rng.lock();
            let offset: i64 = g.random_range(-(jitter_range as i64)..=(jitter_range as i64));
            (base_connect_ms as i64 + offset).max(1) as u64
        };
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }

    let upstream_addr = normalize_local_target(target);
    let mut upstream = match TcpStream::connect(&upstream_addr).await {
        Ok(s) => s,
        Err(_) => {
            counters.connect_errors.fetch_add(1, Ordering::Relaxed);
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    let _ = upstream.set_nodelay(true);

    counters
        .connect_tunnels_total
        .fetch_add(1, Ordering::Relaxed);
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    // Forward any pipelined bytes that arrived immediately after the CONNECT headers.
    let leftover = &header_buf[header_end + 4..];
    if !leftover.is_empty() {
        upstream.write_all(leftover).await?;
    }

    if let Ok((to_up, to_down)) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        counters
            .bytes_proxied
            .fetch_add(to_up + to_down, Ordering::Relaxed);
    }

    Ok(())
}

/// Maps `origin-NN.sluice.test:PORT` or `localhost:PORT` directly to `127.0.0.1:PORT`
/// so tests and benchmarks never require `/etc/hosts` edits or external DNS.
fn normalize_local_target(target: &str) -> String {
    if let Some((host, port)) = target.rsplit_once(':')
        && (host == "localhost"
            || host.ends_with(".sluice.test")
            || host.ends_with(".local.test")
            || host == "127.0.0.1")
    {
        return format!("127.0.0.1:{port}");
    }
    target.to_string()
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
