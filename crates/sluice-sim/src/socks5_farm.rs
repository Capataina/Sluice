use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Serialize)]
pub struct Socks5Info {
    pub url: String,
    pub auth_url: String,
    pub username: String,
    pub password: String,
}

/// Minimal RFC 1928 + RFC 1929 local SOCKS5 proxy supporting optional username/password
/// authentication and mapping `*.sluice.test` / `localhost` directly to `127.0.0.1`.
pub struct Socks5Proxy {
    pub info: Socks5Info,
    pub tunnels_total: Arc<AtomicU64>,
    pub auth_failures: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Socks5Proxy {
    pub async fn start(username: &str, password: &str) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr: SocketAddr = listener.local_addr()?;

        let user = username.to_string();
        let pass = password.to_string();
        let tunnels_total = Arc::new(AtomicU64::new(0));
        let auth_failures = Arc::new(AtomicU64::new(0));

        let t_cnt = Arc::clone(&tunnels_total);
        let a_cnt = Arc::clone(&auth_failures);
        let u_clone = user.clone();
        let p_clone = pass.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let _ = stream.set_nodelay(true);
                let tc = Arc::clone(&t_cnt);
                let ac = Arc::clone(&a_cnt);
                let u = u_clone.clone();
                let p = p_clone.clone();
                tokio::spawn(async move {
                    let _ = handle_socks5_client(stream, &u, &p, tc, ac).await;
                });
            }
        });

        Ok(Self {
            info: Socks5Info {
                url: format!("socks5h://127.0.0.1:{}", addr.port()),
                auth_url: format!("socks5h://{user}:{pass}@127.0.0.1:{}", addr.port()),
                username: user,
                password: pass,
            },
            tunnels_total,
            auth_failures,
            task,
        })
    }

    pub fn shutdown(&self) {
        self.task.abort();
    }
}

impl Drop for Socks5Proxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    expected_user: &str,
    expected_pass: &str,
    tunnels_total: Arc<AtomicU64>,
    auth_failures: Arc<AtomicU64>,
) -> std::io::Result<()> {
    // 1. Greeting: VER(1) | NMETHODS(1) | METHODS(NMETHODS)
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;

    // Require RFC 1929 Username/Password auth (0x02) so auth tests genuinely verify credentials.
    if !methods.contains(&0x02) {
        auth_failures.fetch_add(1, Ordering::Relaxed);
        client.write_all(&[0x05, 0xff]).await?;
        return Ok(());
    }
    client.write_all(&[0x05, 0x02]).await?;
    let mut auth_head = [0u8; 2];
    client.read_exact(&mut auth_head).await?;
    let mut u_buf = vec![0u8; auth_head[1] as usize];
    client.read_exact(&mut u_buf).await?;
    let mut plen = [0u8; 1];
    client.read_exact(&mut plen).await?;
    let mut p_buf = vec![0u8; plen[0] as usize];
    client.read_exact(&mut p_buf).await?;

    if u_buf == expected_user.as_bytes() && p_buf == expected_pass.as_bytes() {
        client.write_all(&[0x01, 0x00]).await?;
    } else {
        auth_failures.fetch_add(1, Ordering::Relaxed);
        client.write_all(&[0x01, 0x01]).await?;
        return Ok(());
    }

    // 2. Request: VER(1) | CMD(1) | RSV(1) | ATYP(1) | DST.ADDR | DST.PORT(2)
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            let raw = String::from_utf8_lossy(&domain).to_string();
            if raw == "localhost" || raw.ends_with(".sluice.test") || raw.ends_with(".local.test") {
                "127.0.0.1".to_string()
            } else {
                raw
            }
        }
        _ => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };

    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let mut upstream = match TcpStream::connect(format!("{host}:{port}")).await {
        Ok(s) => s,
        Err(_) => {
            client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };
    let _ = upstream.set_nodelay(true);

    tunnels_total.fetch_add(1, Ordering::Relaxed);
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}
