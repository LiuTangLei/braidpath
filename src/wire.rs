//! Native admission uses a bidirectional stream. WebTransport sends JSON in
//! CONNECT headers and a bounded reply stream. User data has a binary header.
use crate::*;
use mesh::Node;
use quinn::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

#[derive(Default)]
pub struct EarlyData {
    attempted: AtomicU64,
    accepted: AtomicU64,
    rejected: AtomicU64,
}
impl EarlyData {
    pub fn attempt(&self) {
        self.attempted.fetch_add(1, Relaxed);
    }
    pub fn record(&self, ok: bool) {
        (if ok { &self.accepted } else { &self.rejected }).fetch_add(1, Relaxed);
    }
    pub fn status(&self) -> serde_json::Value {
        serde_json::json!({"attempted":self.attempted.load(Relaxed),
            "accepted":self.accepted.load(Relaxed),"rejected":self.rejected.load(Relaxed)})
    }
}

pub type Id = [u8; 16];
pub const MAX_CONTROL: usize = 128 * 1024;
pub const OPEN: u8 = 1;
pub const CHUNK: u8 = 2;
pub const RESET: u8 = 3;
pub const PROTECTED: u8 = 4;
pub const PROGRESS: u8 = 5;
pub const BLOCK: usize = 64 * 1024;

#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub secret: String,
    pub request: Request,
}
#[derive(Serialize, Deserialize)]
pub enum Request {
    Directory,
    Health,
    QualifyGame,
    Peer(Node),
    Lease {
        exit: String,
    },
    Attach {
        group: Id,
        game: bool,
        route: u64,
        standby: bool,
    },
}
#[derive(Serialize, Deserialize)]
pub enum Reply {
    Qualified,
    Members {
        nodes: Vec<Node>,
        health: Option<serde_json::Value>,
    },
    Attached {
        epoch: Id,
        // Per-connection packet queue advertised by the server (zero if
        // there is no separate receive queue to budget for).
        queue_packets: u16,
    },
    Leased(u16),
    Denied,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, Hash, PartialEq)]
pub enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Target {
    Fixed,
    Tcp(Address),
    Udp(Address),
}
pub async fn read<T: DeserializeOwned>(rx: &mut RecvStream, limit: usize) -> Result<T> {
    let data = rx.read_to_end(limit).await?;
    Ok(serde_json::from_slice(&data)?)
}
pub async fn send<T: Serialize>(tx: &mut SendStream, v: &T) -> Result<()> {
    let data = serde_json::to_vec(v)?;
    ensure!(data.len() <= MAX_CONTROL, "control limit exceeded");
    tx.write_all(&data).await?;
    tx.finish()?;
    Ok(())
}
pub async fn admit(
    conn: &Connection,
    secret: &str,
    request: Request,
    early: Option<(quinn::ZeroRttAccepted, Arc<EarlyData>)>,
) -> Result<Reply> {
    let hello = Hello {
        secret: secret.into(),
        request,
    };
    timeout(Duration::from_secs(5), async {
        let (mut tx, mut rx) = conn.open_bi().await?;
        // The handshake might have completed before open_bi. Never
        // repeat a normal stream, even if TLS declined the ticket.
        if let Some((accepted, stats)) = early
            && rx.is_0rtt()
        {
            stats.attempt();
            let sent = send(&mut tx, &hello).await;
            if accepted.await {
                stats.record(true);
                sent?;
            } else {
                if let Some(error) = conn.close_reason() {
                    return Err(error.into());
                }
                stats.record(false);
                drop((tx, rx));
                (tx, rx) = conn.open_bi().await?;
                send(&mut tx, &hello).await?;
            }
        } else {
            send(&mut tx, &hello).await?;
        }
        let response = read(&mut rx, MAX_CONTROL).await?;
        ensure!(!matches!(response, Reply::Denied), "request refused");
        Ok(response)
    })
    .await?
}
