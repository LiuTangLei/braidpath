//! Control exchanges occupy one bidirectional QUIC stream each. Stream EOF
//! delimits the bounded JSON control message. User data has a binary header.
use crate::*;
use mesh::Node;
use quinn::{Connection, RecvStream, SendStream};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::net::SocketAddr;

pub type Id = [u8; 16];
pub const MAX_CONTROL: usize = 128 * 1024;
pub const OPEN: u8 = 1;
pub const CHUNK: u8 = 2;
pub const RESET: u8 = 3;
pub const TAIL_REPAIR: u8 = 4;
pub const PROGRESS: u8 = 5;
pub const PATH_REPAIR: u8 = 6;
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
pub async fn exchange(conn: &Connection, secret: &str, request: Request) -> Result<Reply> {
    timeout(Duration::from_secs(5), async {
        let (mut tx, mut rx) = conn.open_bi().await?;
        send(
            &mut tx,
            &Hello {
                secret: secret.into(),
                request,
            },
        )
        .await?;
        let response = read(&mut rx, MAX_CONTROL).await?;
        ensure!(!matches!(response, Reply::Denied), "request refused");
        Ok(response)
    })
    .await?
}
