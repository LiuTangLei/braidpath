//! A path either owns Quinn's stream handles or receives complete application
//! records from Caddy. Only Quinn provides unordered reads and per-packet loss.
use super::*;
use crate::server::caddy::{Channel, Receipt};
use bytes::Bytes;
use web_transport_quinn::{RecvStream, SendStream, Session};

pub enum Link {
    Direct(Box<Session>),
    Caddy(Arc<Channel>),
}
impl From<Session> for Link {
    fn from(s: Session) -> Self {
        Self::Direct(Box::new(s))
    }
}
impl From<Arc<Channel>> for Link {
    fn from(s: Arc<Channel>) -> Self {
        Self::Caddy(s)
    }
}

impl Link {
    pub fn webtransport_client(&self) -> bool {
        matches!(self, Self::Direct(session) if session.request().is_some())
    }

    pub fn quinn(&self) -> Option<&quinn::Connection> {
        match self {
            Self::Direct(s) => Some(s),
            Self::Caddy(_) => None,
        }
    }
    pub fn active(&self) -> bool {
        match self {
            Self::Direct(s) => s.close_reason().is_none(),
            Self::Caddy(p) => !p.stop.is_cancelled(),
        }
    }
    pub fn close(&self) {
        match self {
            Self::Direct(s) => s.close(0, b"path ended"),
            Self::Caddy(p) => p.close(),
        }
    }
    pub fn stable_id(&self) -> usize {
        match self {
            Self::Direct(s) => s.stable_id(),
            Self::Caddy(p) => Arc::as_ptr(p) as usize,
        }
    }
    pub fn remote_address(&self) -> std::net::SocketAddr {
        match self {
            Self::Direct(s) => s.remote_address(),
            Self::Caddy(p) => p.peer,
        }
    }
    pub fn min_rtt(&self) -> Duration {
        match self {
            Self::Direct(s) => s.min_rtt(),
            Self::Caddy(p) => match p.min_us.load(Relaxed) {
                u64::MAX => net::INITIAL_RTT,
                us => Duration::from_micros(us),
            },
        }
    }
    pub fn max_datagram_size(&self) -> usize {
        match self {
            Self::Direct(s) => s.max_datagram_size(),
            Self::Caddy(_) => 1136, // Fits a 1200-byte QUIC packet, including HTTP/3 overhead.
        }
    }
    pub fn fits_datagram(&self, size: usize) -> bool {
        match self {
            Self::Direct(s) => size <= s.max_datagram_size(),
            Self::Caddy(p) => size as u64 <= p.packet_stats.lock().datagram_limit,
        }
    }
    pub fn send_datagram(&self, data: Bytes) -> Result<()> {
        match self {
            Self::Direct(s) => Ok(s.send_datagram(data)?),
            Self::Caddy(p) => p.packet(data),
        }
    }
    pub async fn read_datagram(&self) -> Result<Bytes> {
        match self {
            Self::Direct(s) => Ok(s.read_datagram().await?),
            Self::Caddy(p) => p.read_packet().await,
        }
    }
    pub async fn accept(&self) -> Result<(Option<Ack>, Reader)> {
        match self {
            Self::Direct(s) => tokio::select! {
                pair = s.accept_bi() => {
                    let (tx,rx) = pair?;
                    Ok((Some(Ack::Direct(tx)), Reader::Direct(rx)))
                }
                one = s.accept_uni() => Ok((None, Reader::Direct(one?))),
            },
            Self::Caddy(p) => {
                let (tx, data, capacity) = p.accept().await?;
                Ok((
                    tx.map(Ack::Caddy),
                    Reader::Buffered {
                        data,
                        offset: 0,
                        capacity,
                    },
                ))
            }
        }
    }
}

pub enum Ack {
    Direct(SendStream),
    Caddy(Receipt),
}

pub enum Reader {
    Direct(RecvStream),
    Buffered {
        data: Bytes,
        offset: u64,
        capacity: usize,
    },
}
impl Reader {
    pub async fn read_to_end(&mut self, limit: usize) -> Result<Bytes> {
        match self {
            Self::Direct(rx) => Ok(rx.read_to_end(limit).await?.into()),
            Self::Buffered { data, .. } => {
                ensure!(data.len() <= limit, "oversized stream");
                Ok(std::mem::take(data))
            }
        }
    }
    pub async fn read_exact(&mut self, buf: &mut [u8]) -> Result<()> {
        match self {
            Self::Direct(rx) => rx.read_exact(buf).await?,
            Self::Buffered { data, offset, .. } => {
                ensure!(data.len() >= buf.len(), "short stream");
                buf.copy_from_slice(&data.split_to(buf.len()));
                *offset += buf.len() as u64;
            }
        }
        Ok(())
    }
    pub async fn read_chunk(&mut self, size: usize, ordered: bool) -> Result<Option<quinn::Chunk>> {
        match self {
            Self::Direct(rx) => Ok(rx.read_chunk(size, ordered).await?),
            Self::Buffered { data, offset, .. } => {
                if data.is_empty() {
                    return Ok(None);
                }
                let chunk = quinn::Chunk {
                    offset: *offset,
                    bytes: data.split_to(size.min(data.len())),
                };
                *offset += chunk.bytes.len() as u64;
                Ok(Some(chunk))
            }
        }
    }
    pub fn stop(&mut self, code: u32) {
        if let Self::Direct(rx) = self {
            let _ = rx.stop(code);
        }
    }
}
