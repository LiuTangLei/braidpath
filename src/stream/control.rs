//! One operation can use several connections. Stop on the first receipt,
//! not on the first error. Every attempt carries the original flow ID.
use super::*;

pub(super) enum Control {
    Open { frame: Bytes, payload: usize },
    Progress { frame: Bytes, closing: bool },
    Reset(u64),
}

impl Control {
    async fn attempt(&self, s: &Session, path: Arc<Path>, retry: bool) -> Result<()> {
        match self {
            Self::Open { frame, payload } => {
                s.budget.acquire(path.group, *payload).await;
                if retry {
                    s.count.open_retries.fetch_add(1, Relaxed);
                    s.count.rescued.fetch_add(*payload as u64, Relaxed);
                }
                let (mut tx, rx) = path.conn.open_bi().await?;
                tx.set_priority(100)?;
                tx.write_chunk(frame.clone()).await?;
                tx.finish()?;
                path.data.fetch_add(*payload as u64, Relaxed);
                receipt(rx).await
            }
            Self::Progress { frame, .. } => {
                let mut tx = path.conn.open_uni().await?;
                tx.set_priority(100)?;
                tx.write_chunk(frame.clone()).await?;
                tx.finish()?;
                ensure!(tx.stopped().await?.is_none(), "progress refused");
                Ok(())
            }
            Self::Reset(id) => {
                let (mut tx, rx) = path.conn.open_bi().await?;
                tx.set_priority(100)?;
                tx.write_all(&[wire::RESET]).await?;
                wire::send(&mut tx, id).await?;
                receipt(rx).await
            }
        }
    }

    pub async fn send(self, s: &Session) -> Result<()> {
        let (len, initial) = match &self {
            Self::Open { payload, .. } => {
                let initial = if !parallel(s, *payload) {
                    1
                } else if s.game && *payload <= 384 {
                    3
                } else {
                    2
                };
                (*payload, initial)
            }
            Self::Progress { frame, closing } => (frame.len(), if *closing { 2 } else { 1 }),
            Self::Reset(_) => (32, 1),
        };
        let mut paths = Vec::<Arc<Path>>::new();
        let mut pending = FuturesUnordered::new();
        let mut failure = None;
        // A pair of dead return legs must not strand an otherwise healthy
        // flow. Leave earlier transmissions alive while trying other paths.
        while paths.len() < session::MAX_PATHS {
            let excluded: Vec<_> = paths.iter().map(Arc::as_ref).collect();
            let fresh = s.paths.choose(len, true, &excluded);
            let repeat = fresh.is_none();
            let path = if let Some(p) = fresh {
                p
            } else if matches!(self, Self::Open { .. })
                && (paths.len() == 1
                    || (paths.len() == 2
                        && initial > 1
                        && len <= 384
                        && paths[0].route == paths[1].route))
                && paths[0].estimate.read().loss >= 0.025
                && paths[0].conn.close_reason().is_none()
            {
                // A single lossy entrance can retry on a new QUIC stream.
                paths[0].clone()
            } else {
                break;
            };
            if !pending.is_empty() && (paths.len() >= initial || repeat) {
                let rtt = paths.last().unwrap().estimate.read().rtt;
                let delay = match &self {
                    Self::Open { .. } if repeat && paths.len() > 1 => Duration::from_millis(2),
                    Self::Open { .. } => rtt.mul_f64(1.25) + Duration::from_millis(5),
                    _ => rtt * 2 + net::ACK_DELAY,
                };
                if let Ok(Some(result)) = timeout(delay, pending.next()).await {
                    match result {
                        Ok(()) => return Ok(()),
                        Err(e) => failure = Some(e),
                    }
                }
            }
            pending.push(self.attempt(s, path.clone(), !paths.is_empty()));
            paths.push(path);
            if repeat {
                break;
            }
        }
        while let Some(result) = pending.next().await {
            match result {
                Ok(()) => return Ok(()),
                Err(e) => failure = Some(e),
            }
        }
        Err(failure.unwrap_or_else(|| anyhow::anyhow!("no available path")))
    }
}
