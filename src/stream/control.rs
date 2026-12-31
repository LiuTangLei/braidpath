//! One operation can use several connections. Stop on the first receipt,
//! not on the first error. Every attempt carries the original flow ID.
use super::*;
use futures_util::FutureExt;

pub(super) enum Control {
    Open {
        frame: Bytes,
        payload: usize,
    },
    Progress {
        frame: Bytes,
        closing: bool,
        gap: bool,
    },
    Reset(u64),
}

impl Control {
    async fn attempt(
        &self,
        s: &Session,
        path: Arc<Path>,
        retry: bool,
        sent: Option<web_transport_quinn::RecvStream>,
    ) -> Result<()> {
        if let Some(rx) = sent {
            return receipt(rx).await;
        }
        let (frame, bidi) = match self {
            Self::Open { frame, payload } => {
                s.budget.acquire(path.group, *payload).await;
                if retry {
                    s.count.open_retries.fetch_add(1, Relaxed);
                    s.count.rescued.fetch_add(*payload as u64, Relaxed);
                }
                (frame.clone(), true)
            }
            Self::Progress { frame, .. } => (frame.clone(), false),
            Self::Reset(id) => {
                let mut frame = vec![wire::RESET];
                serde_json::to_writer(&mut frame, id)?;
                (frame.into(), true)
            }
        };
        let conn = match &path.conn {
            Link::Caddy(p) => {
                use crate::StreamKind;
                let kind = if bidi {
                    StreamKind::Bidi
                } else {
                    StreamKind::Uni
                };
                return p.send(kind, Bytes::new(), frame).await;
            }
            Link::Direct(conn) => conn,
        };
        if bidi {
            let (mut tx, rx) = conn.start_bi(CONTROL_PRIORITY, frame).await?;
            tx.finish()?;
            if let Self::Open { payload, .. } = self {
                path.data.fetch_add(*payload as u64, Relaxed);
            }
            receipt(rx).await
        } else {
            let mut tx = conn
                .start_uni(Some(CONTROL_PRIORITY), [frame, Bytes::new()])
                .await?;
            tx.finish()?;
            ensure!(tx.stopped().await?.is_none(), "progress refused");
            Ok(())
        }
    }

    pub async fn send(self, s: &Session) -> Result<()> {
        self.send_from(s, None).await
    }

    pub(super) async fn send_from(self, s: &Session, sent: Option<FirstAttempt>) -> Result<()> {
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
            Self::Progress { frame, closing, .. } => (frame.len(), if *closing { 2 } else { 1 }),
            Self::Reset(_) => (32, 1),
        };
        let mut paths = Vec::<Arc<Path>>::new();
        let mut pending = FuturesUnordered::new();
        if let Some(mut first) = sent {
            match first.try_recv() {
                Ok((owner, path, rx)) if std::ptr::eq(s, owner.as_ref()) => {
                    pending.push(self.attempt(s, path.clone(), false, Some(rx)).left_future());
                    paths.push(path);
                }
                Err(oneshot::error::TryRecvError::Empty) => {
                    // A companion attached first. Race its normal OPEN
                    // against the original receipt without waiting for
                    // the slower path to finish attaching.
                    pending.push(
                        async move {
                            let (owner, _, rx) = first.await?;
                            ensure!(std::ptr::eq(s, owner.as_ref()), "stale OPEN receipt");
                            receipt(rx).await
                        }
                        .right_future(),
                    );
                }
                _ => {}
            }
        }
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
                && paths[0].conn.active()
            {
                // A single lossy entrance can retry on a new QUIC stream.
                paths[0].clone()
            } else {
                break;
            };
            // A lost return path can hide the very receipt that would
            // trigger repair. Race a substantial gap once, and only on a
            // different, responsive primary route.
            let mirror = matches!(self, Self::Progress { gap: true, .. })
                && paths.len() == 1
                && !s.game
                && !s.budget.limited
                && !path.standby
                && path.route != paths[0].route
                && !path.repair_estimate().silent();
            if mirror {
                s.count.mirrored.fetch_add(1, Relaxed);
            } else if !pending.is_empty() && (paths.len() >= initial || repeat) {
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
            pending.push(
                self.attempt(s, path.clone(), !paths.is_empty(), None)
                    .left_future(),
            );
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
