use crate::*;
use crate::{
    credentials::{Cluster, Identity},
    mesh::Mesh,
    path::{Budget, Path},
    session::Session,
    wire::{Hello, Id, Reply, Request},
};
use parking_lot::Mutex;
use quinn::{Connection, SendStream};
use serde_json::json;
use std::{collections::HashMap, fs, sync::Weak};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub async fn standalone(args: cli::Server) -> Result<()> {
    let identity = Identity {
        cert: fs::read_to_string(args.cert)?,
        key: fs::read_to_string(args.key)?,
        token: credentials::token(&args.token_file)?,
    };
    run(args.services, identity, None).await
}
pub async fn mesh(args: cli::MeshServer) -> Result<()> {
    mesh::Node::validate_id(&args.id)?;
    let (cluster, identity, _lock) = Cluster::load(&args)?;
    let state = Mesh::new(&args, cluster)?;
    run(args.services, identity, Some(state)).await
}

// Parallel paths must agree on the epoch before any handshake completes.
// A rejected or abandoned handshake leaves only a weak reservation.
#[derive(Default)]
struct Slot {
    pending: Weak<Id>,
    session: Weak<Session>,
}
impl Slot {
    fn active(&self) -> Option<Arc<Session>> {
        self.session.upgrade().filter(|s| !s.stop.is_cancelled())
    }
}
struct Server {
    services: Arc<cli::Services>,
    mesh: Option<Arc<Mesh>>,
    token: String,
    sessions: Mutex<HashMap<Id, Slot>>,
    budget: Arc<Budget>,
    relay: Arc<relay::Traffic>,
}
fn matches(provided: &str, actual: &str) -> bool {
    bool::from(provided.as_bytes().ct_eq(actual.as_bytes()))
}
async fn reply(mut tx: SendStream, value: Reply) -> Result<()> {
    wire::send(&mut tx, &value).await?;
    timeout(Duration::from_secs(4), tx.stopped()).await??;
    Ok(())
}
impl Server {
    fn report(&self) -> serde_json::Value {
        let sessions: Vec<_> = self
            .sessions
            .lock()
            .values()
            .filter_map(Slot::active)
            .collect();
        let paths: Vec<_> = sessions.iter().map(|s| s.status()).collect();
        json!({"version":env!("CARGO_PKG_VERSION"),"unix_ms":status::now_ms(),
            "node":self.mesh.as_ref().map(|m|&m.me),"sessions":paths,"relay":self.relay.report()})
    }
    fn reserve(&self, group: Id, game: bool) -> Result<Arc<Id>> {
        let mut sessions = self.sessions.lock();
        sessions.retain(|_, s| s.active().is_some() || s.pending.strong_count() != 0);
        ensure!(
            sessions.len() < 128 || sessions.contains_key(&group),
            "session limit"
        );
        let slot = sessions.entry(group).or_default();
        let epoch = if let Some(session) = slot.active() {
            ensure!(session.game == game, "mixed session modes");
            return Ok(Arc::new(session.epoch));
        } else if let Some(epoch) = slot.pending.upgrade() {
            return Ok(epoch);
        } else {
            rand::random()
        };
        let epoch = Arc::new(epoch);
        slot.pending = Arc::downgrade(&epoch);
        Ok(epoch)
    }
    fn attach(&self, group: Id, game: bool, epoch: &Arc<Id>, path: Arc<Path>) -> Result<()> {
        let mut sessions = self.sessions.lock();
        let slot = sessions.get_mut(&group).context("expired admission")?;
        let session = if let Some(s) = slot.active() {
            ensure!(s.game == game && s.epoch == **epoch, "session changed");
            s
        } else {
            ensure!(
                slot.session.strong_count() == 0 && slot.pending.ptr_eq(&Arc::downgrade(epoch)),
                "session retired"
            );
            let s = Session::new(
                **epoch,
                game,
                Some(self.services.clone()),
                self.budget.clone(),
            );
            slot.session = Arc::downgrade(&s);
            slot.pending = Weak::new();
            s
        };
        session.attach(path)
    }
    async fn accept(&self, conn: Connection, confirmed: quinn::ZeroRttAccepted) -> Result<()> {
        let confirm = async {
            // On Quinn's server side the boolean carries no acceptance
            // information. Completion and a live connection are required.
            timeout(Duration::from_secs(6), confirmed).await?;
            if let Some(err) = conn.close_reason() {
                return Err(err.into());
            }
            Ok::<_, anyhow::Error>(())
        };
        if net::is_web(&conn) {
            confirm.await?;
            return timeout(Duration::from_secs(15), net::web(conn)).await?;
        }
        let (mut tx, mut rx) = timeout(Duration::from_secs(5), conn.accept_bi()).await??;
        let Hello {
            secret,
            mut request,
        } = timeout(Duration::from_secs(5), wire::read(&mut rx, 4096)).await??;
        let valid = match &request {
            Request::Peer(_) => self
                .mesh
                .as_ref()
                .is_some_and(|m| matches(&secret, &m.cluster.membership)),
            _ => matches(&secret, &self.token),
        };
        if !valid {
            return reply(tx, Reply::Denied).await;
        }
        // A measured candidate does not own a session or a path slot.
        // Only the winner can continue, once, as a game attachment.
        if matches!(request, Request::QualifyGame) {
            wire::send(&mut tx, &Reply::Qualified).await?;
            let Ok((next, mut rx)) = timeout(Duration::from_secs(5), conn.accept_bi()).await?
            else {
                return Ok(());
            };
            tx = next;
            let attach: Hello =
                timeout(Duration::from_secs(5), wire::read(&mut rx, 4096)).await??;
            if !matches!(&attach.request, Request::Attach { game: true, .. })
                || !matches(&attach.secret, &self.token)
            {
                return reply(tx, Reply::Denied).await;
            }
            request = attach.request;
        }
        if let Request::Attach {
            group,
            game,
            route,
            standby,
        } = request
        {
            let epoch = self.reserve(group, game)?;
            // Send only the admission receipt early. Never expose a path
            // to user traffic until the client has proved handshake ownership.
            wire::send(&mut tx, &Reply::Attached { epoch: *epoch }).await?;
            confirm.await?;
            return self.attach(
                group,
                game,
                &epoch,
                Path::new(conn, 0, "incoming".into(), route, standby),
            );
        }
        let Some(mesh) = &self.mesh else {
            return reply(tx, Reply::Denied).await;
        };
        match request {
            Request::Directory | Request::Health => {
                let health = matches!(request, Request::Health).then(|| {
                    let sessions = self.sessions.lock().values().filter_map(Slot::active).collect::<Vec<_>>();
                    json!({"version":env!("CARGO_PKG_VERSION"),"unix_ms":status::now_ms(),
                        "sessions":sessions.len(),"paths":sessions.iter().map(|s|s.paths.0.read().len()).sum::<usize>(),
                        "streams":sessions.iter().map(|s|s.streams.lock().len()).sum::<usize>(),
                        "udp_flows":sessions.iter().map(|s|s.dgrams.len()).sum::<usize>(),"relay":self.relay.report()})
                });
                reply(
                    tx,
                    Reply::Members {
                        nodes: mesh.nodes(),
                        health,
                    },
                )
                .await
            }
            Request::Peer(node) => {
                confirm.await?;
                mesh.update(node, true)?;
                reply(
                    tx,
                    Reply::Members {
                        nodes: mesh.nodes(),
                        health: None,
                    },
                )
                .await
            }
            Request::Lease { exit } => {
                let Some(node) = mesh
                    .nodes()
                    .into_iter()
                    .find(|n| n.id == exit && n.id != mesh.me.id)
                else {
                    return reply(tx, Reply::Denied).await;
                };
                let socket = relay::lease(self.services.listen, mesh.ports)?;
                wire::send(&mut tx, &Reply::Leased(socket.local_addr()?.port())).await?;
                confirm.await?;
                let source = conn.remote_address().ip().to_canonical();
                let dest = node
                    .addresses()
                    .find(|a| a.is_ipv4() == source.is_ipv4())
                    .unwrap_or(node.address);
                tokio::select! {
                    _ = conn.closed() => Ok(()),
                    r = relay::forward(socket, dest, vec![source], self.budget.clone(), self.relay.clone(), 1) => r,
                }
            }
            Request::Attach { .. } | Request::QualifyGame => unreachable!(),
        }
    }
}

async fn run(config: cli::Services, id: Identity, mesh: Option<Arc<Mesh>>) -> Result<()> {
    ensure!(
        mesh.is_some() || config.target.is_some() || config.tcp_target.is_some() || config.proxy,
        "exit has no service"
    );
    let listener = net::server(config.listen, &id)?;
    let endpoint = &listener.endpoint;
    let state = Arc::new(Server {
        budget: Budget::new(config.max_rate_bps, vec![]),
        services: Arc::new(config),
        mesh,
        token: id.token,
        sessions: Mutex::default(),
        relay: Arc::default(),
    });
    let s = state.clone();
    status::start(&state.services.stats, None, Arc::new(move || s.report()))?;
    if let Some(m) = &state.mesh {
        tokio::spawn(m.clone().maintain());
    }
    eprintln!("listening on {}", endpoint.local_addr()?);
    let limit = Arc::new(Semaphore::new(256));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let s = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok((conn, confirmed))) = timeout(Duration::from_secs(6), async {
                let mut connecting = incoming.accept()?;
                connecting.handshake_data().await?;
                connecting
                    .into_0rtt()
                    .map_err(|_| anyhow::anyhow!("incoming handshake unavailable"))
            })
            .await
            else {
                return;
            };
            if let Err(e) = s.accept(conn.clone(), confirmed).await {
                conn.close(1u32.into(), b"request failed");
                eprintln!("session refused: {e}");
            }
        });
    }
    Ok(())
}
