use crate::*;
use crate::{
    credentials::Cluster,
    mesh::Mesh,
    path::{Budget, Path},
    session::Session,
    wire::{Hello, Id, Reply, Request},
};
use parking_lot::Mutex;
use quinn::{Connection, SendStream};
use serde_json::json;
use std::{collections::HashMap, sync::Weak};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

pub mod caddy;

pub async fn standalone(args: cli::Server) -> Result<()> {
    if let Some(name) = args.webtransport_domain.as_deref() {
        ensure!(
            rustls::pki_types::DnsName::try_from(name).is_ok()
                && !name.ends_with('.')
                && !name.contains('_'),
            "expected one WebTransport DNS hostname"
        );
    }
    let token = credentials::token(&args.token_file)?;
    let tls = net::server_tls(
        &std::fs::read_to_string(args.cert)?,
        &std::fs::read_to_string(args.key)?,
    )?;
    run(args.endpoint, tls, token, None, args.webtransport_domain).await
}

pub async fn mesh(args: cli::MeshServer, tls: WebTransportTls) -> Result<()> {
    mesh::Node::validate_id(&args.id)?;
    let (cluster, identity, _lock) = Cluster::load(&args)?;
    let state = Mesh::new(&args, cluster, tls)?;
    let tls = net::server_tls(&identity.cert, &identity.key)?;
    run(args.endpoint, tls, identity.token, Some(state), None).await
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
async fn wt_send(
    session: &web_transport_quinn::Session,
    value: Reply,
) -> Result<web_transport_quinn::SendStream> {
    let data = serde_json::to_vec(&value)?;
    ensure!(data.len() <= wire::MAX_CONTROL, "control limit exceeded");
    let mut tx = session.open_uni().await?;
    tx.write_all(&data).await?;
    tx.finish()?;
    Ok(tx)
}
async fn wt_reply(session: &web_transport_quinn::Session, value: Reply) -> Result<()> {
    let tx = wt_send(session, value).await?;
    timeout(Duration::from_secs(4), tx.stopped()).await??;
    Ok(())
}
impl Server {
    fn new(config: cli::Services, token: String, mesh: Option<Arc<Mesh>>) -> Arc<Self> {
        Arc::new(Self {
            budget: Budget::new(config.max_rate_bps, vec![]),
            services: Arc::new(config),
            mesh,
            token,
            sessions: Mutex::default(),
            relay: Arc::default(),
        })
    }

    async fn webtransport(
        &self,
        conn: Connection,
        confirmed: quinn::ZeroRttAccepted,
        domain: Option<&str>,
    ) -> Result<()> {
        let hello = conn
            .handshake_data()
            .and_then(|h| h.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .context("missing TLS handshake")?;
        let name = hello.server_name.as_deref().context("missing SNI")?;
        ensure!(
            domain.is_some_and(|d| d.eq_ignore_ascii_case(name))
                || self
                    .mesh
                    .as_ref()
                    .is_some_and(|m| name == credentials::MESH_NAME
                        || name == credentials::node_name(&m.me.id)),
            "unexpected TLS name"
        );
        let req = timeout(
            Duration::from_secs(6),
            web_transport_quinn::Request::accept(conn.clone()),
        )
        .await??;
        ensure!(
            req.url
                .host_str()
                .is_some_and(|host| host.eq_ignore_ascii_case(name))
                && req.url.path() == "/transport"
                && req.url.query().is_none(),
            "wrong origin"
        );
        let request = self.authorize(&req.headers)?;
        let session = req.ok().await?;
        self.serve_session(conn, confirmed, session, request).await
    }

    fn authorize(&self, headers: &http::HeaderMap) -> Result<Request> {
        let bearer = headers
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .context("missing credential")?;

        let value = headers.get("bp-admission").context("missing admission")?;
        ensure!(value.len() <= 4096, "oversized admission");
        let request: Request = serde_json::from_slice(value.as_bytes())?;
        let valid = match &request {
            Request::Peer(_) => self
                .mesh
                .as_ref()
                .is_some_and(|m| matches(bearer, &m.cluster.membership)),
            _ => matches(bearer, &self.token),
        };
        ensure!(valid, "invalid credential");
        Ok(request)
    }

    async fn serve_session(
        &self,
        conn: Connection,
        confirmed: quinn::ZeroRttAccepted,
        session: web_transport_quinn::Session,
        mut request: Request,
    ) -> Result<()> {
        if matches!(request, Request::QualifyGame) {
            wt_send(&session, Reply::Qualified).await?;
            let data = timeout(Duration::from_secs(5), async {
                let mut rx = session.accept_uni().await?;
                Ok::<_, anyhow::Error>(rx.read_to_end(4096).await?)
            })
            .await??;
            request = serde_json::from_slice(&data)?;
            ensure!(
                matches!(request, Request::Attach { game: true, .. }),
                "expected game attach"
            );
        }
        let confirm = async {
            timeout(Duration::from_secs(6), confirmed).await?;
            ensure!(conn.close_reason().is_none(), "handshake failed");
            Ok::<_, anyhow::Error>(())
        };
        if let Request::Attach {
            group,
            game,
            route,
            standby,
        } = request
        {
            let epoch = self.reserve(group, game)?;
            wt_send(
                &session,
                Reply::Attached {
                    epoch: *epoch,
                    queue_packets: 0,
                },
            )
            .await?;
            confirm.await?;
            return self.attach(
                group,
                game,
                &epoch,
                Path::new(session, 0, "incoming".into(), route, standby, 0),
            );
        }
        confirm.await?;
        let Some(mesh) = &self.mesh else {
            return wt_reply(&session, Reply::Denied).await;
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
                wt_reply(
                    &session,
                    Reply::Members {
                        nodes: mesh.nodes(),
                        health,
                    },
                )
                .await
            }
            Request::Peer(node) => {
                mesh.update(node, true)?;
                wt_reply(
                    &session,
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
                    return wt_reply(&session, Reply::Denied).await;
                };
                let socket = relay::lease(mesh.listen, mesh.ports)?;
                wt_send(&session, Reply::Leased(socket.local_addr()?.port())).await?;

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
            Request::Attach { .. } | Request::QualifyGame => bail!("invalid control"),
        }
    }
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
        if !matches(&secret, &self.token) {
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
            wire::send(
                &mut tx,
                &Reply::Attached {
                    epoch: *epoch,
                    queue_packets: 0,
                },
            )
            .await?;
            confirm.await?;
            return self.attach(
                group,
                game,
                &epoch,
                Path::new(
                    web_transport_quinn::Session::raw(conn),
                    0,
                    "incoming".into(),
                    route,
                    standby,
                    0,
                ),
            );
        }
        reply(tx, Reply::Denied).await
    }
}

async fn run(
    binding: cli::Endpoint,
    tls: rustls::ServerConfig,
    token: String,
    mesh: Option<Arc<Mesh>>,
    domain: Option<String>,
) -> Result<()> {
    let config = binding.services;
    ensure!(
        mesh.is_some() || config.target.is_some() || config.tcp_target.is_some() || config.proxy,
        "exit has no service"
    );
    let listener = net::listen(
        net::socket(binding.listen, None)?,
        tls,
        domain.is_some() || mesh.is_some(),
    )?;
    eprintln!("listening on {}", listener.endpoint.local_addr()?);
    serve(listener, config, token, mesh, domain, binding.stats).await
}

pub(super) async fn serve(
    listener: net::Listener,
    config: cli::Services,
    token: String,
    mesh: Option<Arc<Mesh>>,
    domain: Option<String>,
    stats: cli::Stats,
) -> Result<()> {
    let endpoint = &listener.endpoint;
    let state = Server::new(config, token, mesh);
    let s = state.clone();
    status::start(&stats, None, Arc::new(move || s.report()))?;
    if let Some(m) = &state.mesh {
        tokio::spawn(m.clone().maintain());
    }
    let limit = Arc::new(Semaphore::new(256));
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let s = state.clone();
        let domain = domain.clone();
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
            let result = if domain.is_some() || s.mesh.is_some() {
                s.webtransport(conn.clone(), confirmed, domain.as_deref())
                    .await
            } else {
                s.accept(conn.clone(), confirmed).await
            };
            if let Err(e) = result {
                conn.close(1u32.into(), b"request failed");
                eprintln!("session refused: {e}");
            }
        });
    }
    Ok(())
}
