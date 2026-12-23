use crate::*;
use crate::{
    credentials::{ClientKey, MESH_NAME, node_name},
    mesh::Node,
    net::{Dialer, Opening, Uplink},
    path::{Budget, Path},
    session::Session,
    wire::{Id, Reply, Request},
};
use bytes::{BufMut, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use parking_lot::Mutex;
use quinn::Connection;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::SocketAddr,
    sync::atomic::Ordering::Relaxed,
    time::Instant,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::{JoinHandle, JoinSet},
    time::sleep,
};

async fn discover(
    dial: &Dialer,
    secret: &str,
    hosts: &[SocketAddr],
    health: bool,
) -> Result<(Vec<Node>, Option<serde_json::Value>)> {
    let mut requests = JoinSet::new();
    for &addr in hosts.iter().take(32) {
        let dial = dial.clone();
        let secret = secret.to_owned();
        requests.spawn(async move {
            let opening = dial.open(addr, MESH_NAME, &Uplink::default()).await?;
            let request = if health {
                Request::Health
            } else {
                Request::Directory
            };
            let (conn, Reply::Members { nodes, health }) =
                opening.exchange(&secret, request).await?
            else {
                bail!("bad directory reply");
            };
            conn.close(0u32.into(), b"done");
            Ok::<_, anyhow::Error>((nodes, health))
        });
    }
    let mut error = anyhow::anyhow!("no bootstrap endpoints");
    while let Some(r) = requests.join_next().await {
        match r? {
            Ok(value) => return Ok(value),
            Err(e) => error = e,
        }
    }
    Err(error)
}

pub async fn query(args: cli::Discovery, health: bool) -> Result<()> {
    let key: ClientKey = credentials::read(&args.connection_key)?;
    let dialer = Dialer::new(&key.trust, net::Traffic::Stream)?;
    let (nodes, stats) = discover(&dialer, &key.access, &args.connect, health).await?;
    credentials::directory(&args.dir)?;
    credentials::save(
        &args.dir.join("directory.json"),
        &serde_json::to_vec(&nodes)?,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"nodes":nodes,"health":stats}))?
    );
    Ok(())
}

#[derive(Clone)]
enum Network {
    Fixed {
        entrances: Vec<SocketAddr>,
        name: String,
    },
    Mesh(watch::Receiver<Vec<Node>>),
}
type Latencies = Arc<Mutex<HashMap<(String, usize), Duration>>>;
struct Setup {
    network: Network,
    key: ClientKey,
    uplinks: Vec<Uplink>,
    budget: Arc<Budget>,
    paths: usize,
    latency: Latencies,
}

impl Setup {
    fn new(network: Network, key: ClientKey, net: &cli::Network) -> Result<Self> {
        let n = net.interface.len().max(net.source_ip.len()).max(1);
        ensure!(
            n <= net.paths as usize,
            "--paths must cover the selected uplinks"
        );
        #[cfg(not(target_os = "linux"))]
        ensure!(net.interface.is_empty(), "use --source-ip on this platform");
        let uplinks = (0..n)
            .map(|group| Uplink {
                group,
                ip: net.source_ip.get(group).copied(),
                device: net.interface.get(group).cloned(),
            })
            .collect();
        let mut rates = vec![None; n];
        for group in &net.group_rate_bps {
            let (id, bps) = group.split_once(':').context("expected INDEX:BPS")?;
            let (id, bps) = (id.parse::<usize>()?, bps.parse::<u64>()?);
            ensure!(
                id < n && bps >= 8000 && rates[id].is_none(),
                "invalid or repeated uplink rate"
            );
            rates[id] = Some(bps);
        }
        ensure!(key.access.len() >= 32, "invalid access key");
        Ok(Self {
            network,
            key,
            uplinks,
            budget: Budget::new(net.rate_bps, rates),
            paths: net.paths as usize,
            latency: Arc::default(),
        })
    }
    fn mesh(d: cli::Discovery, net: &cli::Network) -> Result<Self> {
        let key: ClientKey = credentials::read(&d.connection_key)?;
        let dial = Dialer::new(&key.trust, net::Traffic::Stream)?;
        let secret = key.access.clone();
        credentials::directory(&d.dir)?;
        let file = d.dir.join("directory.json");
        let cached: Vec<Node> = if file.exists() {
            credentials::read(&file)?
        } else {
            vec![]
        };
        let (tx, rx) = watch::channel(cached);
        let setup = Self::new(Network::Mesh(rx.clone()), key, net)?;
        if setup.paths > 1 {
            tokio::spawn(rank_members(
                rx,
                setup.latency.clone(),
                setup.uplinks.clone(),
                setup.paths,
                dial.clone(),
            ));
        }
        tokio::spawn(async move {
            let mut failed = false;
            loop {
                let mut hosts = d.connect.clone();
                if failed {
                    for a in tx.borrow().iter().flat_map(Node::addresses) {
                        if !hosts.contains(&a) {
                            hosts.push(a);
                        }
                    }
                }
                match discover(&dial, &secret, &hosts, false).await {
                    Ok((members, _)) => {
                        failed = false;
                        if *tx.borrow() != members {
                            if let Err(e) =
                                credentials::save(&file, &serde_json::to_vec(&members).unwrap())
                            {
                                eprintln!("address cache: {e}");
                            }
                            tx.send_replace(members);
                        }
                    }
                    Err(e) => {
                        failed = true;
                        eprintln!("discovery: {e}");
                    }
                }
                sleep(Duration::from_secs(if failed { 1 } else { 5 })).await;
            }
        });
        Ok(setup)
    }
    fn routes(&self, exit: &str) -> Vec<Route> {
        let mut entries = Vec::new();
        match &self.network {
            Network::Fixed { entrances, name } => {
                for (i, &a) in entrances.iter().enumerate() {
                    entries.push((vec![a], name.clone(), None, format!("entrance-{i}")));
                }
            }
            Network::Mesh(rx) => {
                let members = rx.borrow();
                let Some(dest) = members.iter().find(|n| n.id == exit) else {
                    return vec![];
                };
                entries.push((
                    dest.addresses().collect(),
                    node_name(exit),
                    None,
                    format!("direct:{exit}"),
                ));
                for n in members.iter().filter(|n| n.id != exit) {
                    entries.push((
                        n.addresses().collect(),
                        node_name(exit),
                        Some(n.id.clone()),
                        format!("via:{}", n.id),
                    ));
                }
            }
        }
        let mut routes = Vec::new();
        for (addresses, name, relay, label) in entries {
            for uplink in &self.uplinks {
                let hosts: Vec<_> = addresses
                    .iter()
                    .filter(|a| uplink.ip.is_none_or(|ip| ip.is_ipv4() == a.is_ipv4()))
                    .copied()
                    .collect();
                if hosts.is_empty() {
                    continue;
                }
                routes.push(Route {
                    hosts,
                    standby: false,
                    name: name.clone(),
                    relay: relay.clone(),
                    label: label.clone(),
                    uplink: uplink.clone(),
                });
            }
        }
        if let Network::Mesh(_) = self.network {
            let times = self.latency.lock();
            routes.sort_by_key(|r| match &r.relay {
                None => 0,
                Some(id) => times
                    .get(&(id.clone(), r.uplink.group))
                    .map(|d| 1 + d.as_millis() / 5)
                    .unwrap_or(u128::MAX),
            });
        }
        routes
    }
}

// One set of authenticated latency measurements per client, shared between
// exits and modes. Probe only when there are more candidates than slots.
async fn rank_members(
    mut nodes: watch::Receiver<Vec<Node>>,
    latency: Latencies,
    uplinks: Vec<Uplink>,
    slots: usize,
    dial: Dialer,
) {
    loop {
        let members = nodes.borrow_and_update().clone();
        if members.len() * uplinks.len() > slots {
            let limit = Arc::new(Semaphore::new(12));
            let mut jobs = JoinSet::new();
            for n in members {
                for u in &uplinks {
                    for addr in n
                        .addresses()
                        .filter(|a| u.ip.is_none_or(|ip| ip.is_ipv4() == a.is_ipv4()))
                    {
                        let (id, d, u, limit) =
                            (n.id.clone(), dial.clone(), u.clone(), limit.clone());
                        jobs.spawn(async move {
                            let _permit = limit.acquire().await.ok()?;
                            let conn = d.dial(addr, &node_name(&id), &u).await.ok()?;
                            let time = conn.rtt();
                            conn.close(0u32.into(), b"sample");
                            Some(((id, u.group), time))
                        });
                    }
                }
            }
            let mut times = HashMap::new();
            while let Some(job) = jobs.join_next().await {
                if let Ok(Some((key, time))) = job {
                    let v = times.entry(key).or_insert(time);
                    *v = (*v).min(time);
                }
            }
            *latency.lock() = times;
        }
        tokio::select! {
            _ = sleep(Duration::from_secs(20)) => {},
            result = nodes.changed() => if result.is_err() { break; },
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Route {
    hosts: Vec<SocketAddr>,
    standby: bool,
    name: String,
    relay: Option<String>,
    label: String,
    uplink: Uplink,
}
impl Route {
    // A scheduling hint shared by sockets for the same route. It has
    // no role in authentication, admission or bandwidth accounting.
    fn route_id(&self) -> u64 {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut id = DefaultHasher::new();
        (&self.hosts, &self.relay, self.uplink.group).hash(&mut id);
        id.finish()
    }
    fn key(&self) -> String {
        format!("{}@{}", self.label, self.uplink.group)
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Selection {
    Single,
    First,
    Measured,
}

pub struct Link {
    exit: String,
    game: bool,
    group: Mutex<Id>,
    udp: bool,
    setup: Arc<Setup>,
    dial: Dialer,
    current: watch::Sender<Option<Arc<Session>>>,
    preferred: Mutex<HashMap<String, SocketAddr>>,
    errors: Mutex<HashMap<String, String>>,
}
impl Link {
    fn new(setup: Arc<Setup>, exit: String, game: bool, udp: bool) -> Result<Arc<Self>> {
        let traffic = if udp {
            net::Traffic::Datagram { game }
        } else if game {
            net::Traffic::Game
        } else {
            net::Traffic::Stream
        };
        let dial = Dialer::new(&setup.key.trust, traffic)?;
        let current = watch::channel(None).0;
        Ok(Arc::new(Self {
            exit,
            game,
            group: Mutex::new(rand::random()),
            udp,
            setup,
            dial,
            current,
            preferred: Mutex::default(),
            errors: Mutex::default(),
        }))
    }
    pub async fn get(&self) -> Result<Arc<Session>> {
        let mut rx = self.current.subscribe();
        timeout(Duration::from_secs(8), async {
            loop {
                if let Some(s) = rx.borrow_and_update().as_ref()
                    && !s.stop.is_cancelled()
                {
                    return Ok(s.clone());
                }
                rx.changed().await?;
            }
        })
        .await?
    }
    fn status(&self) -> serde_json::Value {
        json!({"exit":self.exit,"game":self.game,"traffic":if self.udp{"udp"}else{"tcp"},"errors":*self.errors.lock(),
            "zero_rtt":self.dial.early_data.status(),
            "session":self.current.borrow().as_ref().filter(|s|!s.stop.is_cancelled()).map(|s|s.status())})
    }

    async fn connect(
        &self,
        r: &Route,
        selection: Selection,
    ) -> Result<(Opening, Option<Connection>)> {
        let name = r
            .relay
            .as_ref()
            .map(|id| node_name(id))
            .unwrap_or_else(|| r.name.clone());
        // On dual-stack routes, try early admission only on the last
        // confirmed address. A failed attempt restores the full address race.
        let preferred = self.preferred.lock().remove(&r.key());
        let extra = match selection {
            Selection::Single => 0,
            Selection::First => 1,
            Selection::Measured => 2,
        };
        let mut probes = r
            .hosts
            .iter()
            .cycle()
            .take(r.hosts.len() + extra)
            .enumerate()
            .map(|(i, &addr)| {
                let name = &name;
                async move {
                    let opening = if selection == Selection::Measured
                        || (r.hosts.len() == 1 && i == 0)
                        || preferred == Some(addr)
                    {
                        self.dial.open(addr, name, &r.uplink).await?
                    } else {
                        Opening::ready(self.dial.dial(addr, name, &r.uplink).await?)
                    };
                    let start = Instant::now();
                    let conn = if selection == Selection::Measured {
                        let (conn, reply) = opening
                            .exchange(&self.setup.key.access, Request::QualifyGame)
                            .await?;
                        ensure!(
                            matches!(reply, Reply::Qualified),
                            "game qualification refused"
                        );
                        Opening::ready(conn)
                    } else {
                        opening
                    };
                    Ok::<_, anyhow::Error>((conn, start.elapsed()))
                }
            })
            .collect::<FuturesUnordered<_>>();
        let (mut conn, mut best) = loop {
            match probes.next().await.context("unreachable entrance")? {
                Ok(pair) => break pair,
                Err(e) if probes.is_empty() => return Err(e),
                _ => {}
            }
        };
        if selection == Selection::Measured {
            let grace = (best / 4).min(Duration::from_millis(12));
            let _ = timeout(grace, async {
                while let Some(result) = probes.next().await {
                    if let Ok((other, sample)) = result
                        && sample < best
                        && other.live()
                    {
                        conn = other;
                        best = sample;
                    }
                }
            })
            .await;
        }
        drop(probes);
        if r.relay.is_none() {
            return Ok((conn, None));
        }
        let (conn, Reply::Leased(port)) = conn
            .exchange(
                &self.setup.key.access,
                Request::Lease {
                    exit: self.exit.clone(),
                },
            )
            .await?
        else {
            bail!("no relay lease");
        };
        let host = SocketAddr::new(conn.remote_address().ip(), port);
        Ok((self.dial.open(host, &r.name, &r.uplink).await?, Some(conn)))
    }

    async fn route(&self, r: &Route, selection: Selection) -> Result<()> {
        let (conn, lease) = self.connect(r, selection).await?;
        // Once the last path is lost we cannot know which packets a still
        // running exit remembers. Never reuse that group's sequence space.
        let group = {
            let mut current = self.group.lock();
            self.current.send_if_modified(|slot| {
                if slot.as_ref().is_some_and(|s| s.stop.is_cancelled()) {
                    *current = rand::random();
                    *slot = None;
                    true
                } else {
                    false
                }
            });
            *current
        };
        let route = r.route_id();
        let request = Request::Attach {
            route,
            group,
            game: self.game,
            standby: r.standby,
        };
        let (conn, Reply::Attached { epoch }) =
            conn.exchange(&self.setup.key.access, request).await?
        else {
            bail!("no session");
        };
        if r.hosts.len() > 1 {
            self.preferred
                .lock()
                .insert(r.key(), lease.as_ref().unwrap_or(&conn).remote_address());
        }
        let path = Path::new(
            conn.clone(),
            r.uplink.group,
            r.label.clone(),
            route,
            r.standby,
        );
        let mut result = Ok(());
        {
            let current = self.group.lock();
            ensure!(*current == group, "path belongs to a retired group");
            self.current.send_modify(|slot| {
                if slot.as_ref().is_some_and(|s| s.stop.is_cancelled()) {
                    result = Err(anyhow::anyhow!("session closed during admission"));
                    return;
                }
                if slot
                    .as_ref()
                    .is_none_or(|s| s.epoch != epoch || s.stop.is_cancelled())
                {
                    if let Some(old) = slot.take() {
                        old.stop.cancel();
                    }
                    *slot = Some(Session::new(
                        epoch,
                        self.game,
                        None,
                        self.setup.budget.clone(),
                    ));
                }
                result = slot.as_ref().unwrap().attach(path.clone());
            });
        }
        result?;
        if !self.game && !self.udp && !r.standby && !self.setup.budget.limited {
            path.calibrate();
        }
        self.errors.lock().remove(&r.key());
        struct Close(Connection);
        impl Drop for Close {
            fn drop(&mut self) {
                self.0.close(0u32.into(), b"route retired");
            }
        }
        let _close = Close(conn.clone());
        let mut last = conn.stats().udp_rx.datagrams;
        let mut seen = Instant::now();
        loop {
            tokio::select! {
                _ = conn.closed() => break,
                _ = async { lease.as_ref().unwrap().closed().await }, if lease.is_some() => break,
                _ = sleep(Duration::from_millis(300)) => {
                    let now = conn.stats().udp_rx.datagrams;
                    if now != last {
                        last = now;
                        seen = Instant::now();
                    } else if seen.elapsed() > Duration::from_secs(2).max(conn.rtt() * 8) {
                        bail!("path silent");
                    } else {
                        let _ = conn.send_datagram(bytes::Bytes::from_static(&[0]));
                    }
                }
            }
        }
        Ok(())
    }

    async fn maintain(self: Arc<Self>) {
        let mut tasks = HashMap::<Route, JoinHandle<Result<()>>>::new();
        let mut retry = HashMap::<Route, (Instant, Duration)>::new();
        let mut interactive = self.game;
        loop {
            let mut desired = self.setup.routes(&self.exit);
            // Keep speculative handshakes off busy low-rate uplinks.
            // Once a normal UDP flow is active it can compare more
            // tuples. Keep those sockets instead of repeatedly retiring
            // and reopening them as sibling demand changes.
            if self.udp
                && !interactive
                && !self.setup.budget.limited
                && desired.len() < self.setup.paths.min(4)
                && let Some(s) = self.current.borrow().as_ref()
                && s.count.delivered.load(Relaxed) >= 32
            {
                let now = Instant::now();
                interactive = s
                    .paths
                    .0
                    .read()
                    .iter()
                    .any(|p| !s.budget.routes.narrow(p, now));
            }
            let limit = self
                .setup
                .paths
                .min(if interactive && !self.setup.budget.limited {
                    4
                } else {
                    2
                });
            if desired.len() < limit && (self.game || !self.setup.budget.limited) {
                let companions: Vec<_> = desired
                    .iter()
                    .filter(|r| r.relay.is_none())
                    .cycle()
                    .take(limit - desired.len())
                    .cloned()
                    .collect();
                for (i, mut companion) in companions.into_iter().enumerate() {
                    companion.label.push_str(&format!(":copy-{}", i + 1));
                    companion.standby = !self.game && !self.udp;
                    desired.push(companion);
                }
            }
            let now = Instant::now();
            retry.retain(|r, _| desired.contains(r));
            let retired: Vec<_> = tasks
                .iter()
                .filter(|(_, t)| t.is_finished())
                .map(|(r, _)| r.clone())
                .collect();
            for r in retired {
                let result = tasks.remove(&r).unwrap().await;
                let message = match result {
                    Ok(Ok(())) => "disconnected".into(),
                    Ok(Err(e)) => e.to_string(),
                    Err(e) => e.to_string(),
                };
                let previous = self.errors.lock().insert(r.key(), message);
                let delay = if previous.is_some() {
                    retry.get(&r).map_or(Duration::from_millis(500), |(_, d)| {
                        (*d * 2).min(Duration::from_secs(5))
                    })
                } else {
                    Duration::from_millis(250)
                };
                retry.insert(r, (now + delay, delay));
            }
            if !desired.is_empty() {
                self.errors
                    .lock()
                    .retain(|key, _| desired.iter().any(|r| r.key() == *key));
                let mut candidates: Vec<_> = desired
                    .iter()
                    .filter(|r| retry.get(*r).is_none_or(|(at, _)| *at <= now))
                    .collect();
                // A failed route becoming eligible for retry must not evict
                // the only working path. Fill spare slots with retries.
                candidates.sort_by_key(|r| {
                    (
                        retry.contains_key(*r) && !tasks.contains_key(*r),
                        r.relay.is_some(),
                    )
                });
                candidates.truncate(self.setup.paths);
                // A temporary handshake does not occupy an authenticated
                // path slot. Bound concurrent dials even when every slot is
                // filled by a different entrance.
                let race =
                    !self.setup.budget.limited && self.setup.paths > 1 && candidates.len() <= 4;
                tasks.retain(|r, t| {
                    if candidates.contains(&r) {
                        true
                    } else {
                        t.abort();
                        false
                    }
                });
                for (position, r) in candidates.into_iter().enumerate() {
                    if tasks.contains_key(r) {
                        continue;
                    }
                    let selection = if !race || r.hosts.len() != 1 || r.relay.is_some() {
                        Selection::Single
                    } else if self.game && position != 0 {
                        Selection::Measured
                    } else {
                        Selection::First
                    };
                    let link = self.clone();
                    let route = r.clone();
                    tasks.insert(
                        route.clone(),
                        tokio::spawn(async move { link.route(&route, selection).await }),
                    );
                }
            }
            sleep(Duration::from_millis(200)).await;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Tcp,
    Udp,
    Socks,
}
struct Binding {
    exit: String,
    addr: SocketAddr,
    kind: Kind,
    game: bool,
}
fn bindings(f: &cli::Forward, exit: &str, proxy: Option<SocketAddr>) -> Vec<Binding> {
    [
        (f.listen, Kind::Udp),
        (f.tcp_listen, Kind::Tcp),
        (proxy, Kind::Socks),
    ]
    .into_iter()
    .filter_map(|(addr, kind)| {
        Some(Binding {
            exit: exit.into(),
            addr: addr?,
            kind,
            game: f.game_mode,
        })
    })
    .collect()
}
fn named(value: &str) -> Result<(String, SocketAddr)> {
    let (id, addr) = value.split_once('=').context("expected EXIT=IP:PORT")?;
    ensure!(!id.is_empty(), "empty exit");
    Ok((id.into(), addr.parse()?))
}
pub async fn proxy(args: cli::Proxy) -> Result<()> {
    let mut listeners = Vec::<Binding>::new();
    for (game, start, exits, specific) in [
        (false, args.listen, args.exit, args.socks5),
        (true, args.game_listen, args.game_exit, args.game_socks5),
    ] {
        for (i, exit) in exits.into_iter().enumerate() {
            let mut addr = start;
            if start.port() != 0 {
                addr.set_port(
                    addr.port()
                        .checked_add(i.try_into()?)
                        .context("port overflow")?,
                );
            }
            listeners.push(Binding {
                exit,
                addr,
                kind: Kind::Socks,
                game,
            });
        }
        for pair in specific {
            let (exit, addr) = named(&pair)?;
            if let Some(b) = listeners
                .iter_mut()
                .find(|b| b.exit == exit && b.game == game)
            {
                b.addr = addr;
            } else {
                listeners.push(Binding {
                    exit,
                    addr,
                    kind: Kind::Socks,
                    game,
                });
            }
        }
    }
    for pair in args.tcp_forward {
        let (exit, addr) = named(&pair)?;
        ensure!(addr.ip().is_loopback(), "proxy forwards require loopback");
        listeners.push(Binding {
            exit,
            addr,
            kind: Kind::Tcp,
            game: false,
        });
    }
    serve(
        Setup::mesh(args.discovery, &args.net)?,
        listeners,
        &args.net,
    )
    .await
}
pub async fn fixed(args: cli::MeshClient) -> Result<()> {
    let listeners = bindings(&args.forward, &args.exit, None);
    let net = &args.forward.net;
    serve(Setup::mesh(args.discovery, net)?, listeners, net).await
}
pub async fn standalone(args: cli::Client) -> Result<()> {
    let listeners = bindings(&args.forward, "standalone", args.proxy_listen);
    let net = &args.forward.net;
    let config = Setup::new(
        Network::Fixed {
            entrances: args.entrance,
            name: args.server_name,
        },
        ClientKey {
            trust: fs::read_to_string(args.ca)?,
            access: credentials::token(&args.token_file)?,
        },
        net,
    )?;
    serve(config, listeners, net).await
}
async fn serve(setup: Setup, listeners: Vec<Binding>, net: &cli::Network) -> Result<()> {
    ensure!(
        (1..=16).contains(&listeners.len()),
        "configure 1–16 listeners"
    );
    ensure!(
        listeners
            .iter()
            .map(|b| &b.exit)
            .collect::<HashSet<_>>()
            .len()
            <= 8,
        "up to eight exits"
    );
    let setup = Arc::new(setup);
    let mut links = std::collections::BTreeMap::new();
    let mut bound = vec![];
    let mut servers = JoinSet::new();
    let permits = Arc::new(Semaphore::new(1024));
    for binding in listeners {
        let Binding {
            exit,
            addr,
            kind,
            game,
        } = binding;
        Node::validate_id(&exit)?;
        ensure!(
            kind != Kind::Socks || addr.ip().is_loopback(),
            "SOCKS requires a loopback listener"
        );
        // QUIC's stream congestion window may be entirely occupied by
        // a bulk write. Keep UDP off that window in both directions. The
        // two lanes still share the client and server rate budgets.
        let mut link_for = |udp: bool| -> Result<Arc<Link>> {
            use std::collections::btree_map::Entry;
            Ok(match links.entry((exit.clone(), game, udp)) {
                Entry::Occupied(o) => o.into_mut(),
                Entry::Vacant(v) => v.insert(Link::new(setup.clone(), exit.clone(), game, udp)?),
            }
            .clone())
        };
        let addr = if kind == Kind::Udp {
            let udp = net::udp(addr)?;
            let local = udp.local_addr()?;
            servers.spawn(fixed_udp(udp, link_for(true)?));
            local
        } else {
            let tcp = TcpListener::bind(addr).await?;
            let local = tcp.local_addr()?;
            let datagrams = if kind == Kind::Socks {
                Some(link_for(true)?)
            } else {
                None
            };
            servers.spawn(accept(tcp, link_for(false)?, datagrams, permits.clone()));
            local
        };
        eprintln!(
            "{kind:?} {addr} -> {exit} ({})",
            if game { "game" } else { "default" }
        );
        bound.push(json!({"exit":exit,"address":addr,"kind":format!("{kind:?}"),"game":game}));
    }
    for link in links.values() {
        tokio::spawn(link.clone().maintain());
    }
    status::start(
        &net.stats,
        net.status_socket.as_ref(),
        Arc::new(move || {
            json!({"version":env!("CARGO_PKG_VERSION"),"unix_ms":status::now_ms(),"listeners":bound,
            "links":links.values().map(|l|l.status()).collect::<Vec<_>>()})
        }),
    )?;
    servers.join_next().await.context("no listeners")??
}
async fn accept(
    listener: TcpListener,
    link: Arc<Link>,
    datagrams: Option<Arc<Link>>,
    permits: Arc<Semaphore>,
) -> Result<()> {
    loop {
        let (tcp, _) = listener.accept().await?;
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue;
        };
        let link = link.clone();
        let datagrams = datagrams.clone();
        tokio::spawn(async move {
            let _hold = permit;
            if let Some(udp) = datagrams {
                return socks::handle(tcp, &link, &udp).await;
            }
            tcp.set_nodelay(true)?;
            let session = link.get().await?;
            stream::fixed(&session, tcp).await
        });
    }
}

async fn fixed_udp(socket: tokio::net::UdpSocket, link: Arc<Link>) -> Result<()> {
    let socket = Arc::new(socket);
    let mut flows = HashMap::new();
    let mut jobs = JoinSet::new();
    let mut current = None;
    let mut buf = [0; datagram::MAX_UDP + 1];
    let mut reap = tokio::time::interval(Duration::from_secs(10));
    loop {
        let (n, peer) = tokio::select! {
            received = crate::net::recv_shared(&socket, &mut buf) => received?,
            _ = reap.tick() => {
                if let Some(s) = link.current.borrow().as_ref() {
                    flows.retain(|_, (id, time): &mut (u64, Instant)| {
                        if time.elapsed() > Duration::from_secs(90) {
                            s.dgrams.remove(*id);
                            return false;
                        }
                        true
                    });
                }
                continue;
            }
            _ = jobs.join_next(), if !jobs.is_empty() => continue,
        };
        let start = Instant::now();
        let Some(s) = link
            .current
            .borrow()
            .clone()
            .filter(|s| !s.stop.is_cancelled())
        else {
            continue;
        };
        if n > datagram::MAX_UDP {
            s.count.rejected.fetch_add(1, Relaxed);
            continue;
        }
        if current != Some(s.epoch) {
            current = Some(s.epoch);
            flows.clear();
        }
        let id = if let Some(&(id, _)) = flows.get(&peer) {
            id
        } else {
            let id = rand::random();
            let Ok(mut rx) = s.dgrams.local(id, socket.clone(), peer) else {
                s.count.rejected.fetch_add(1, Relaxed);
                continue;
            };
            let socket = socket.clone();
            let session = s.clone();
            jobs.spawn(async move {
                loop {
                    tokio::select! {
                        _ = session.stop.cancelled() => break,
                        response = rx.recv() => {
                            let Some(data) = response else { break };
                            if socket.send_to(&data, peer).await.is_err() {
                                session.count.expired.fetch_add(1, Relaxed);
                            }
                        }
                    }
                }
            });
            id
        };
        flows.insert(peer, (id, start));
        let mut frame = BytesMut::with_capacity(n + 1);
        frame.put_u8(0);
        frame.extend_from_slice(&buf[..n]);
        if !s.send_datagram(id, frame.freeze(), start) {
            s.count.expired.fetch_add(1, Relaxed);
        }
    }
}
