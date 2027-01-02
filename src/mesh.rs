use crate::*;
use crate::{
    credentials::{self, Cluster, MESH_NAME},
    net::{Dialer, Uplink},
    wire::{Reply, Request},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    time::Instant,
};
use tokio::task::JoinSet;

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct Node {
    pub id: String,
    pub address: SocketAddr,
    pub alternate: Option<SocketAddr>,
    pub incarnation: u64,
    pub udp: bool,
    pub tcp: bool,
    pub proxy: bool,
}
impl Node {
    pub fn addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        std::iter::once(self.address).chain(self.alternate)
    }
    pub fn validate_id(id: &str) -> Result<()> {
        ensure!(
            !id.is_empty()
                && id.len() <= 31
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b)),
            "invalid node ID"
        );
        Ok(())
    }
    fn validate(&self) -> Result<()> {
        Self::validate_id(&self.id)?;
        ensure!(
            self.addresses()
                .all(|a| !a.ip().is_unspecified() && !a.ip().is_multicast() && a.port() != 0),
            "invalid advertised address"
        );
        if let Some(alt) = self.alternate {
            ensure!(
                alt.is_ipv4() != self.address.is_ipv4(),
                "alternate must use the other IP family"
            );
        }
        Ok(())
    }
}

pub struct Mesh {
    pub me: Node,
    pub listen: SocketAddr,
    pub ports: (u16, u16),
    pub cluster: Cluster,
    peers: Mutex<HashMap<String, (Node, Option<Instant>)>>,
    seeds: Vec<SocketAddr>,
    file: PathBuf,
    dialer: Dialer,
}

fn fresh(seen: Option<Instant>) -> bool {
    seen.is_some_and(|t| t.elapsed() < Duration::from_secs(20))
}

impl Mesh {
    pub fn new(
        args: &cli::MeshServer,
        cluster: Cluster,
        tls: WebTransportTls,
    ) -> Result<Arc<Self>> {
        let (start, end) = args
            .relay_ports
            .split_once('-')
            .context("expected PORT-PORT")?;
        let ports = (start.parse::<u16>()?, end.parse::<u16>()?);
        ensure!(
            ports.0 > 0 && ports.1 >= ports.0 && ports.1 - ports.0 < 1024,
            "invalid port range"
        );
        let services = &args.endpoint.services;
        let mut me = Node {
            id: args.id.clone(),
            address: args.advertise,
            alternate: args.advertise_alternate,
            incarnation: 1,
            udp: services.target.is_some(),
            tcp: services.tcp_target.is_some(),
            proxy: services.proxy,
        };
        me.validate()?;
        let self_file = args.dir.join("node.json");
        if self_file.exists() {
            let saved: Node = credentials::read(&self_file)?;
            ensure!(saved.id == me.id, "node ID belongs to another directory");
            me.incarnation = saved.incarnation
                + u64::from(saved.address != me.address || saved.alternate != me.alternate);
        }
        credentials::save(&self_file, &serde_json::to_vec(&me)?)?;
        let file = args.dir.join("peers.json");
        let saved: Vec<Node> = if file.exists() {
            credentials::read(&file)?
        } else {
            vec![]
        };
        let peers = saved
            .into_iter()
            .take(31)
            .map(|n| (n.id.clone(), (n, None)))
            .collect();
        let dialer = Dialer::chrome(
            &net::peer_profile(tls, &cluster.client.trust)?,
            net::Traffic::Stream,
        )?;
        Ok(Arc::new(Self {
            me,
            listen: args.endpoint.listen,
            ports,
            cluster,
            peers: Mutex::new(peers),
            seeds: args.join.clone(),
            file,
            dialer,
        }))
    }

    pub fn nodes(&self) -> Vec<Node> {
        let mut result = vec![self.me.clone()];
        result.extend(
            self.peers
                .lock()
                .values()
                .filter(|(_, seen)| fresh(*seen))
                .map(|(n, _)| n.clone()),
        );
        result[1..].sort_by(|a, b| a.id.cmp(&b.id));
        result
    }

    pub fn update(&self, node: Node, direct: bool) -> Result<()> {
        node.validate()?;
        if node.id == self.me.id {
            ensure!(node == self.me, "duplicate node ID");
            return Ok(());
        }
        let mut table = self.peers.lock();
        if let Some((old, seen)) = table.get_mut(&node.id) {
            if old.incarnation > node.incarnation {
                return Ok(());
            }
            if old == &node {
                if direct {
                    *seen = Some(Instant::now());
                }
                return Ok(());
            }
            if old.incarnation == node.incarnation
                && (!direct || (old.address != node.address && fresh(*seen)))
            {
                return Ok(());
            }
        }
        let overlap = |a: &Node| {
            a.addresses()
                .any(|addr| node.addresses().any(|own| own == addr))
        };
        ensure!(
            !overlap(&self.me)
                && !table
                    .values()
                    .any(|(n, t)| n.id != node.id && fresh(*t) && overlap(n)),
            "address in use"
        );
        if !table.contains_key(&node.id) && table.len() >= 31 {
            let id = table
                .iter()
                .filter(|(_, (_, seen))| !fresh(*seen))
                .min_by_key(|(_, (_, seen))| *seen)
                .map(|(id, _)| id.clone())
                .context("cluster full")?;
            table.remove(&id);
        }
        table.insert(node.id.clone(), (node, direct.then(Instant::now)));
        let hints = table.values().map(|(n, _)| n).collect::<Vec<_>>();
        credentials::save(&self.file, &serde_json::to_vec(&hints)?)
    }

    async fn exchange(&self, remote: SocketAddr) -> Result<()> {
        // Only offer early SETTINGS under a recently confirmed peer's own
        // name. The bootstrap SNI is shared by every node in the cluster.
        let known = self
            .peers
            .lock()
            .values()
            .find(|(n, seen)| fresh(*seen) && n.addresses().any(|a| a == remote))
            .map(|(n, _)| credentials::node_name(&n.id));
        let name = known.as_deref().unwrap_or(MESH_NAME);
        let uplink = Uplink::default();
        let opening = if known.is_some() {
            self.dialer.open(remote, name, &uplink).await?
        } else {
            net::Opening::ready(self.dialer.dial(remote, name, &uplink).await?)
        };
        let (conn, reply) = opening
            .transport(
                name,
                &self.cluster.membership,
                Request::Peer(self.me.clone()),
            )
            .await?;
        if let Reply::Members { nodes, .. } = reply {
            for (i, n) in nodes.into_iter().enumerate() {
                let _ = self.update(n, i == 0);
            }
        }
        conn.close(0, b"done");
        Ok(())
    }
    pub async fn maintain(self: Arc<Self>) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let mut targets: HashSet<_> = self.seeds.iter().copied().collect();
            targets.extend(self.peers.lock().values().flat_map(|(n, _)| n.addresses()));
            let mut requests = JoinSet::new();
            for addr in targets {
                let mesh = self.clone();
                requests.spawn(async move {
                    let _ = timeout(Duration::from_secs(4), mesh.exchange(addr)).await;
                });
            }
            while requests.join_next().await.is_some() {}
        }
    }
}
