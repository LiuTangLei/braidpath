#![forbid(unsafe_code)]

mod cli;
mod client;
mod congestion;
mod credentials;
mod datagram;
mod fec;
mod mesh;
mod net;
mod path;
mod probe;
mod relay;
mod server;
mod session;
mod socks;
mod status;
mod stream;
mod wire;

pub use server::caddy::{Event, Gateway, Ingress, StreamKind};

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use cli::{Command, Options};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

/// The client supplies the same handshake policy for every HTTP/3 connection.
/// The shared CLI owns the sockets, HTTP/3 and all application traffic.
pub struct WebTransportProfile {
    pub crypto: Arc<dyn quinn::crypto::ClientConfig>,
    /// Identical TLS policy, without checking out another path's ticket.
    pub probe_crypto: Arc<dyn quinn::crypto::ClientConfig>,
    pub configure: fn(&mut quinn::TransportConfig, &mut quinn::EndpointConfig, bool) -> Result<()>,
}

pub enum WebTransportTrust<'a> {
    Origin {
        name: &'a str,
        ca: Option<&'a std::path::Path>,
    },
    /// The requested name varies per peer and is checked against this authority.
    Authority(rustls::RootCertStore),
}

pub type WebTransportTls = fn(WebTransportTrust<'_>) -> Result<WebTransportProfile>;

pub fn run_cli(tls: WebTransportTls) -> Result<()> {
    // A shared UDP socket can fill while a batch of completed stripes
    // keeps the task queue runnable. Check I/O between shorter batches.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .event_interval(13)
        .build()?
        .block_on(run(tls))
}

async fn run(tls: WebTransportTls) -> Result<()> {
    match Options::parse().command {
        Command::SelfTest => client::loopback::run(tls, None).await,
        Command::LocalProxy { port } => client::loopback::run(tls, Some(port)).await,
        Command::Init { dir, name } => credentials::init(&dir, name),
        Command::Server(args) => server::standalone(args).await,
        Command::MeshServer(args) => server::mesh(args, tls).await,
        Command::Client(args) => client::standalone(args, tls).await,
        Command::MeshClient(args) => client::fixed(args, tls).await,
        Command::ProxyClient(args) => client::proxy(args, tls).await,
        Command::Nodes(args) => client::query(args, false, tls).await,
        Command::MeshStatus(args) => client::query(args, true, tls).await,
        Command::ClientStatus { socket } => status::query(socket).await,
        Command::Relay(args) => relay::run(args).await,
        Command::Get {
            entrance,
            server_name,
            ca,
        } => net::get(entrance, server_name, ca, tls).await,
        Command::Echo { listen, ready_file } => probe::echo(listen, ready_file).await,
        Command::Probe(args) => probe::run(args).await,
        Command::Sink(args) => probe::sink(args).await,
    }
}
