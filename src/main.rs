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

use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use cli::{Command, Options};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

fn main() -> Result<()> {
    // A shared UDP socket can fill while a batch of completed stripes
    // keeps the task queue runnable. Check I/O between shorter batches.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .event_interval(13)
        .build()?
        .block_on(run())
}

async fn run() -> Result<()> {
    match Options::parse().command {
        Command::Init { dir, name } => credentials::init(&dir, name),
        Command::Server(args) => server::standalone(args).await,
        Command::MeshServer(args) => server::mesh(args).await,
        Command::Client(args) => client::standalone(args).await,
        Command::MeshClient(args) => client::fixed(args).await,
        Command::ProxyClient(args) => client::proxy(args).await,
        Command::Nodes(args) => client::query(args, false).await,
        Command::MeshStatus(args) => client::query(args, true).await,
        Command::ClientStatus { socket } => status::query(socket).await,
        Command::Relay(args) => relay::run(args).await,
        Command::Get {
            entrance,
            server_name,
            ca,
        } => net::get(entrance, server_name, ca).await,
        Command::Echo { listen, ready_file } => probe::echo(listen, ready_file).await,
        Command::Probe(args) => probe::run(args).await,
        Command::Sink(args) => probe::sink(args).await,
    }
}
