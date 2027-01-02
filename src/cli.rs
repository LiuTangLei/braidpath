use clap::{Args, Parser, Subcommand, ValueEnum};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

#[derive(Parser)]
#[command(
    name = "braidpath",
    version,
    about,
    // Keep the release identity contiguous for cross-platform package checks.
    // LLVM can otherwise embed the help string in separate x86 instructions.
    after_help = std::hint::black_box(option_env!("BRAIDPATH_CLIENT_BUILD").unwrap_or("BraidPath build from source"))
)]
pub struct Options {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Test encrypted TCP and UDP forwarding on loopback, then exit
    SelfTest,
    /// Try SOCKS5 and HTTP CONNECT with a temporary exit on this computer
    LocalProxy {
        /// Bind only to 127.0.0.1. Use 0 to choose a free port
        #[arg(long, default_value_t = 11080)]
        port: u16,
    },
    /// Create a server identity. Give clients only ca.pem and token
    Init {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long, default_value = "localhost")]
        name: String,
    },
    /// Run a standalone exit
    Server(Server),
    /// Bind local sockets and connect to one exit via one or more entrances
    Client(Client),
    /// Run a mesh member, creating the cluster on first start unless joining
    MeshServer(MeshServer),
    /// Choose a mesh exit for fixed forwarding
    MeshClient(MeshClient),
    /// Offer SOCKS5 TCP/UDP, HTTP CONNECT and fixed TCP forwarding on loopback
    ProxyClient(Proxy),
    /// Discover mesh members and services
    Nodes(Discovery),
    /// Read authenticated service and session health
    MeshStatus(Discovery),
    /// Inspect a local client's listeners, path measurements and usage
    ClientStatus {
        #[arg(long)]
        socket: PathBuf,
    },
    /// Relay opaque packets to a single exit for allowed source addresses
    Relay(Relay),
    /// Retrieve the public HTTP/3 status page
    Get {
        #[arg(long)]
        entrance: SocketAddr,
        #[arg(long)]
        server_name: String,
        #[arg(long)]
        ca: PathBuf,
    },
    /// Echo UDP for finite measurements
    Echo {
        #[arg(long, default_value = "127.0.0.1:9000")]
        listen: SocketAddr,
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
    /// Finite UDP echo, forward or reverse test
    Probe(Probe),
    /// One peer for a directional test
    Sink(Sink),
}

#[derive(Args, Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Services {
    /// Fixed UDP destination
    #[arg(long)]
    pub target: Option<SocketAddr>,
    /// Fixed TCP destination
    #[arg(long)]
    pub tcp_target: Option<SocketAddr>,
    /// Permit clients to request public TCP/UDP destinations
    #[arg(long)]
    pub proxy: bool,
    /// Explicitly allow non-public unicast destinations for proxy requests
    #[arg(long, requires = "proxy")]
    pub proxy_allow_private: bool,
    /// Aggregate outbound payload ceiling in bits/s (automatic if omitted)
    #[arg(long,value_parser=clap::value_parser!(u64).range(8000..))]
    pub max_rate_bps: Option<u64>,
}

#[derive(Args)]
pub struct Endpoint {
    #[arg(long)]
    pub listen: SocketAddr,
    #[command(flatten)]
    pub services: Services,
    #[command(flatten)]
    pub stats: Stats,
}

#[derive(Args)]
pub struct Server {
    /// Serve a dedicated HTTP/3 WebTransport origin for this DNS name.
    #[arg(long)]
    pub webtransport_domain: Option<String>,
    #[command(flatten)]
    pub endpoint: Endpoint,
    #[arg(long)]
    pub cert: PathBuf,
    #[arg(long)]
    pub key: PathBuf,
    #[arg(long)]
    pub token_file: PathBuf,
}

#[derive(Args)]
pub struct MeshServer {
    #[command(flatten)]
    pub endpoint: Endpoint,
    #[arg(long)]
    pub dir: PathBuf,
    #[arg(long)]
    pub id: String,
    #[arg(long)]
    pub advertise: SocketAddr,
    #[arg(long)]
    pub advertise_alternate: Option<SocketAddr>,
    #[arg(long)]
    pub join: Vec<SocketAddr>,
    #[arg(long)]
    pub join_key: Option<PathBuf>,
    /// UDP ports reserved for authenticated relay leases
    #[arg(long, default_value = "44400-44463")]
    pub relay_ports: String,
}

#[derive(Args, Default)]
pub struct Stats {
    #[arg(long)]
    pub stats_file: Option<PathBuf>,
    #[arg(long)]
    pub stats_jsonl: Option<PathBuf>,
    #[arg(long, default_value_t=1000,value_parser=clap::value_parser!(u64).range(100..))]
    pub stats_interval_ms: u64,
}

#[derive(Args)]
pub struct Discovery {
    #[arg(long, required = true)]
    pub connect: Vec<SocketAddr>,
    #[arg(long)]
    pub connection_key: PathBuf,
    /// Directory for authenticated address hints
    #[arg(long)]
    pub dir: PathBuf,
}

#[derive(Args)]
pub struct Network {
    /// Maximum paths per exit, mode and traffic type (TCP or UDP)
    #[arg(long,default_value_t=4,value_parser=clap::value_parser!(u8).range(1..=8))]
    pub paths: u8,
    /// Local source addresses, one per uplink
    #[arg(long)]
    pub source_ip: Vec<IpAddr>,
    /// Bind by device name on Linux or macOS, one per uplink
    #[arg(long, conflicts_with = "source_ip")]
    pub interface: Vec<String>,
    /// Shared outbound payload ceiling for this client, bits/s
    #[arg(long,value_parser=clap::value_parser!(u64).range(8000..))]
    pub rate_bps: Option<u64>,
    /// Per-uplink payload ceiling, e.g. 0:10000000 (index:bits/s)
    #[arg(long)]
    pub group_rate_bps: Vec<String>,
    #[arg(long)]
    pub status_socket: Option<PathBuf>,
    #[command(flatten)]
    pub stats: Stats,
}

#[derive(Args)]
pub struct Forward {
    /// Local fixed UDP port
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    /// Local fixed TCP port
    #[arg(long)]
    pub tcp_listen: Option<SocketAddr>,
    /// Optimize for timely delivery with redundant, expiring datagrams
    #[arg(long)]
    pub game_mode: bool,
    #[command(flatten)]
    pub net: Network,
}

#[derive(Args)]
pub struct Client {
    /// Connect using WebTransport over HTTP/3.
    #[arg(long)]
    pub webtransport: bool,
    #[command(flatten)]
    pub forward: Forward,
    #[arg(long, required = true)]
    pub entrance: Vec<String>,
    #[arg(long)]
    pub server_name: String,
    /// Trust this PEM bundle, or pin a short-lived WebTransport leaf. WebTransport defaults to public roots.
    #[arg(long, required_unless_present = "webtransport")]
    pub ca: Option<PathBuf>,
    #[arg(long)]
    pub token_file: PathBuf,
    #[arg(long)]
    pub proxy_listen: Option<SocketAddr>,
}

#[derive(Args)]
pub struct MeshClient {
    #[command(flatten)]
    pub discovery: Discovery,
    #[command(flatten)]
    pub forward: Forward,
    #[arg(long)]
    pub exit: String,
}

#[derive(Args)]
pub struct Proxy {
    #[command(flatten)]
    pub discovery: Discovery,
    #[command(flatten)]
    pub net: Network,
    /// Assign one default SOCKS5 / HTTP CONNECT port per exit
    #[arg(long)]
    pub exit: Vec<String>,
    #[arg(long, default_value = "127.0.0.1:1080")]
    pub listen: SocketAddr,
    /// Assign one Game SOCKS5 / HTTP CONNECT port per exit
    #[arg(long)]
    pub game_exit: Vec<String>,
    #[arg(long, default_value = "127.0.0.1:1090")]
    pub game_listen: SocketAddr,
    /// Explicit listener, EXIT=IP:PORT
    #[arg(long)]
    pub socks5: Vec<String>,
    /// Explicit Game listener, EXIT=IP:PORT
    #[arg(long)]
    pub game_socks5: Vec<String>,
    /// Forward to a fixed TCP target, EXIT=IP:PORT
    #[arg(long)]
    pub tcp_forward: Vec<String>,
}

#[derive(Args)]
pub struct Relay {
    #[arg(long)]
    pub listen: SocketAddr,
    #[arg(long)]
    pub target: SocketAddr,
    #[arg(long, required = true)]
    pub allow_source: Vec<IpAddr>,
    #[arg(long,value_parser=clap::value_parser!(u64).range(8000..))]
    pub rate_bps: Option<u64>,
    #[command(flatten)]
    pub stats: Stats,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Mode {
    Echo,
    Send,
    Receive,
}
#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Role {
    Receive,
    ReverseSource,
}
#[derive(Args)]
pub struct Probe {
    #[arg(long)]
    pub target: SocketAddr,
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    #[arg(long, value_enum, default_value = "echo")]
    pub mode: Mode,
    #[command(flatten)]
    pub test: Workload,
}
#[derive(Args)]
pub struct Sink {
    #[arg(long, default_value = "127.0.0.1:9000")]
    pub listen: SocketAddr,
    #[arg(long, value_enum, default_value = "receive")]
    pub role: Role,
    #[arg(long)]
    pub ready_file: Option<PathBuf>,
    #[command(flatten)]
    pub test: Workload,
}
#[derive(Args)]
pub struct Workload {
    #[arg(long,default_value_t=1000,value_parser=clap::value_parser!(u32).range(1..=1000000))]
    pub count: u32,
    #[arg(long,default_value_t=1000,value_parser=clap::value_parser!(u16).range(24..=4096))]
    pub size: u16,
    #[arg(long,default_value_t=200,value_parser=clap::value_parser!(u32).range(1..=1000000))]
    pub pps: u32,
    #[arg(long, default_value_t = 250)]
    pub deadline_ms: u32,
    #[arg(long,default_value_t=3000,value_parser=clap::value_parser!(u64).range(1..=60000))]
    pub drain_ms: u64,
    #[arg(long,default_value_t=5000,value_parser=clap::value_parser!(u64).range(1..=600000))]
    pub startup_timeout_ms: u64,
    #[arg(long)]
    pub run_id: Option<String>,
    #[arg(long,default_value="braidpath",value_parser=["raw-udp","braidpath"])]
    pub transport: String,
    #[arg(long)]
    pub result_file: Option<PathBuf>,
    #[arg(long)]
    pub samples_file: Option<PathBuf>,
}
