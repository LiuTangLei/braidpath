use braidpath::runtime::cli::Cli;
use clap::Parser;

// Keep allocator selection local to the executable. Bulk read buffers
// frequently cross workers before an acknowledgment releases them.
#[cfg(all(target_os = "linux", target_env = "musl", target_pointer_width = "64"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    // Leave explicit process-wide tuning and its validation to Tokio.
    if std::env::var_os("TOKIO_WORKER_THREADS").is_none()
        && let Some(limit) = cli.worker_limit()
    {
        let available = std::thread::available_parallelism().map_or(1, usize::from);
        runtime.worker_threads(limit.min(available));
    }
    runtime.enable_all().build()?.block_on(run(cli))
}

async fn run(cli: Cli) -> anyhow::Result<()> {
    let (log_writer, _log_guard) = braidpath::runtime::logging::stderr();
    tracing_subscriber::fmt()
        .with_writer(log_writer)
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                // quinn-udp drops datagrams the OS refuses to send (for
                // example ENOBUFS) and warns at most once a minute.
                .unwrap_or_else(|_| "braidpath=info,quinn_udp=warn".into()),
        )
        .init();
    let summary = braidpath::runtime::stats::summary::start();
    let result = braidpath::runtime::cli::run(cli).await;
    if let Some(summary) = summary {
        summary.abort();
    }
    result
}
