use crate::*;
use cli::Stats;
use serde_json::Value;
use std::{fs::OpenOptions, io::Write, path::PathBuf};
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub type Report = Arc<dyn Fn() -> Value + Send + Sync>;
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub fn start(config: &Stats, socket: Option<&PathBuf>, report: Report) -> Result<()> {
    if let Some(socket) = socket {
        serve(socket.clone(), report.clone())?;
    }
    if config.stats_file.is_none() && config.stats_jsonl.is_none() {
        return Ok(());
    }
    let file = config.stats_file.clone();
    let mut history = config
        .stats_jsonl
        .as_ref()
        .map(|p| OpenOptions::new().create(true).append(true).open(p))
        .transpose()?;
    let period = Duration::from_millis(config.stats_interval_ms);
    // Slow filesystems must not block the worker that is servicing packets.
    // Each long-running command owns one reporter for its whole lifetime.
    std::thread::Builder::new()
        .name("braidpath-stats".into())
        .spawn(move || {
            loop {
                let data = report().to_string();
                if let Some(path) = &file
                    && let Err(e) = credentials::save(path, data.as_bytes())
                {
                    eprintln!("status: {e}");
                }
                if let Some(f) = &mut history
                    && let Err(e) = writeln!(f, "{data}")
                {
                    eprintln!("history: {e}");
                }
                std::thread::sleep(period);
            }
        })?;
    Ok(())
}
#[cfg(unix)]
fn serve(socket: PathBuf, report: Report) -> Result<()> {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Ok(meta) = fs::symlink_metadata(&socket) {
        ensure!(meta.file_type().is_socket(), "status path is not a socket");
        match std::os::unix::net::UnixStream::connect(&socket) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(&socket)?
            }
            _ => bail!("status socket busy"),
        }
    }
    let listener = tokio::net::UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let data = report().to_string();
            let _ = timeout(Duration::from_secs(1), conn.write_all(data.as_bytes())).await;
        }
    });
    Ok(())
}
#[cfg(unix)]
pub async fn query(socket: PathBuf) -> Result<()> {
    let mut conn = tokio::net::UnixStream::connect(socket).await?.take(4 << 20);
    let mut data = String::new();
    timeout(Duration::from_secs(3), conn.read_to_string(&mut data)).await??;
    let value: Value = serde_json::from_str(&data)?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}
#[cfg(not(unix))]
fn serve(_: PathBuf, _: Report) -> Result<()> {
    bail!("use --stats-file on this system")
}
#[cfg(not(unix))]
pub async fn query(_: PathBuf) -> Result<()> {
    bail!("use --stats-file on this system")
}
