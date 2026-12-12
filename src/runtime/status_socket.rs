//! Lightweight read-only local status socket for on-demand client diagnostics.
use crate::runtime::stats;
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(unix)]
use anyhow::{Context, bail, ensure};
#[cfg(unix)]
use std::{
    os::unix::fs::{FileTypeExt, PermissionsExt},
    time::Duration,
};
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::Semaphore,
    task::JoinHandle,
    time::timeout,
};

#[cfg(unix)]
const MAX_READERS: usize = 4;
#[cfg(unix)]
const IO_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(unix)]
const MAX_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;

pub(crate) struct Guard {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    task: JoinHandle<()>,
}

#[cfg(unix)]
impl Drop for Guard {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Bind an owner-only Unix domain socket that serves one bounded JSON snapshot
/// per connection, with zero background work while idle.
pub(crate) fn spawn(path: PathBuf, render: Arc<dyn Fn() -> Value + Send + Sync>) -> Result<Guard> {
    #[cfg(not(unix))]
    {
        let _ = (path, render);
        anyhow::bail!("--status-socket is only supported on Unix platforms");
    }
    #[cfg(unix)]
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("create status socket dir {}", parent.display()))?;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_socket() {
                    std::fs::remove_file(&path).with_context(|| {
                        format!("remove stale status socket {}", path.display())
                    })?;
                } else {
                    bail!(
                        "refusing to overwrite non-socket status path {}",
                        path.display()
                    );
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("inspect status socket path {}", path.display()));
            }
        }
        let listener = UnixListener::bind(&path)
            .with_context(|| format!("bind status socket {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 status socket {}", path.display()))?;
        tracing::info!(path = %path.display(), "client status socket ready");
        let permits = Arc::new(Semaphore::new(MAX_READERS));
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let render = render.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut payload = match serde_json::to_vec(&render()) {
                        Ok(bytes) => bytes,
                        Err(_) => return,
                    };
                    payload.push(b'\n');
                    let _ = timeout(IO_TIMEOUT, async {
                        let _ = stream.write_all(&payload).await;
                        let _ = stream.shutdown().await;
                    })
                    .await;
                });
            }
        });
        Ok(Guard { path, task })
    }
}

pub(crate) async fn query(path: &Path) -> Result<Value> {
    #[cfg(not(unix))]
    {
        let _ = path;
        anyhow::bail!("client-status is only supported on Unix platforms");
    }
    #[cfg(unix)]
    {
        let stream = timeout(IO_TIMEOUT, UnixStream::connect(path))
            .await
            .with_context(|| format!("timed out connecting to {}", path.display()))?
            .with_context(|| format!("connect status socket {}", path.display()))?;
        let mut buf = Vec::new();
        timeout(
            IO_TIMEOUT,
            stream.take(MAX_RESPONSE_BYTES + 1).read_to_end(&mut buf),
        )
        .await
        .with_context(|| format!("timed out reading status from {}", path.display()))?
        .with_context(|| format!("read status from {}", path.display()))?;
        ensure!(
            buf.len() as u64 <= MAX_RESPONSE_BYTES,
            "client status response exceeded {MAX_RESPONSE_BYTES} bytes"
        );
        serde_json::from_slice(&buf).context("parse client status JSON")
    }
}

// Do not copy previous generations, feedback histories or record ID windows
// into a live client query. The full statistics report still includes them.
#[derive(serde::Serialize)]
struct LivePath {
    session_id: String,
    path_id: u8,
    direction: String,
    authenticated: bool,
    local_socket: Option<String>,
    peer_socket: String,
    rtt_ms: f64,
    min_rtt_ms: f64,
    cwnd_bytes: u64,
    pacing_rate_bps: Option<u64>,
    probing_rtt: bool,
    sent_packets: u64,
    lost_packets: u64,
    congestion_events: u64,
    udp_bytes_tx: u64,
    udp_bytes_rx: u64,
    stream_frame_bytes_tx: u64,
    http_datagram_frame_bytes_tx: u64,
    stream_send_buffer_bytes: u64,
    stream_unsent_bytes: u64,
    http_datagram_frames_pending: u64,
    reconnect_attempts: u64,
    reconnect_successes: u64,
    reconnect_failures: u64,
    rotation_attempts: u64,
    rotation_successes: u64,
    udp_datagrams_tx: u64,
    udp_datagrams_rx: u64,
    udp_io_operations_tx: u64,
    udp_io_operations_rx: u64,
}

impl From<&stats::Path> for LivePath {
    fn from(path: &stats::Path) -> Self {
        Self {
            session_id: path.session_id.clone(),
            path_id: path.path_id,
            direction: path.sending_direction.clone(),
            authenticated: path.authenticated,
            local_socket: path.local_socket.clone(),
            peer_socket: path.peer_socket.clone(),
            rtt_ms: path.quinn.smoothed_rtt_ms,
            min_rtt_ms: path.quinn.min_rtt_ms,
            cwnd_bytes: path.quinn.congestion_window_bytes,
            pacing_rate_bps: path.quinn.pacing_rate_bps,
            probing_rtt: path.quinn.native_rtt_probe,
            sent_packets: path.quinn.sent_packets,
            lost_packets: path.quinn.lost_packets,
            congestion_events: path.quinn.congestion_events,
            udp_bytes_tx: path.quinn.udp_bytes_tx,
            udp_bytes_rx: path.quinn.udp_bytes_rx,
            stream_frame_bytes_tx: path.quinn.stream_frame_bytes_tx,
            http_datagram_frame_bytes_tx: path.quinn.http_datagram_frame_bytes_tx,
            stream_send_buffer_bytes: path.quinn.stream_send_buffer_bytes,
            stream_unsent_bytes: path.quinn.stream_unsent_bytes,
            http_datagram_frames_pending: path.quinn.http_datagram_frames_pending,
            reconnect_attempts: path.reconnect_attempts,
            reconnect_successes: path.reconnect_successes,
            reconnect_failures: path.reconnect_failures,
            rotation_attempts: path.rotation_attempts,
            rotation_successes: path.rotation_successes,
            udp_datagrams_tx: path.quinn.udp_datagrams_tx,
            udp_datagrams_rx: path.quinn.udp_datagrams_rx,
            udp_io_operations_tx: path.quinn.udp_io_operations_tx,
            udp_io_operations_rx: path.quinn.udp_io_operations_rx,
        }
    }
}

pub(crate) fn metrics_summary(metrics: &stats::Metrics) -> Value {
    use std::collections::BTreeMap;
    let (ready, configured_paths, elapsed_ms, paths, tcp_streams, recent_events) = metrics
        .read_live(|state, elapsed_ms| {
            let paths: Vec<_> = state.paths.values().map(LivePath::from).collect();
            let mut tcp_streams = BTreeMap::new();
            for (sid, dirs) in &state.sessions {
                let by_dir: BTreeMap<_, _> = dirs
                    .iter()
                    .filter_map(|(dir, value)| value.tcp_streams.clone().map(|s| (dir.clone(), s)))
                    .collect();
                if !by_dir.is_empty() {
                    tcp_streams.insert(sid.clone(), by_dir);
                }
            }
            let events: Vec<_> = state
                .connection_events
                .iter()
                .rev()
                .take(8)
                .cloned()
                .collect();
            (
                state.ready,
                state.configured_paths,
                elapsed_ms,
                paths,
                tcp_streams,
                events,
            )
        });
    json!({
        "ready": ready,
        "configured_paths": configured_paths,
        "active_paths": paths.iter().filter(|p| p.authenticated).count(),
        "elapsed_ms": elapsed_ms,
        "paths": paths,
        "tcp_streams": tcp_streams,
        "recent_connection_events": recent_events,
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn live_summary_keeps_session_directions_and_current_path_counters() {
        let metrics = stats::Metrics::new("client");
        metrics.readiness(true, 2);
        metrics
            .scope("session", stats::FORWARD)
            .update(|direction| {
                direction.tcp_streams = Some(crate::runtime::stream::Snapshot {
                    opened: 3,
                    ..Default::default()
                });
            });
        metrics.scope("empty", stats::RETURN).update(|_| {});
        metrics.state(|state| {
            let path = state.paths.entry("session/0".into()).or_default();
            path.authenticated = true;
            path.quinn.udp_datagrams_tx = 81;
            path.quinn.udp_io_operations_tx = 5;
            path.quinn.udp_datagrams_rx = 42;
            path.quinn.udp_io_operations_rx = 40;
            state.paths.entry("session/1".into()).or_default();
        });
        let value = metrics_summary(&metrics);
        assert_eq!(value["active_paths"], 1);
        assert_eq!(value["configured_paths"], 2);
        assert_eq!(value["tcp_streams"]["session"][stats::FORWARD]["opened"], 3);
        assert!(value["tcp_streams"].get("empty").is_none());
        let first = &value["paths"][0];
        assert_eq!(first["udp_datagrams_tx"], 81);
        assert_eq!(first["udp_io_operations_tx"], 5);
        assert_eq!(first["udp_datagrams_rx"], 42);
        assert_eq!(first["udp_io_operations_rx"], 40);
    }

    #[tokio::test]
    async fn status_socket_serves_json_sets_owner_only_mode_and_refuses_regular_files() {
        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("existing.txt");
        std::fs::write(&regular, b"do not clobber").unwrap();
        assert!(spawn(regular.clone(), Arc::new(|| json!({}))).is_err());
        assert_eq!(std::fs::read(&regular).unwrap(), b"do not clobber");

        let socket = dir.path().join("client.sock");
        let guard = spawn(
            socket.clone(),
            Arc::new(|| json!({"role": "test", "ok": true})),
        )
        .unwrap();
        let mode = std::fs::symlink_metadata(&socket)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let reply = query(&socket).await.unwrap();
        assert_eq!(reply["role"], "test");
        assert_eq!(reply["ok"], true);
        drop(guard);
        assert!(!socket.exists());
    }
}
