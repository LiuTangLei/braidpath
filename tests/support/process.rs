//! Shared subprocess and failure-evidence fixture for runtime and TCP integration tests.
use std::{
    fs,
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

static SOCKET_FIXTURE: std::sync::Mutex<()> = std::sync::Mutex::new(());
pub fn socket_fixture() -> std::sync::MutexGuard<'static, ()> {
    SOCKET_FIXTURE
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}
pub struct Process {
    pub child: Child,
    pub log: PathBuf,
}
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
pub fn launch(mut command: Command, dir: &Path, name: &str) -> Process {
    let log = dir.join(format!("{name}.log"));
    let child = command
        .stdout(Stdio::null())
        .stderr(fs::File::create(&log).unwrap())
        .spawn()
        .unwrap();
    Process { child, log }
}
pub fn ready(p: &mut Process, text: &str) {
    let start = Instant::now();
    loop {
        let log = fs::read_to_string(&p.log).unwrap();
        if log.contains(text) {
            return;
        }
        assert!(
            p.child.try_wait().unwrap().is_none(),
            "process exited: {log}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(12),
            "not ready: {log}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}
pub fn port() -> String {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string()
}
pub fn retain_failure(dir: &Path, suite: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("local/test-failures");
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let destination = root.join(format!("{suite}-{}-{stamp}", std::process::id()));
    let _ = fs::create_dir_all(&root);
    match fs::rename(dir, &destination) {
        Ok(()) => eprintln!("fixture evidence retained at {}", destination.display()),
        Err(error) => eprintln!("could not retain fixture evidence: {error}"),
    }
}
