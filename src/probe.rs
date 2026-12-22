//! Finite UDP workloads. Only echo can infer delay from one monotonic clock.
use crate::*;
use cli::{Mode, Role, Workload};
use serde_json::{Value, json};
use std::{net::SocketAddr, path::PathBuf, time::Instant};
use tokio::{
    net::UdpSocket,
    time::{sleep_until, timeout_at},
};

fn file(path: &Option<PathBuf>, value: &Value) -> Result<()> {
    if let Some(p) = path {
        credentials::save(p, &serde_json::to_vec(value)?)?;
    }
    Ok(())
}
fn ready(socket: &UdpSocket, path: &Option<PathBuf>) -> Result<()> {
    file(
        path,
        &json!({"address":socket.local_addr()?,"pid":std::process::id(),"unix_ms":status::now_ms()}),
    )
}
pub async fn echo(addr: SocketAddr, output: Option<PathBuf>) -> Result<()> {
    let sock = net::udp(addr)?;
    ready(&sock, &output)?;
    let mut data = vec![0; 65536];
    loop {
        let (n, peer) = crate::net::recv_shared(&sock, &mut data).await?;
        sock.send_to(&data[..n], peer).await?;
    }
}
fn run_id(w: &Workload, required: bool) -> Result<wire::Id> {
    match &w.run_id {
        Some(id) => {
            ensure!(
                id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "expected 128-bit hex run ID"
            );
            Ok(u128::from_str_radix(id, 16)?.to_be_bytes())
        }
        None if !required => Ok(rand::random()),
        None => bail!("directional tests require --run-id"),
    }
}

struct Test<'a> {
    w: &'a Workload,
    socket: UdpSocket,
    id: wire::Id,
    start: Instant,
}
impl Test<'_> {
    fn report(&self, role: &str) -> Value {
        json!({"role":role,"unix_ms":status::now_ms(),"transport":self.w.transport,"expected":self.w.count,
            "size":self.w.size,"pps":self.w.pps,"elapsed_us":self.start.elapsed().as_micros()})
    }
    fn at(&self, index: u32) -> Instant {
        self.start + Duration::from_secs_f64(index as f64 / self.w.pps as f64)
    }
    async fn send(&self) -> Result<Vec<u64>> {
        let mut data = vec![0; self.w.size as usize];
        data[..16].copy_from_slice(&self.id);
        let mut samples = Vec::with_capacity(self.w.count as usize);
        for index in 0..self.w.count {
            let at = self.at(index);
            if at > Instant::now() {
                sleep_until(at.into()).await;
            }
            data[16..20].copy_from_slice(&index.to_be_bytes());
            let time = self.start.elapsed().as_micros() as u64;
            self.socket.send(&data).await?;
            samples.push(time);
        }
        Ok(samples)
    }
    async fn receive(&self) -> Result<(Vec<Option<u64>>, u64, u64)> {
        let end = self.at(self.w.count) + Duration::from_millis(self.w.drain_ms);
        let mut buf = [0; 4097];
        let mut times = vec![None; self.w.count as usize];
        let (mut received, mut duplicates, mut reordered, mut high) = (0, 0, 0, 0);
        while received < self.w.count {
            let Ok(n) = timeout_at(end.into(), self.socket.recv(&mut buf)).await else {
                break;
            };
            if n? != self.w.size as usize || buf[..16] != self.id {
                continue;
            }
            let index = u32::from_be_bytes(buf[16..20].try_into()?) as usize;
            let Some(t) = times.get_mut(index) else {
                continue;
            };
            if t.is_some() {
                duplicates += 1;
                continue;
            }
            *t = Some(self.start.elapsed().as_micros() as u64);
            if index < high {
                reordered += 1;
            }
            high = high.max(index);
            received += 1;
        }
        Ok((times, duplicates, reordered))
    }
    async fn measure(&self, mode: Mode) -> Result<Value> {
        if mode == Mode::Send {
            let times = self.send().await?;
            file(&self.w.samples_file, &json!({"sent_us":times}))?;
            let mut out = self.report("send");
            out["sent"] = json!(times.len());
            return Ok(out);
        }
        let (sent, (times, duplicates, reordered)) = if mode == Mode::Echo {
            let (sent, rx) = tokio::try_join!(self.send(), self.receive())?;
            (Some(sent), rx)
        } else {
            (None, self.receive().await?)
        };
        file(
            &self.w.samples_file,
            &json!({"sent_us":sent,"arrival_us":times}),
        )?;
        let received = times.iter().flatten().count();
        let mut out = self.report(if mode == Mode::Echo {
            "echo"
        } else {
            "receive"
        });
        out["received"] = json!(received);
        out["missing"] = json!(times.len() - received);
        out["duplicates"] = json!(duplicates);
        out["reordered"] = json!(reordered);
        let span = times.iter().flatten().max().copied().unwrap_or(0).max(1);
        out["payload_bps"] = json!(received as u64 * self.w.size as u64 * 8 * 1000000 / span);
        if let Some(sent) = sent {
            out["sent"] = json!(sent.len());
            let mut delays: Vec<_> = times
                .iter()
                .zip(sent)
                .filter_map(|(a, b)| a.map(|t| t.saturating_sub(b)))
                .collect();
            delays.sort_unstable();
            for p in [50, 95, 99] {
                out[format!("p{p}_us")] =
                    json!(delays.get((delays.len() * p).div_ceil(100).saturating_sub(1)));
            }
            out["deadline_ms"] = json!(self.w.deadline_ms);
            out["on_time"] = json!(
                delays
                    .iter()
                    .filter(|&&v| v <= self.w.deadline_ms as u64 * 1000)
                    .count()
            );
        }
        Ok(out)
    }
}
fn publish(w: &Workload, r: Result<Value>) -> Result<()> {
    let out = match &r {
        Ok(value) => value.clone(),
        Err(e) => json!({"error":e.to_string(),"unix_ms":status::now_ms()}),
    };
    println!("{out}");
    file(&w.result_file, &out)?;
    r.map(|_| ())
}
pub async fn run(args: cli::Probe) -> Result<()> {
    let w = &args.test;
    let r = async {
        let id = run_id(w, args.mode != Mode::Echo)?;
        let socket = net::udp(args.listen.unwrap_or_else(|| net::wildcard(args.target)))?;
        socket.connect(args.target).await?;
        if args.mode != Mode::Echo {
            let mut ping = [0; 17];
            ping[..16].copy_from_slice(&id);
            ping[16] = if args.mode == Mode::Receive { 1 } else { 2 };
            let mut buf = [0; 4097];
            timeout(Duration::from_millis(w.startup_timeout_ms), async {
                loop {
                    socket.send(&ping).await?;
                    if let Ok(n) = timeout(Duration::from_millis(150), socket.recv(&mut buf)).await
                        && n? == 17
                        && buf[..16] == id
                        && buf[16] == 3
                    {
                        break;
                    }
                }
                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("sink not ready")??;
        }
        Test {
            w,
            socket,
            id,
            start: Instant::now(),
        }
        .measure(args.mode)
        .await
    }
    .await;
    publish(w, r)
}
pub async fn sink(args: cli::Sink) -> Result<()> {
    let w = &args.test;
    let r = async {
        let id = run_id(w, true)?;
        let socket = net::udp(args.listen)?;
        ready(&socket, &args.ready_file)?;
        let reverse = args.role == Role::ReverseSource;
        let mut buf = [0; 4097];
        let addr = timeout(Duration::from_millis(w.startup_timeout_ms), async {
            loop {
                let (n, peer) = socket.recv_from(&mut buf).await?;
                if n == 17 && buf[..16] == id && buf[16] == if reverse { 1 } else { 2 } {
                    return Ok::<_, anyhow::Error>(peer);
                }
            }
        })
        .await
        .context("registration timed out")??;
        socket.connect(addr).await?;
        buf[16] = 3;
        for _ in 0..3 {
            socket.send(&buf[..17]).await?;
        }
        Test {
            w,
            socket,
            id,
            start: Instant::now(),
        }
        .measure(if reverse { Mode::Send } else { Mode::Receive })
        .await
    }
    .await;
    publish(w, r)
}
