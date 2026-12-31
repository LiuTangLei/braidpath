//! Congestion control is per connection even at a shared listener.
//! The QUIC driver polls and transmits on its own runtime task. A narrow
//! sender can spread native retransmissions along with original packets
//! without sleeping other connections. Busy local uploads can submit
//! a bounded number of encrypted batches to a dedicated I/O runtime.
use quinn::{
    AsyncTimer, AsyncUdpSocket, Runtime, TokioRuntime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    cell::Cell,
    future::Future,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::time::Sleep;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;
#[derive(Debug, Default, Copy, Clone)]
struct Clock {
    rate: u64,
    due: Option<Instant>,
    bulk: bool,
    pair: bool,
    parallel: bool,
    #[cfg(target_os = "linux")]
    sent: usize,
}
impl Clock {
    fn segments(self, available: usize) -> usize {
        // A pair can share a timer wakeup on a paced gateway upload.
        // The UDP socket still decides whether it supports segmentation.
        if self.rate == 0 {
            available
        } else if self.pair {
            available.min(2)
        } else {
            1
        }
    }

    fn charged(&mut self, now: Instant, n: usize, segment: Option<usize>) {
        if self.rate == 0 || n < 800 {
            return;
        }
        let cost = Duration::from_secs_f64(n as f64 / self.rate as f64);
        let origin = self.due.unwrap_or(now);
        // Do not accumulate a burst while idle. A late timer can make
        // up at most one datagram; no catch-up across a long pause.
        let allowance = match segment {
            Some(size) if self.pair && size < n => {
                Duration::from_secs_f64(size as f64 / self.rate as f64)
            }
            _ => cost,
        };
        let late = now.saturating_duration_since(origin).min(allowance);
        self.due = Some(now + cost - late);
    }
}
tokio::task_local! {static EGRESS:Cell<Clock>;}
pub fn arm(rate: u64, bulk: bool, pair: bool, parallel: bool) {
    let _ = EGRESS.try_with(|slot| {
        let mut c = slot.get();
        if rate == 0 {
            c.due = None;
        }
        c.rate = rate;
        c.bulk = bulk;
        c.pair = pair;
        c.parallel = parallel;
        slot.set(c);
    });
}
#[derive(Debug, Default)]
pub struct Driver {
    // Quinn keeps its runtime alive as long as the endpoint is in use,
    // including when the dialer has already gone away.
    pub(super) receiver: Option<std::sync::OnceLock<super::Receiver>>,
}
impl Runtime for Driver {
    fn new_timer(&self, i: Instant) -> Pin<Box<dyn AsyncTimer>> {
        TokioRuntime.new_timer(i)
    }
    fn now(&self) -> Instant {
        TokioRuntime.now()
    }
    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        TokioRuntime.spawn(Box::pin(EGRESS.scope(Cell::default(), future)))
    }
    fn wrap_udp_socket(&self, t: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        #[cfg(target_os = "linux")]
        let socket = {
            // The endpoint is created on this dedicated receive runtime.
            // A shared server socket must always submit synchronously.
            let dedicated = self
                .receiver
                .as_ref()
                .and_then(|r| r.get())
                .is_some_and(|r| r.0.is_some());
            Arc::new(linux::Linux::new(t, dedicated)?)
        };
        #[cfg(windows)]
        let socket = windows::wrap(t)?;
        #[cfg(not(any(target_os = "linux", windows)))]
        let socket = TokioRuntime.wrap_udp_socket(t)?;
        Ok(Arc::new(Socket(socket)))
    }
}
#[derive(Debug)]
struct Socket(Arc<dyn AsyncUdpSocket>);
#[derive(Debug)]
struct Writer {
    inner: Pin<Box<dyn UdpPoller>>,
    wait: Option<Pin<Box<Sleep>>>,
}
impl UdpPoller for Writer {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(due) = EGRESS
            .try_with(Cell::get)
            .ok()
            .filter(|c| c.bulk)
            .and_then(|c| c.due)
            && due > Instant::now()
        {
            let wait = self
                .wait
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(due.into())));
            if wait.deadline() != due.into() {
                wait.as_mut().reset(due.into());
            }
            if Future::poll(wait.as_mut(), cx).is_pending() {
                return Poll::Pending;
            }
        }
        self.inner.as_mut().poll_writable(cx)
    }
}
impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writer {
            inner: self.0.clone().create_io_poller(),
            wait: None,
        })
    }
    fn try_send(&self, tx: &Transmit<'_>) -> io::Result<()> {
        self.0.try_send(tx)?;
        let _ = EGRESS.try_with(|slot| {
            let mut c = slot.get();
            if c.rate > 0 {
                c.charged(Instant::now(), tx.contents.len(), tx.segment_size);
                slot.set(c);
            }
        });
        Ok(())
    }
    fn max_transmit_segments(&self) -> usize {
        let available = self.0.max_transmit_segments();
        EGRESS
            .try_with(|s| s.get().segments(available))
            .unwrap_or(available)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.0.poll_recv(cx, bufs, meta)
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn paced_pair_charges_both_segments_but_only_recovers_one() {
        let mut c = Clock::default();
        assert_eq!(c.segments(16), 16);
        c.rate = 500_000;
        assert_eq!(c.segments(16), 1);
        c.pair = true;
        assert_eq!(c.segments(16), 2);
        assert_eq!(c.segments(1), 1);

        let t = Instant::now();
        c.charged(t, 2800, Some(1400));
        assert_eq!(c.due, Some(t + Duration::from_micros(5600)));
        let resume = t + Duration::from_secs(1);
        c.charged(resume, 2400, Some(1400));
        assert_eq!(c.due, Some(resume + Duration::from_micros(2000)));
        c.rate = 0;
        assert_eq!(c.segments(16), 16);
    }

    #[test]
    fn wire_clock_charges_the_udp_write_and_bounds_catch_up() {
        let mut state = Clock {
            rate: 1_000_000,
            ..Clock::default()
        };
        let t = Instant::now();
        state.charged(t, 1440, None);
        assert_eq!(state.due, Some(t + Duration::from_micros(1440)));
        state.charged(t + Duration::from_millis(2), 1440, None);
        assert_eq!(state.due, Some(t + Duration::from_micros(2880)));
        let resume = t + Duration::from_secs(2);
        state.charged(resume, 1440, None);
        assert_eq!(state.due, Some(resume));
        state.charged(resume, 1440, None);
        assert_eq!(state.due, Some(resume + Duration::from_micros(1440)));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn tasks_sharing_one_listener_keep_independent_deadlines() {
        // Two connections can run on the same thread and own pollers for the
        // same socket. A deadline must follow its task through a yield.
        let (started, ready) = tokio::sync::oneshot::channel();
        let (release, resume) = tokio::sync::oneshot::channel();
        let (finished, result) = tokio::sync::oneshot::channel();
        Driver::default().spawn(Box::pin(async move {
            arm(500_000, true, true, false);
            let due = EGRESS.with(|slot| {
                let mut c = slot.get();
                c.charged(Instant::now(), 1400, None);
                slot.set(c);
                c.due.unwrap()
            });
            started.send(()).unwrap();
            resume.await.unwrap();
            let clock = EGRESS.with(Cell::get);
            finished.send((clock.rate, clock.due == Some(due))).unwrap();
        }));
        ready.await.unwrap();
        Driver::default().spawn(Box::pin(async move {
            let other = EGRESS.with(Cell::get);
            assert_eq!(other.rate, 0);
            assert!(other.due.is_none());
            arm(0, false, false, false);
            release.send(()).unwrap();
        }));
        assert_eq!(result.await.unwrap(), (500_000, true));
    }
}
