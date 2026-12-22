//! Protection belongs to one QUIC connection, shared by its TCP flows.
//! A stripe can also identify its predecessor on this path if that
//! stream's first packet is still missing.
use parking_lot::Mutex;
use tokio::sync::Notify;

pub type Header = [u8; 20];
pub const PRIOR: usize = 8 + size_of::<Header>();
// Late hints can always be discarded. The reliable stream still carries its own header.
const SLOTS: usize = 512;
type History = Vec<Option<(u64, Header)>>;

#[derive(Default)]
pub struct Protection {
    credit: Mutex<u64>,
    sent: Mutex<Option<(u64, Header)>>,
    received: Mutex<History>,
    changed: Notify,
}

impl Protection {
    // Count each newly held byte once at the sender. Bound the next
    // protected data by one window across all the flows on this path.
    pub fn observe(&self, held: u64, window: u64) {
        let mut credit = self.credit.lock();
        *credit = (*credit + held).min(window);
    }
    pub fn spend(&self, n: u64) -> bool {
        let mut credit = self.credit.lock();
        let Some(remaining) = credit.checked_sub(n) else {
            return false;
        };
        *credit = remaining;
        true
    }

    // Stream indices are scoped to a connection and unidirectional
    // sender. Concurrent writers can finish opening out of order.
    pub fn previous(&self, index: u64, header: Header) -> [u8; PRIOR] {
        let mut bytes = [0xff; PRIOR];
        let mut sent = self.sent.lock();
        if let Some((prev, meta)) = *sent {
            if prev >= index {
                return bytes;
            }
            bytes[..8].copy_from_slice(&prev.to_be_bytes());
            bytes[8..].copy_from_slice(&meta);
        }
        *sent = Some((index, header));
        bytes
    }

    pub fn publish(&self, index: u64, bytes: [u8; PRIOR]) {
        let prev = u64::from_be_bytes(bytes[..8].try_into().unwrap());
        if prev >= index || index - prev > SLOTS as u64 {
            return;
        }
        let meta = bytes[8..].try_into().unwrap();
        let mut history = self.received.lock();
        if history.is_empty() {
            history.resize(SLOTS, None);
        }
        let slot = &mut history[prev as usize % SLOTS];
        if slot.is_some_and(|(id, _)| id >= prev) {
            return;
        }
        *slot = Some((prev, meta));
        drop(history);
        self.changed.notify_waiters();
    }

    pub async fn wait(&self, index: u64) -> Header {
        loop {
            let ready = self.changed.notified();
            if let Some(Some((current, meta))) = self.received.lock().get(index as usize % SLOTS)
                && *current == index
            {
                return *meta;
            }
            ready.await;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn independent_flows_cannot_each_spend_the_whole_delay() {
        let e = super::Protection::default();
        e.observe(80000, 65536);
        assert!(e.spend(60000));
        assert!(!e.spend(6000));
        e.observe(464, 65536);
        assert!(e.spend(6000));
        assert!(!e.spend(1));
    }

    #[tokio::test]
    async fn next_header_is_bound_to_exact_stream_and_connection() {
        use super::Protection;
        use futures_util::FutureExt;
        let a = Protection::default();
        let b = Protection::default();
        b.publish(0, a.previous(0, [1; 20]));
        assert!(b.wait(0).now_or_never().is_none());
        let second = a.previous(1, [2; 20]);
        b.publish(1, second);
        assert_eq!(b.wait(0).now_or_never(), Some([1; 20]));
        assert!(a.wait(0).now_or_never().is_none());
        assert!(b.wait(1).now_or_never().is_none());
        b.publish(512, a.previous(512, [3; 20]));
        b.publish(513, a.previous(513, [4; 20]));
        b.publish(1, second);
        assert!(b.wait(0).now_or_never().is_none());
        assert_eq!(b.wait(512).now_or_never(), Some([3; 20]));
    }
}
