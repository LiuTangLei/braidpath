use std::{
    collections::VecDeque,
    ops::{Bound, Index, RangeBounds, RangeInclusive},
};

use super::{ArrayRangeSet, SentPacket};

/// Packet numbers increase on send. Keep only actual transmissions, so skipped
/// numbers and arbitrary peer ACK ranges never determine the allocation size.
#[derive(Default)]
pub(super) struct SentPackets {
    entries: VecDeque<(u64, Option<SentPacket>)>,
    holes: usize,
}

impl SentPackets {
    pub(super) fn insert(&mut self, number: u64, packet: SentPacket) {
        debug_assert!(self.entries.back().is_none_or(|(last, _)| *last < number));
        self.entries.push_back((number, Some(packet)));
    }

    fn index(&self, number: u64) -> Option<usize> {
        let first = self.entries.front()?.0;
        if first == number {
            return Some(0);
        }
        let last = self.entries.back()?.0;
        if last == number {
            return Some(self.entries.len() - 1);
        }
        if number < first || number > last {
            return None;
        }
        self.entries.binary_search_by_key(&number, |e| e.0).ok()
    }

    pub(super) fn get(&self, number: &u64) -> Option<&SentPacket> {
        self.entries[self.index(*number)?].1.as_ref()
    }

    pub(super) fn remove(&mut self, number: &u64) -> Option<SentPacket> {
        let index = self.index(*number)?;
        let packet = if index == 0 {
            let (_, packet) = self.entries.pop_front()?;
            while self.entries.front().is_some_and(|e| e.1.is_none()) {
                self.entries.pop_front();
                self.holes -= 1;
            }
            packet
        } else {
            // A selective ACK must not shift the whole flight. Compact only
            // when the removed slots pay for a full scan.
            let packet = self.entries[index].1.take()?;
            self.holes += 1;
            Some(packet)
        };
        if self.holes != 0 && self.holes * 2 >= self.entries.len() {
            self.entries.retain(|e| e.1.is_some());
            self.holes = 0;
        }
        if self.entries.capacity() > 64 && self.entries.len() * 4 < self.entries.capacity() {
            self.entries.shrink_to((self.entries.len() * 2).max(64));
        }
        packet
    }

    /// Only intersect with actual sends, even for a huge peer ACK range.
    pub(super) fn collect_acked(&self, ack: RangeInclusive<u64>, out: &mut ArrayRangeSet) {
        let (Some(&(first, _)), Some(&(last, _))) = (self.entries.front(), self.entries.back())
        else {
            return;
        };
        // Strictly increasing numbers plus no removed slots prove a dense
        // flight. Record its intersection once instead of visiting it twice.
        if self.holes == 0 && last - first + 1 == self.entries.len() as u64 {
            let start = first.max(*ack.start());
            let end = last.min(*ack.end());
            if start <= end {
                out.insert(start..end + 1);
            }
        } else {
            for (&pn, _) in self.range(ack) {
                out.insert_one(pn);
            }
        }
    }

    pub(super) fn range(
        &self,
        bounds: impl RangeBounds<u64>,
    ) -> impl Iterator<Item = (&u64, &SentPacket)> {
        // QUIC packet numbers are at most 62 bits.
        let start = match bounds.start_bound() {
            Bound::Included(&n) => n,
            Bound::Excluded(&n) => n + 1,
            Bound::Unbounded => 0,
        };
        let end = match bounds.end_bound() {
            Bound::Included(&n) => n + 1,
            Bound::Excluded(&n) => n,
            Bound::Unbounded => u64::MAX,
        };
        let index = if self.entries.front().is_some_and(|e| e.0 < start) {
            self.entries.partition_point(|e| e.0 < start)
        } else {
            0
        };
        self.entries
            .range(index..)
            .take_while(move |e| e.0 < end)
            .filter_map(|(n, p)| Some((n, p.as_ref()?)))
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut SentPacket> {
        self.entries.iter_mut().filter_map(|e| e.1.as_mut())
    }

    pub(super) fn into_values(self) -> impl Iterator<Item = SentPacket> {
        self.entries.into_iter().filter_map(|e| e.1)
    }
}

impl Index<&u64> for SentPackets {
    type Output = SentPacket;

    fn index(&self, n: &u64) -> &Self::Output {
        self.get(n).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(n: u64) -> SentPacket {
        SentPacket {
            path_generation: n,
            time_sent: crate::Instant::now(),
            congestion_state: None,
            size: 1200,
            ack_eliciting: true,
            largest_acked: None,
            retransmits: Default::default(),
            stream_frames: Default::default(),
        }
    }

    #[test]
    fn ack_intersections_exclude_skips_and_already_acked_packets() {
        let mut sent = SentPackets::default();
        let high = (1 << 62) - 1;
        let check = |sent: &SentPackets, ack, expected: &[u64]| {
            let mut out = ArrayRangeSet::new();
            sent.collect_acked(ack, &mut out);
            assert_eq!(out.elts().collect::<Vec<_>>(), expected);
        };
        check(&sent, 0..=high, &[]);
        for n in 10..=13 {
            sent.insert(n, packet(n));
        }
        check(&sent, 0..=9, &[]);
        check(&sent, 14..=high, &[]);
        check(&sent, 0..=11, &[10, 11]);
        check(&sent, 12..=high, &[12, 13]);
        sent.remove(&11).unwrap();
        check(&sent, 0..=high, &[10, 12, 13]);
        sent.remove(&10).unwrap();
        sent.insert(high, packet(high));
        check(&sent, 0..=high, &[12, 13, high]);
    }

    #[test]
    fn selective_ack_skips_holes_and_preserves_number_order() {
        let mut sent = SentPackets::default();
        let high = (1 << 62) - 1;
        for n in [1, 2, 4, 6, high] {
            sent.insert(n, packet(n));
        }
        assert!(sent.remove(&3).is_none());
        assert_eq!(sent.remove(&4).unwrap().path_generation, 4);
        assert!(sent.remove(&4).is_none());
        assert!(sent.get(&4).is_none());
        assert_eq!(
            sent.range(2..=6).map(|(&n, _)| n).collect::<Vec<_>>(),
            [2, 6]
        );
        assert_eq!(
            sent.range((Bound::Excluded(2), Bound::Unbounded))
                .next()
                .unwrap()
                .0,
            &6
        );
        assert_eq!(sent.range(0..=high).count(), 4);
        assert_eq!(sent.remove(&1).unwrap().path_generation, 1);
        assert_eq!(sent.remove(&2).unwrap().path_generation, 2);
        assert_eq!(sent.holes, 0);
        assert_eq!(
            sent.into_values()
                .map(|p| p.path_generation)
                .collect::<Vec<_>>(),
            [6, high]
        );
    }

    #[test]
    fn retained_prefix_does_not_pin_a_drained_flight() {
        let mut sent = SentPackets::default();
        for n in 0..4096 {
            sent.insert(n, packet(n));
        }
        for n in (1..4096).rev() {
            assert_eq!(sent.remove(&n).unwrap().path_generation, n);
        }
        assert_eq!(sent.entries.len(), 1);
        assert!(sent.entries.capacity() <= 64);
        assert!(sent.remove(&0).is_some());
        sent.insert(4096, packet(4096));
        assert_eq!(sent.values_mut().next().unwrap().path_generation, 4096);
    }
}
