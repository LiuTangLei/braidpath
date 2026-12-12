# BraidPath changes to Quinn 0.11.12

The connection driver and UDP dependency integration differ from the crates.io
release (benches, tests and examples are omitted).

## UDP dependency

The UDP backend uses [`quinn-udp` 0.6.3](https://github.com/quinn-rs/quinn/releases/tag/quinn-udp-0.6.3)
rather than upstream Quinn 0.11's 0.5 dependency. Both manifest forms are updated, including forwarding Quinn's `log`
feature to the renamed `udp/tracing-log` bridge. The application lockfile at the
repository root selects the dependency used by BraidPath.

The UDP dependency itself also enables `tracing-log`: keeping only its old
`tracing` feature would compile but select the new backend's no-op log macros,
hiding refused-send diagnostics. A regression captures an OS-refused send via
the native adapter and verifies the diagnostic reaches a tracing subscriber.

The native runtime adapters deliberately retain `UdpSocketState::send` with a
narrow deprecation expectation. In Quinn 0.11, forwarding every error from the
new `try_send` API would terminate a connection, including on an oversized PMTU
probe. Keeping `send` preserves the existing behavior: readiness backpressure is
returned while an OS-refused datagram is dropped for QUIC recovery. The new
transport-error queue is not enabled. `tests/udp_backend.rs` exercises the real
Tokio adapter's error policy and IPv4/IPv6 receive boundaries, including GSO when
the socket advertises it.

Each endpoint keeps the empty tails of up to eight GRO buffers for
receives containing multiple datagrams and totaling 16 to 64 KiB. These
tails can retain up to 512 KiB of payload storage per endpoint. Before
copying another burst, the endpoint asks `BytesMut::try_reclaim` for
writable space in the oldest buffer. If outstanding slices or the original
capacity prevent reuse, it allocates a fresh buffer without waiting.
Single datagrams bypass the cache. The last datagram takes the remaining
buffer. UDP boundaries, per-datagram routing and event order are unchanged.

For up to 64 short-header datagrams sharing an indexed, nonempty
destination CID, a GRO receive crosses the endpoint-to-connection
channel as one event. Other receives use per-datagram dispatch. The
connection driver counts the datagrams in each event and ends its
receive loop after reaching 128, finishing the current event first.
It schedules another poll so that queued events keep moving while
timers, transmits and application notifications get a turn.

The new receive interface index and kernel timestamp fields remain available in
`RecvMeta`; the protocol driver continues to use its existing receive clock and
address metadata. This dependency change does not claim timestamp-driven RTT
sampling or modify the patched BBR controller. Apple's private fast datapath
remains opt-in and is not enabled by this integration.

## UDP segmentation for STREAM data

The driver normally yields after 20 datagrams, completing a transmit of up
to 10 segments first. That allows up to 29 datagrams in a poll. For ready
STREAM data with neither pending DATAGRAMs nor low-latency pacing, the
first transmit can use that same upper bound. Further sends in the poll
retain the 10-segment limit. The socket's segment limit and a 65,507-byte
bound divided by the current path MTU further restrict segmented sends.
The driver never waits for a batch to fill.

The driver counts a transmit once the socket accepts it, including a
buffered transmit retried after backpressure. On Linux with UDP segmentation
support, `tests/stream_gso.rs` observes loopback sends, forces a retry and
checks both low-latency mode and a queued DATAGRAM.

## Connection hints

The connection driver holds the connection lock for its whole poll, including
the UDP send. A task that reads connection state from another thread waits for
that poll to finish. The patch publishes, at the end of each driver poll and on
every accepted datagram, a few values that can be read without the lock:

- `Connection::is_closed`
- `Connection::datagram_send_buffer_space_hint`
- `Connection::max_datagram_size_hint`
- `Connection::rtt_hint`, `min_rtt_hint`, `cwnd_hint`
- `Connection::probing_rtt_hint` reports the native BBR RTT-probe phase, without changing congestion control.
- `Connection::liveness_hint` (received ACK and transmitted eliciting-frame counts)

`Connection::datagrams_drained` resolves when the published send buffer space
grows or the connection closes. Published space never exceeds the actual
space, because transmissions in progress are published when their poll ends.

Liveness counters use the same publication points. The sender's 5 ms reachability
check reads these counters and `rtt_hint` without waiting for a UDP send in the
driver. Sent frames are published before the release-store of received ACKs;
the reader loads ACKs first. These are monotonic advisory values, not a new
synchronized connection-statistics API. The existing silence bound and new
connection reset remain unchanged.

`Connection::stream_send_backlog_hint` provides a coherent snapshot for
ranking download paths. The first read initializes the snapshot under the
connection lock. Subsequent reads take a separate lock only to copy the
snapshot. The driver publishes at the end of a poll before waking STREAM
senders. Accepted stream writes, resets, and changes to the retransmission
reserve or pacing cap also publish. Until a poll completes, the hint can
still describe the previous poll. Use `Connection::stream_send_backlog`
when a decision requires synchronous inspection.

`Connection::path_delivery_hint` exposes sent and lost packet counts plus
current bytes in flight. The driver publishes these alongside RTT and
congestion window updates. Route ranking can read them without taking the
connection lock. These relaxed atomic loads may span different publications.
Use synchronous statistics for accounting.
