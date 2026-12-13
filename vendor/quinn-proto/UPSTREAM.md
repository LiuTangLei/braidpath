# Quinn protocol dependency

Source: `quinn-proto` 0.11.19 from crates.io, upstream commit
`8192ed399a26a6e8f0aba43d10ec8badaa5b905e`.
Crate SHA-256: `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe`.
Upstream: <https://github.com/quinn-rs/quinn>.

Local change: before rejecting a stream with too many retained buffers, coalesce
all contiguous data into actual byte spans. Normal compaction retains large
buffers to avoid copying, which can leave more than 1,024 buffers for contiguous
data with mixed frame sizes. A deterministic 5,100,672-byte backlog reproduced
the failure without packet loss. The extra coalescing runs only when normal
compaction would otherwise close the connection.

Second local change: a local regression shows the fixed 1,024-span bound can
also reject genuine loss holes. Alternating lost and received 1,200-byte frames
leave one span per 2.4 KB; a large flight can exceed 1,024 real spans. This is an
illustrative pattern, not a bound on all legitimate traffic or proof of the exact
WAN failure pattern. The live captures did not record span distributions. The bound is now the larger of 1,024 and one span per KiB of unread
extent (`end - bytes_read`), which flow control limits to the receive window.
The compaction trigger stays at twice the current bound. Span metadata therefore
remains a small fraction of window-bounded memory, and denser gap floods are
still rejected. A rejection logs span count, bound and extent under the
`braidpath::quinn` tracing target. Flow-control memory budgets and the upstream
duplicate/gap flood tests remain in place.

The added regressions cover mixed-size backlogs, a missing prefix restored
after the backlog arrives, a 16 MiB window with every other frame lost, and a
gap flood twice as dense as the scaled bound across the same extent, preseeded
with a high-offset frame in both ordered and unordered modes. Existing upstream security regression tests are
retained. This extends the coalescing work described in
<https://github.com/quinn-rs/quinn/issues/2809> and
<https://github.com/quinn-rs/quinn/pull/2814>; it is a local correction, not an
upstream release claim. Remove this patch when a verified upstream release
passes these regressions.

The source and dual MIT/Apache-2.0 licenses are preserved. Registry bookkeeping,
the upstream development lockfile and the redundant original manifest are omitted.

The local assembler also clips already-consumed ordered prefixes during
compaction. Overlapping retransmissions could otherwise reappear when an
application switched from ordered reads to unordered `read_to_end`, falsely
reporting trailing stream bytes. A regression covers duplicate-only and partially
unread overlaps. Aggregate TCP framing additionally checks EOF in ordered mode.

Receive assembly appends non-overlapping STREAM chunks in increasing offset
order to a deque. Ordered reads stop at gaps. An overlap or an earlier offset
converts the queued buffers into a heap, retaining the original offset and
length ordering. A drained heap reuses its storage for the next ordered run.
Compaction flushes copied fragments before a retained chunk, so the resulting
ranges are sorted again. Byte accounting, compaction thresholds and the
disjoint-span limit apply to both representations.

The packet pacer consumes BBR's modeled bytes-per-second pacing rate when it is
available, rather than deriving its rate from BBR's separately inflated in-flight
window. Controllers without an explicit rate retain window/RTT pacing. The burst
budget is recomputed and clamped when the modeled rate changes. A deterministic
regression covers rate-based refilling, reductions and return to window pacing.
This does not change the application bandwidth ceiling or synthesize ACKs.

The existing low-latency connection policy schedules pacing wakes for the
next packet's credit, for both STREAM and DATAGRAM traffic. A temporarily
empty DATAGRAM queue no longer makes a Game STREAM sender wait to refill
the burst bucket. The rate, bucket capacity and congestion-window checks
are unchanged. A late wake can still send multiple
packets using earned credit; this is not a one-packet burst limit. Ordinary
connections retain their existing wake target.
For Game pacing, elapsed credit that would fill the bucket is settled before
spending a residual balance. Otherwise an idle connection could spend its old
balance and refill a second full bucket at the same timestamp. Partial credit
keeps its existing clock until refill is needed, preserving sub-byte time.
The full-bucket precheck also compares the instants directly: Windows can
treat a tiny negative checked duration as zero, which must not move its clock
backward.
This applies to both modeled-rate and window/RTT pacing and does not change
ordinary burst accounting.
Window/RTT pacing uses matching integer floor credit and ceil deadlines so
an exact timer wake can earn the final missing byte without a rounding loop.

The BBR bandwidth estimator now feeds every non-application-limited delivery
sample into its ten-round maximum filter. Previously it updated only for a new
maximum, so lower samples could never expire a stale high estimate. Samples
marked application-limited may raise the estimate but cannot lower it. Two
deterministic regressions cover peak expiry and the application-limited rule.
This corrects filter aging; it does not establish that all WAN loss is caused
by the estimator or change the configured application bandwidth ceiling.

The delivery estimator now captures delivered-byte and send/ACK clock state for
individual ACK-eliciting packets, using the flight-sampling model described in
<https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02>.
It measures the entire acknowledged delivery interval divided by the larger of
its send and ACK spans, and retains the send-time application-limited marker.
Packets sent between ACKs reuse the flight's relative nanosecond timestamps.
The selected sample retains its interval even if a later ACK in the batch
belongs to an older packet. All acknowledged bytes count towards delivery.
This is an independently written local sampling correction, not a BBRv3 upgrade
or an assertion that the expired experimental draft is a published standard.
An inline snapshot uses at most 32 bytes, with no per-packet heap allocation or
separate map; recovery drops it on ACK, loss or packet-space disposal. The native
sent-packet size budget grows from 128 to 160 bytes and remains checked. Packets
from another path generation cannot contaminate the sampler after migration.

The first RTT sample establishes the probe clock instead of triggering an
immediate startup probe. A busy drain phase no longer advances its cycle index
while retaining the previous gain. Ordinary delivery also ages the extra ACK
aggregation window; its elapsed-byte arithmetic uses a wide intermediate so a
long-idle connection cannot overflow. Regressions cover ACK compression after
an unrelated send burst, stretched and reordered ACKs, idle restart, startup,
drain-phase retention and ACK-aggregation expiry. Startup window growth also
compares the current window against its target, correcting a comparison of the
unitless gain against a byte count that otherwise allowed continued growth
after the target was reached; a bounded-growth regression covers this.

BBR seeds startup pacing from the first positive RTT sample for the current
path. The RTT estimator still holds its initial guess at that point in ACK
processing. The seed is limited to one initial window per timer tick.
After the initial allowance, startup growth targets 1.25 times the estimated
bandwidth-delay product plus the current ACK burst. This matches the high
ProbeBW gain and bounds queue growth before smoothed RTT catches up.
A compressed ACK cannot grow the window beyond that target. Startup
preserves a larger window already earned. Drain and ProbeBW use twice the
bandwidth-delay product plus the recent maximum ACK burst. The pacing gain
remains independent.

ProbeBW checks the high-gain target using the remaining flight plus the
current batch of acknowledged bytes. Recovery has already removed those
bytes before the controller sees the ACK. Using the previous batch's
remaining flight could prolong the probe after reaching its target.
The low-gain phase still checks only the remaining flight when deciding
whether the queue has drained. A deterministic regression exercises
adjacent flights immediately below and exactly at the target.

The local BBR startup controller uses the high ProbeBW pacing gain once
acknowledged delivery provides a bandwidth estimate and smoothed RTT exceeds
the path minimum by at least the larger of 10 ms and one quarter of the minimum.
Before the configured initial window has been fully acknowledged, this early
response also requires the remaining flight to reach 1.25 times measured BDP,
subject to the existing minimum congestion window. A drained or sparse exchange
does not lower startup pacing merely because its RTT increased. After the
initial allowance has been acknowledged, queue handling retains its existing
behavior. The initial window and ACK-clocked growth budget stay unchanged.
A callback regression covers real outstanding packets, the minimum flight
boundary, drained and sparse flights, no queue pressure and missing delivery
metadata, preserving the connection's RTT update order.
It records the peak flight observed under that pressure for one packet round.
A peak of at least 1.25 times estimated BDP (subject to the congestion window
floor) lets a round count toward startup exit even when the selected packet
was application-limited. If bandwidth misses the existing 25% growth target
in such a round, BBR enters drain. A path change or RTT probe clears both
queue observations. The delivery-rate filter keeps its original sampling rules.

After the configured initial window has been acknowledged and delivery
provides a bandwidth estimate, BBR checks loss reported between ACK batches.
If the lost bytes reach both 2% of the current congestion window and four
current MTUs, startup enters drain even between packet rounds. Partial
initial delivery alone does not qualify a short exchange for this loss brake.
A callback regression covers partial delivery, the same loss after the full
initial allowance is confirmed, both loss thresholds and missing delivery
metadata. On that path, subsequent
ProbeBW cycles use gains of 1.125 and 0.875 for the high and low phases
instead of 1.25 and 0.75. Neutral phases are unchanged. A path change or
entry into ProbeRTT restores the ordinary probe cycle. Path changes also
discard pending loss from the previous path.

A minimum RTT measured before a delay increase can leave too little data
in flight to cover an ACK interval. In ProbeBW, when the normal target is
below the initial window, BBR allows up to 1.25 smoothed RTTs of measured
delivery as a window floor. Only this allowance is capped at the initial
window. The one-tick minimum remains in place. Drain, loss recovery and
the reduced probe cycle after burst loss skip the extra allowance. The RTT
filter, ACK-clocked growth, pacing calculation and ProbeRTT window are
unchanged.

During ProbeBW, a smoothed RTT over twice the minimum can also leave a
low-gain flight above the old bandwidth-delay product even after the queue
has drained. If the congestion window is at most the initial window, time
each phase using the smoothed RTT. In the low-gain phase, always allow
an early exit at the original target. After a full smoothed RTT, also
allow exit when the remaining flight fits the reduced rate over that RTT,
capped at the initial window. Recovery and reduced probes after burst loss
keep the original phase timing and drain threshold.

Outside that small-window case, a low-gain phase can outlast its probe
when the return path delays acknowledgments. After four smoothed RTTs at
low gain, BBR can advance to neutral with at most one path MTU above the
original target. The current ACK batch must cover the excess and the
remaining flight must fit the reduced rate over a smoothed RTT. A loss
in that batch, recovery or reduced probing disables this allowance.
The ordinary early exit at the original target remains immediate.

The controller interface also exposes whether BBR is currently in its native
RTT-probe phase. Other controllers return false. This is phase telemetry only;
it does not change BBR's probe timing, pacing, loss response or flight window.
Quinn publishes the flag with its existing lock-free connection hints.

The maximum DATAGRAM size also respects the configured send-buffer payload capacity, including metadata overhead. This keeps PMTU-sized records sendable with small local buffers; the existing too-large regression checks the advertised limit.

STREAM packetization keeps the index and absolute start of the last send
buffer segment it read. Advancing the acknowledged prefix adjusts the index.
An earlier lookup for retransmission or 0-RTT replay starts at the retained
prefix. This avoids rescanning the entire flight for each fresh packet.
When there are no selective ACK ranges, acknowledging a contiguous prefix
advances it directly. Overlapping ACKs still count each byte once. Local
send-buffer tests cover partial trimming, reordered ACKs, retransmission,
reuse after draining the queue and replay from the first segment.

`Endpoint::handle_gro` checks all segment boundaries and destination CIDs
before consuming a receive buffer. Only a short-header batch with one
active nonempty CID can use a single connection lookup. Other cases retain
the buffer for individual routing, including address and reset-token lookups.
Each segment goes through the ordinary packet parser and authentication.
The RX `ios` counter measures datagram events delivered to the connection,
including one event per routed GRO batch. Byte and datagram accounting
remains per datagram.

After removing header protection, the decoder stores small packet headers
inline. A short header needs at most 25 bytes for the flags, destination
connection ID and packet number. Advancing the payload cursor avoids a
shared buffer split for these headers. Larger headers and Initial headers
with token slices retain shared storage. The decoder passes the exact
original unprotected bytes to packet authentication in both cases.

`Connection::can_batch_streams` lets the driver distinguish queued STREAM
data from low-latency mode or pending DATAGRAMs when choosing a UDP
segmentation limit. Protocol packetization still applies pacing, flow
control and congestion control to each packet.

Each packet number space now tracks outstanding transmissions in a deque
ordered by packet number. Inserts append, and an ACK of the oldest packet
pops the front. Range queries start at the first matching number and skip
removed entries. A selective ACK releases packet state immediately. Once
empty slots reach half the queue, the remaining entries are compacted in
order. When occupancy drops below a quarter, a large allocation shrinks to
twice the queue length with a floor of 64 slots. Only actual transmissions
reserve entries. ACK validation, loss detection, packet numbering and
congestion callbacks are unchanged.

When outstanding packet numbers are consecutive and all slots are live,
the sender intersects each validated ACK range with the flight bounds in
one step. Skipped numbers or empty slots require looking up the actual sends.
Individual acknowledged packets still pass through recovery in order.

The stream event queue coalesces adjacent unread `Readable` notifications
for the same stream. A new frame can enqueue another notification as soon
as the previous one is polled. This preserves stream opening and event
ordering across streams and avoids repeated reader lookups in the driver.

An optional MTU discovery probe runs once per search after the configured
binary search ceiling has been confirmed. It must fit the peer's advertised
UDP payload limit. Loss ends the round without retransmission. The default
configuration leaves the extra probe disabled.
