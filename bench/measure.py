"""Finite localhost experiments. The shaper is a userspace model, not a WAN.
Each direction has a bounded FIFO, propagation delay and independent seeded loss.
A run creates a new file, including on failure. Never overwrite a prior window.
"""

import argparse
import hashlib
import json
import random
import secrets
import select
import socket
import socketserver
import struct
import threading
import time
import traceback
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from lab import BIN, IP, ROOT, Lab, addr, exact, tcp, udp, until


def utc():
    return datetime.now(timezone.utc).isoformat()


class Lane:
    def __init__(self, mbps, delay_ms, queue_ms, loss, seed):
        self.bps = mbps * 1e6
        self.delay = delay_ms / 1000
        self.limit = queue_ms / 1000
        self.rng = random.Random(seed)
        self.loss = loss
        self.free = 0
        self.events = deque()
        self.stats = dict(bytes=0, sent=0, random_drop=0, overflow=0, blackhole=0)
        self.enabled = True

    def enqueue(self, now, packet, to, sock):
        self.stats["bytes"] += len(packet)
        self.stats["sent"] += 1
        if not self.enabled:
            self.stats["blackhole"] += 1
            return
        if self.free - now > self.limit:
            self.stats["overflow"] += 1
            return
        self.free = max(now, self.free) + (len(packet) + 28) * 8 / self.bps
        if self.rng.random() < self.loss:
            self.stats["random_drop"] += 1
            return
        self.events.append((self.free + self.delay, packet, to, sock))


class Shaper(threading.Thread):
    def __init__(self, lab, target, args, seed):
        super().__init__(daemon=True)
        self.io = lab.enter_context(udp())
        self.io.setblocking(False)
        self.io.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 512 * 1024)
        self.port = self.io.getsockname()[1]
        self.target = (IP, target)
        self.channels = [
            Lane(args.mbps, args.delay_ms, args.queue_ms, args.loss, seed + i) for i in (0, 1)
        ]
        self.closed = threading.Event()
        self.error = None
        self.start()
        lab.callback(self.stop)

    def stop(self):
        self.closed.set()
        self.join(1)
        if self.error:
            raise self.error

    def run(self):
        upstream, clients = {}, {}
        try:
            while not self.closed.is_set():
                now = time.monotonic()
                wake = now + 0.02
                for lane in self.channels:
                    while lane.events and lane.events[0][0] <= now:
                        _, data, addr, sock = lane.events.popleft()
                        if sock is self.io:
                            sock.sendto(data, addr)
                        else:
                            sock.send(data)
                    if lane.events:
                        wake = min(wake, lane.events[0][0])
                read = select.select([self.io, *clients], [], [], max(0, wake - time.monotonic()))[
                    0
                ]
                for sock in read:
                    for _ in range(64):
                        try:
                            data, source = sock.recvfrom(65536)
                        except BlockingIOError:
                            break
                        except ConnectionResetError as exc:
                            # A delayed reply can reach an already closed
                            # client. Keep the shared entrance alive.
                            if sock is not self.io or getattr(exc, "winerror", None) != 10054:
                                raise
                            continue
                        if sock is self.io:
                            if source not in upstream:
                                tx = udp()
                                tx.setblocking(False)
                                tx.connect(self.target)
                                upstream[source] = tx
                                clients[tx] = source
                            self.channels[0].enqueue(
                                time.monotonic(), data, self.target, upstream[source]
                            )
                        elif source == self.target:
                            self.channels[1].enqueue(time.monotonic(), data, clients[sock], self.io)
        except Exception as error:
            self.error = error
        finally:
            for sock in clients:
                sock.close()


BLOCK = 65536
BODY = random.Random(42).randbytes(BLOCK - 8)


def payload(size):
    # Distinct blocks make a duplicated or reordered stripe observable.
    for index in range(size // BLOCK):
        yield struct.pack("!Q", index) + BODY


class Transfer(socketserver.BaseRequestHandler):
    def handle(self):
        s = self.request
        s.settimeout(30)
        op, size = struct.unpack("!cQ", exact(s, 9))
        if op == b"D":
            s.sendall(b"R")
            for block in payload(size):
                s.sendall(block)
            s.shutdown(socket.SHUT_WR)
        elif op == b"U":
            s.sendall(b"R")
            digest = hashlib.sha256()
            remaining = size
            while remaining:
                buf = s.recv(min(remaining, 262144))
                if not buf:
                    raise EOFError(f"{remaining} bytes missing")
                digest.update(buf)
                remaining -= len(buf)
            s.sendall(digest.digest())


def transfer(target, direction, mib):
    size = mib * (1 << 20)
    expected = hashlib.sha256()
    for block in payload(size):
        expected.update(block)
    start = time.monotonic()
    with tcp(target, 25) as sock:
        sock.sendall(struct.pack("!cQ", direction.encode(), size))
        if exact(sock, 1) != b"R":
            raise ValueError("missing transfer preface")
        ready = time.monotonic()
        if direction == "D":
            digest = hashlib.sha256()
            remaining = size
            while remaining:
                block = sock.recv(min(remaining, 262144))
                if not block:
                    raise EOFError(f"missing {remaining}")
                digest.update(block)
                remaining -= len(block)
            actual = digest.digest()
        else:
            for block in payload(size):
                sock.sendall(block)
            sock.shutdown(socket.SHUT_WR)
            actual = exact(sock, 32)
        end = time.monotonic()
        if actual != expected.digest():
            raise ValueError("digest mismatch")
        return dict(
            direction=direction,
            bytes=size,
            verified=True,
            setup_ms=(ready - start) * 1000,
            seconds=end - ready,
            mbps=size * 8 / 1e6 / (end - ready),
            including_setup_mbps=size * 8 / 1e6 / (end - start),
        )


def measure(args, record):
    with Lab() as lab, ThreadPoolExecutor(max_workers=3) as tasks:
        lab.targets(Transfer)
        directional = args.flow in ("send", "receive")
        if directional:
            ready, result = lab.path / "registered", lab.path / "sink.json"
            options = [
                "--run-id",
                secrets.token_hex(16),
                "--size",
                args.size,
                "--count",
                args.count,
                "--pps",
                args.pps,
                "--drain-ms",
                600,
                "--startup-timeout-ms",
                30000,
            ]
            sink = lab.start(
                "sink",
                "--listen",
                addr(0),
                "--role",
                "receive" if args.flow == "send" else "reverse-source",
                "--ready-file",
                ready,
                "--result-file",
                result,
                *options,
            )
            address = until(lambda: json.loads(ready.read_text()))["address"]
            lab.udp_port = int(address.rsplit(":", 1)[1])
        lab.single(stats=args.timeline)
        paths = [Shaper(lab, lab.entry, args, args.seed + 10 * i) for i in range(args.paths)]
        lab.client([p.port for p in paths], game=args.game)
        lab.ready(args.paths or 1)

        def probe(n):
            return json.loads(
                lab.cmd(
                    "probe",
                    "--target",
                    addr(lab.forward),
                    "--size",
                    args.size,
                    "--count",
                    n,
                    "--pps",
                    args.pps,
                    "--deadline-ms",
                    args.deadline_ms,
                    "--drain-ms",
                    400,
                    timeout=n / args.pps + 5,
                )
            )

        def snapshot():
            state = lab.state()["links"]
            snap = dict(
                client=state[0],
                udp=state[1],
                lanes=[[lane.stats.copy() for lane in p.channels] for p in paths],
            )
            if args.timeline:
                snap["exit"] = json.loads(lab.server_stats.read_text())
            return snap

        record("ready", snapshot())
        if args.timeline:
            done = threading.Event()

            def sample():
                while not done.wait(0.10):
                    record("sample", snapshot())

            monitor = threading.Thread(target=sample, daemon=True)
            monitor.start()
            lab.callback(monitor.join)
            lab.callback(done.set)
        if directional:
            limit = args.count / args.pps + 10
            report = json.loads(
                lab.cmd(
                    "probe",
                    "--mode",
                    args.flow,
                    "--target",
                    addr(lab.forward),
                    *options,
                    timeout=limit,
                )
            )
            record("client_probe", report)
            if sink.wait(timeout=limit):
                raise RuntimeError("sink failed")
            record("exit_probe", json.loads(result.read_text()))
        if args.flow in ("udp", "all"):
            record("udp", probe(args.count))
        if args.flow == "transition":
            for loss in [0.0, 0.12, 0.0]:
                for p in paths:
                    for lane in p.channels:
                        lane.loss = loss
                record("step", dict(loss=loss, echo=probe(args.count), **snapshot()))
        if args.flow in ("tcp", "mixed", "all", "cut"):
            for direction in ["U", "D"]:
                bulk = tasks.submit(transfer, lab.fixed, direction, args.mib)
                if args.flow == "cut" and direction == "U":
                    time.sleep(0.25)
                    for lane in paths[0].channels:
                        lane.enabled = False
                if args.flow in ("mixed", "all"):
                    time.sleep(0.10)
                    loaded = probe(args.count)
                    loaded["transfer_pending_at_probe_end"] = not bulk.done()
                    record("loaded_" + direction, loaded)
                record("tcp_" + direction, bulk.result(timeout=65))
                time.sleep(0.15)
                record("state_" + direction, snapshot())
        if args.timeline:
            done.set()
            monitor.join()
        record("end", snapshot())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("window")
    parser.add_argument(
        "--flow",
        choices=["udp", "mixed", "tcp", "transition", "cut", "send", "receive", "all"],
        default="all",
    )
    parser.add_argument("--mbps", type=float, default=30)
    parser.add_argument("--queue-ms", type=float, default=15)
    parser.add_argument("--delay-ms", type=float, default=10)
    parser.add_argument("--loss", type=float, default=0)
    parser.add_argument(
        "--paths", type=int, choices=range(9), default=1, help="0 for direct, unshaped"
    )
    parser.add_argument("--mib", type=int, default=4)
    parser.add_argument("--count", type=int, default=200)
    parser.add_argument("--size", type=int, default=128)
    parser.add_argument("--pps", type=int, default=200)
    parser.add_argument("--deadline-ms", type=int, default=45)
    parser.add_argument("--game", action="store_true")
    parser.add_argument("--timeline", action="store_true")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if not args.window.isidentifier():
        parser.error("use a neutral window identifier")
    if args.flow == "cut" and args.paths < 2:
        parser.error("cut requires at least two paths")
    if not 0 <= args.loss < 1 or min(args.mbps, args.count, args.pps, args.mib) <= 0:
        parser.error("use fractional loss below one, positive bandwidth, counts and size")
    dest = ROOT / "local" / "v1"
    dest.mkdir(parents=True, exist_ok=True)
    with (dest / (args.window + ".jsonl")).open("x") as out:
        lock = threading.Lock()

        def record(event, data):
            with lock:
                print(json.dumps(dict(utc=utc(), event=event, data=data)), file=out, flush=True)
            if event not in ["ready", "end", "sample"] and not event.startswith("state_"):
                print(args.window, event, data.get("echo", data), flush=True)

        record(
            "start",
            dict(args=vars(args), binary_sha256=hashlib.sha256(BIN.read_bytes()).hexdigest()),
        )
        try:
            measure(args, record)
        except BaseException:
            record("failed", dict(error=traceback.format_exc()))
            raise


if __name__ == "__main__":
    main()
