"""Loopback fixtures for the executable. All identities are ephemeral."""

import contextlib
import errno
import json
import os
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(
    os.environ.get(
        "BRAIDPATH_BIN",
        ROOT / "target" / "release" / ("braidpath.exe" if os.name == "nt" else "braidpath"),
    )
)
IP = "127.0.0.1"


def addr(port):
    return f"{IP}:{port}"


def ports(count, *, udp=False, http3=False):
    """Hold the whole group until all endpoints have distinct port numbers."""
    assert not (http3 and udp)
    with contextlib.ExitStack() as held:
        result = []
        while len(result) < count:
            sock = held.enter_context(socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM))
            sock.bind((IP, 0))
            if http3 and not result:
                # HTTPS and HTTP/3 share the first port. Skip an existing UDP listener.
                quic = held.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                try:
                    quic.bind(sock.getsockname())
                except OSError as exc:
                    if exc.errno == errno.EADDRINUSE:
                        continue
                    raise
            result.append(sock.getsockname()[1])
        return result


def port(udp=False):
    return ports(1, udp=udp)[0]


def exact(s, n):
    data = bytearray()
    while len(data) < n:
        part = s.recv(n - len(data))
        if not part:
            raise EOFError(f"got {len(data)} of {n} bytes")
        data.extend(part)
    return bytes(data)


def tcp(port, timeout=8):
    return socket.create_connection((IP, port), timeout)


def udp(timeout=3):
    sock = socket.socket(type=socket.SOCK_DGRAM)
    sock.bind((IP, 0))
    sock.settimeout(timeout)
    return sock


def until(fn, limit=9):
    end = time.monotonic() + limit
    while True:
        try:
            result = fn()
            if result:
                return result
        except (FileNotFoundError, json.JSONDecodeError, ConnectionRefusedError):
            pass
        if time.monotonic() > end:
            raise TimeoutError("fixture not ready")
        time.sleep(0.04)


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(15)
        while block := self.request.recv(65536):
            self.request.sendall(block)
        self.request.sendall(b"END")


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    # Keep the echo target's accept backlog above the parallel-flow workload.
    request_queue_size = 128


class Lab(contextlib.ExitStack):
    def __enter__(self):
        super().__enter__()
        root = ROOT / "local" / "test"
        root.mkdir(parents=True, exist_ok=True)
        self.path = Path(self.enter_context(tempfile.TemporaryDirectory(dir=root)))
        self.logs = []
        return self

    def __exit__(self, kind, value, tb):
        if kind:
            for path in self.logs:
                print(path.stem, path.read_text(errors="replace")[-1200:])
        return super().__exit__(kind, value, tb)

    def cmd(self, *args, timeout=12):
        proc = subprocess.run([BIN, *map(str, args)], capture_output=True, timeout=timeout)
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode(errors="replace"))
        return proc.stdout.decode()

    def start(self, *args):
        path = self.path / f"{args[0]}-{len(self.logs)}.log"
        self.logs.append(path)
        with path.open("wb") as log:
            proc = subprocess.Popen([BIN, *map(str, args)], stdout=log, stderr=log)
        self.callback(self.kill, proc)
        return proc

    @staticmethod
    def kill(proc):
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    def targets(self, handler=Echo):
        server = self.enter_context(Server((IP, 0), handler))
        threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
        self.callback(server.shutdown)
        ready = self.path / "ready"
        self.start("echo", "--listen", addr(0), "--ready-file", ready)
        self.udp_port = int(until(lambda: json.loads(ready.read_text()))["address"].split(":")[-1])
        self.tcp_port = server.server_address[1]

    def single(self, private=True, stats=False, webtransport=False):
        self.identity = self.path / "identity"
        self.cmd("init", "--dir", self.identity)
        self.token = self.identity / "token"
        self.trust = ["--ca", self.identity / "cert.pem", "--server-name", "localhost"]
        self.entry = port(True)
        server = [
            "server",
            "--listen",
            addr(self.entry),
            "--target",
            addr(self.udp_port),
            "--tcp-target",
            addr(self.tcp_port),
            "--cert",
            self.identity / "cert.pem",
            "--key",
            self.identity / "key.pem",
            "--token-file",
            self.token,
            "--proxy",
        ]
        if webtransport:
            server.extend(["--webtransport-domain", "localhost"])
        if private:
            server.append("--proxy-allow-private")
        if stats:
            self.server_stats = self.path / "exit-stats"
            server.extend(["--stats-file", self.server_stats, "--stats-interval-ms", "100"])
        self.server = self.start(*server)
        self.server_cmd = server

    def client(self, entrances=None, game=False, extra=(), token=None):
        self.fixed, self.socks = ports(2)
        self.forward = port(True)
        args = [
            "client",
            "--tcp-listen",
            addr(self.fixed),
            "--listen",
            addr(self.forward),
            "--proxy-listen",
            addr(self.socks),
            *self.trust,
            "--token-file",
            token or self.token,
        ]
        if game:
            args.append("--game-mode")
        for p in entrances or [self.entry]:
            args.extend(["--entrance", addr(p) if isinstance(p, int) else p])
        return self.launch([*args, *extra])

    def launch(self, args):
        self.stats = self.path / f"stats{len(self.logs)}"
        return self.start(*args, "--stats-file", self.stats, "--stats-interval-ms", "100")

    @staticmethod
    def snapshot(path):
        # Windows can deny opens during the reporter's atomic replace.
        # Only retry this read. Never resend a probe or reuse stale stats.
        for delay in (0.002, 0.008, 0.020):
            try:
                return json.loads(path.read_text())
            except PermissionError:
                if os.name != "nt":
                    raise
                time.sleep(delay)
        return json.loads(path.read_text())

    def state(self):
        return self.snapshot(self.stats)

    def exit_state(self):
        return self.snapshot(self.server_stats)

    def ready(self, paths=1, *, observe=None):
        def check():
            state = self.state()
            if observe is not None:
                observe(state)
            if all(
                len((link["session"] or {}).get("paths", [])) >= paths for link in state["links"]
            ):
                return state

        try:
            return until(check, 14)
        except TimeoutError:
            if self.stats.exists():
                print(self.state())
            raise
