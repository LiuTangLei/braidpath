"""Resume an HTTPS download while exchanging interactive messages over a changing path."""

import argparse
import hashlib
import math
import subprocess
import time
from types import SimpleNamespace

from check_apps import file_site, report, transport_options, tunnel
from test_gateway import Lab, addr, exact, tcp
from measure import Lane, Shaper, payload
from test_transport import negotiate


MIB = 1 << 20
SIZE = 96 * MIB
PREFIX = 4 * MIB


class Downlink(Lane):
    def __init__(self, scenario):
        super().__init__(160, 50, 160, 0, 18)
        self.scenario = scenario
        self.changed = None
        self.restored = None

    def enqueue(self, now, packet, to, sock):
        # Apply changes at the bottleneck, including QUIC overhead and retransmits.
        if self.scenario == "delay":
            if self.changed is None and self.stats["bytes"] >= 128 * 1024:
                self.changed = now
                self.delay += 0.060
        elif self.changed is None and self.stats["bytes"] >= 16 * MIB:
            self.changed = now
            self.bps = 12e6
        elif self.changed is not None and self.restored is None and now - self.changed >= 8:
            self.restored = now
            self.bps = 160e6
        super().enqueue(now, packet, to, sock)


def exercise(f, native, boringssl, scenario):
    site, ca = file_site(f, native, boringssl)
    archive = f.docroot / "archive"
    with archive.open("wb") as out:
        out.writelines(payload(SIZE))
    shape = SimpleNamespace(mbps=24, delay_ms=50, queue_ms=160, loss=0)
    route = Shaper(f, f.entry, shape, 17)
    down = Downlink(scenario)
    route.channels[1] = down
    f.client([route.port], extra=tunnel(native))
    state = f.ready()
    if boringssl:
        assert all(x["transport"] == "webtransport" and x["tls"] == "boringssl" for x in state["links"])
    partial = f.path / "download"
    curl = ["curl", "-q", "-fsS", "--noproxy", "", "--http2", "--cacert", ca,
            "--max-time", "70", "-o", partial, "-w", "%{http_version} %{http_code} %{time_total}",
            site + "/archive"]
    echoes = []
    with tcp(f.socks) as sock:
        assert negotiate(sock, 1, f.tcp_port)[0] == 0
        start = time.monotonic()
        for scheme, args, size in [
            ("socks5h", ["--range", f"0-{PREFIX - 1}"], PREFIX),
            ("http", ["--continue-at", "-"], SIZE),
        ]:
            task = subprocess.Popen([*curl, "--proxy", scheme + "://" + addr(f.socks), *args],
                                    stdout=subprocess.PIPE, text=True)
            f.callback(f.kill, task)
            while task.poll() is None:
                line = f"line {len(echoes)}\n".encode()
                sent = time.monotonic()
                sock.sendall(line)
                assert exact(sock, len(line)) == line
                echoes.append((round((sent - start) * 1000), round((time.monotonic() - sent) * 1000, 3)))
                time.sleep(0.06)
            result = task.communicate()[0].split()
            report("transfer", proxy=scheme, curl=task.returncode, result=result,
                   received=partial.stat().st_size if partial.exists() else 0, expected=size)
            assert task.returncode == 0 and result[:2] == ["2", "206"]
            assert partial.stat().st_size == size
    with archive.open("rb") as source, partial.open("rb") as saved:
        digest = hashlib.file_digest(saved, "sha256").digest()
        assert digest == hashlib.file_digest(source, "sha256").digest()
    assert down.stats["bytes"] >= SIZE and down.changed is not None
    if scenario == "capacity":
        assert down.restored is not None
    changes = [round((t - start) * 1000) for t in (down.changed, down.restored) if t is not None]
    assert echoes[0][0] < changes[0] and echoes[-1][0] > changes[-1]
    times = sorted(ms for _, ms in echoes)
    report("samples", changes_ms=changes, echoes_ms=echoes)
    report("verified", bytes=SIZE, echo_count=len(times), p95_ms=times[math.ceil(0.95 * len(times)) - 1],
           max_ms=times[-1], down=down.stats, sha256=digest.hex())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=["delay", "capacity"])
    transport_options(parser)
    args = parser.parse_args()
    with Lab() as fixture:
        report("start", label="window_a" if args.native else "window_b", scenario=args.scenario,
               version=fixture.cmd("--version").strip(), boringssl=args.boringssl)
        exercise(fixture, args.native, args.boringssl, args.scenario)
