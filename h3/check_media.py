"""Exercise video seeks during an upload and download over a single HTTP/2 connection."""

import argparse
import hashlib
import subprocess
from pathlib import Path
from types import SimpleNamespace

from check_apps import report
from test_gateway import IP, Lab, addr, caddy, certificate_pin, prepare
from measure import Shaper


def exercise(f, native):
    prepare(f)
    cert = f.site / "cert.pem"
    site = f"https://localhost:{f.entry}"
    # Front-loaded cues let Chromium request the desired part of the file.
    subprocess.run([
        "ffmpeg", "-nostdin", "-loglevel", "error", "-f", "lavfi", "-i",
        "testsrc2=size=640x360:rate=15:duration=48", "-an", "-c:v", "libvpx",
        "-deadline", "realtime", "-cpu-used", "8", "-threads", "2", "-g", "15",
        "-b:v", "1800k", "-cues_to_front", "1", f.docroot / "sample.webm",
    ], check=True, timeout=60)
    archive = bytes(range(256)) * (96 * 1024)
    (f.docroot / "archive").write_bytes(archive)
    (f.docroot / "index.html").write_text('<title>Review</title><link rel="icon" href="data:,">')
    plugin = "" if native else f"""
    braidpath {{
        token_file "{f.token.as_posix()}"
        proxy
        proxy_allow_private
    }}"""
    f.config.write_text(f"""{{
    admin {addr(f.admin)}
    auto_https off
    servers {{
        webtransport
    }}
}}
{site} {{
    bind {IP}
    tls "{cert.as_posix()}" "{f.site.as_posix()}/key.pem"{plugin}
    header Cache-Control no-store
    root * "{f.docroot.as_posix()}"
    reverse_proxy /api/* {addr(f.backends[0].server_port)}
    file_server
}}
""")
    caddy(f, "run")
    if native:
        f.single()
    # Shape only proxy transport. The origin and the browser stay on loopback.
    shape = SimpleNamespace(mbps=32, delay_ms=40, queue_ms=120, loss=0)
    route = Shaper(f, f.entry, shape, 17)
    route.channels[0].bps = 12e6
    f.client([route.port], extra=[] if native else ["--webtransport"])
    f.ready()
    script = Path(__file__).resolve().parent / "testdata" / "media.cjs"
    subprocess.run([
        "node", script, site, certificate_pin(cert), "http://" + addr(f.socks),
        hashlib.sha256(archive).hexdigest(),
    ], check=True, cwd=f.path, timeout=60)
    saved, = f.backends[0].received
    assert saved[0] == "/api/save" and saved[2] == bytes(range(256)) * (32 * 1024)
    up, down = [lane.stats["bytes"] for lane in route.channels]
    assert up >= len(saved[2]) and down >= len(archive) + len(saved[2])
    report("verified", upload=len(saved[2]), download=len(archive), tunnel_tx=up, tunnel_rx=down)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true", help="compare with the native server")
    args = parser.parse_args()
    with Lab() as fixture:
        report("start", label="window_a" if args.native else "window_b",
               version=fixture.cmd("--version").strip())
        exercise(fixture, args.native)
