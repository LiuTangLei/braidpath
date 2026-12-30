"""Visit a Caddy site over HTTP/2 and HTTP/3 during a tunneled download and live reload."""

import subprocess
from pathlib import Path

from check_apps import report
from test_gateway import IP, Lab, addr, caddy, certificate_pin, prepare, replace_config, short_leaf, until


def visit(f):
    prepare(f)
    # The handshake client only pins short-lived WebTransport leaves.
    short_leaf(f)
    cert = f.site / "cert.pem"
    pin = certificate_pin(cert)
    body = bytes(range(251)) * 118000
    (f.docroot / "book").write_bytes(body)
    (f.docroot / "index.html").write_text('<title>Workspace</title><link rel="icon" href="data:,">')
    f.config.write_text(f"""{{
    admin {addr(f.admin)}
    auto_https off
    servers {{
        webtransport
    }}
}}
https://localhost:{f.entry} {{
    bind {IP}
    tls "{cert.as_posix()}" "{f.site.as_posix()}/key.pem"
    braidpath {{
        token_file "{f.token.as_posix()}"
        proxy
        proxy_allow_private
    }}
    header Cache-Control no-store
    root * "{f.docroot.as_posix()}"
    respond /version "before"
    reverse_proxy /api/* {addr(f.backends[0].server_port)} {addr(f.backends[1].server_port)} {{
        lb_policy round_robin
    }}
    file_server
}}
""")
    caddy(f, "run")
    site = f"https://localhost:{f.entry}"
    f.client(extra=["--webtransport"])
    f.ready()

    # Let both profiles load the page before starting the bounded transfer.
    script = Path(__file__).resolve().parent / "testdata" / "visitor.cjs"
    visitors = {}
    for protocol in ("h2", "h3"):
        proc = subprocess.Popen(["node", script, site, pin, protocol], cwd=f.path)
        f.callback(f.kill, proc)
        visitors[protocol] = proc

    def reached(stage):
        for protocol, proc in visitors.items():
            assert proc.poll() is None, f"{protocol} exited before {stage}"
        return all((f.path / f"{protocol}.{stage}").exists() for protocol in visitors)

    until(lambda: reached("ready"), 20)
    path = f.path / "received"
    transfer = subprocess.Popen([
        "curl", "-q", "-fsS", "--cacert", cert, "--proxy", "http://" + addr(f.socks),
        "--noproxy", "", "--max-time", "25", "--limit-rate", "4M", "-o", path, site + "/book",
    ])
    f.callback(f.kill, transfer)
    until(lambda: path.stat().st_size >= 524288)
    (f.path / "start").touch()
    until(lambda: reached("active"))
    report("reload", downloaded=path.stat().st_size)
    replace_config(f, f.config.read_text().replace('"before"', '"after"'))
    assert transfer.poll() is None and path.stat().st_size < len(body)
    for protocol, proc in visitors.items():
        assert proc.wait(timeout=20) == 0, protocol
    assert transfer.wait(timeout=26) == 0
    assert path.read_bytes() == body
    received = sum(p["rx_bytes"] for link in f.state()["links"] if link["session"]
                   for p in link["session"]["paths"])
    assert received >= len(body)
    saved = [data for server in f.backends for _, _, data in server.received]
    assert all(server.received for server in f.backends)
    assert sorted(saved) == sorted(f"{p}/{i}".encode() for p in visitors for i in range(30))
    report("verified", bytes=len(body), tunnel_rx=received, posts=len(saved))


if __name__ == "__main__":
    with Lab() as fixture:
        visit(fixture)
