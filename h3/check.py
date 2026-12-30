"""Loopback ACME issuance, renewal and offline restart with a real Pebble CA."""

import argparse
import datetime
import http.client
import json
import os
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
import lab
from test_gateway import caddy

DOMAIN = "origin.test"


def record(message):
    print(datetime.datetime.now(datetime.timezone.utc).isoformat(), message, flush=True)


class DNS(socketserver.BaseRequestHandler):
    """Resolve only the fixture hostname for Pebble's TCP DNS client."""

    def handle(self):
        size = int.from_bytes(lab.exact(self.request, 2), "big")
        query = lab.exact(self.request, size)
        assert query[12:-4] == b"\x06origin\x04test\x00"
        answer = b""
        if query[-4:] == b"\x00\x01\x00\x01":
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 0, 4) + socket.inet_aton(lab.IP)
        reply = query[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
        reply += query[12:] + answer
        self.request.sendall(len(reply).to_bytes(2, "big") + reply)


def pebble(f, executable):
    dns = f.enter_context(lab.Server((lab.IP, 0), DNS))
    threading.Thread(target=dns.serve_forever, args=(0.05,), daemon=True).start()
    f.callback(dns.shutdown)
    f.entry, directory, admin = lab.ports(3, http3=True)
    ca = f.path / "directory"
    f.cmd("init", "--dir", ca)
    config = f.path / "pebble.json"
    config.write_text(json.dumps({"pebble": {
        "listenAddress": lab.addr(directory),
        "managementListenAddress": lab.addr(admin),
        "certificate": str(ca / "cert.pem"),
        "privateKey": str(ca / "key.pem"),
        "keyAlgorithm": "ecdsa",
        "tlsPort": f.entry,
        "profiles": {"default": {"description": "loopback", "validityPeriod": 25}},
    }}))
    path = f.path / "pebble.log"
    f.logs.append(path)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PEBBLE_")}
    env.update(PEBBLE_VA_NOSLEEP="1", PEBBLE_WFE_NONCEREJECT="0", TZ="UTC")
    with path.open("wb") as log:
        proc = subprocess.Popen(
            [executable, "-config", config, "-dnsserver", lab.addr(dns.server_address[1])],
            stdout=log, stderr=log, env=env,
        )
    f.callback(f.kill, proc)
    context = ssl.create_default_context(cafile=str(ca / "cert.pem"))

    def fetch_root():
        assert proc.poll() is None
        conn = http.client.HTTPSConnection("localhost", admin, timeout=3, context=context)
        try:
            conn.request("GET", "/roots/0")
            response = conn.getresponse()
            assert response.status == 200
            return response.read()
        finally:
            conn.close()

    root = f.path / "issuer.pem"
    root.write_bytes(lab.until(fetch_root))
    return proc, root, f"https://localhost:{directory}/dir"


def https_cert(port, ctx):
    with ctx.wrap_socket(lab.tcp(port), server_hostname=DOMAIN) as conn:
        cert = conn.getpeercert(), conn.getpeercert(binary_form=True)
        conn.sendall(b"GET / HTTP/1.1\r\nHost: origin.test\r\nConnection: close\r\n\r\n")
        response = http.client.HTTPResponse(conn)
        response.begin()
        assert response.status == 200 and response.read() == b"web origin"
        return cert


def wait_for_certificate(f, limit):
    # Both TCP listen and ACME issuance can precede TLS cache insertion.
    # Each Caddy process has its own log, including the offline restart.
    def cached():
        assert f.gateway.poll() is None, "Caddy exited before loading the certificate"
        for line in f.log.read_text(errors="replace").splitlines():
            if "cached_managed_cert" not in line:
                continue
            event = json.loads(line)
            if event.get("name") == "cached_managed_cert" and DOMAIN in event["data"]["sans"]:
                return True

    lab.until(cached, limit)
    record(f"managed certificate cached for {DOMAIN}")


def echo(sock, data):
    sock.sendall(data)
    assert lab.exact(sock, len(data)) == data


def check(executable):
    with lab.Lab() as f:
        f.targets()
        ca, root, directory = pebble(f, executable)
        f.token = f.path / "token"
        f.token.write_text(os.urandom(32).hex())
        cache = f.path / "data" / "caddy"
        f.config = f.path / "Caddyfile"
        f.config.write_text(f'''{{
    debug
    admin off
    auto_https disable_redirects
    https_port {f.entry}
    renew_interval 1s
    renewal_window_ratio 0.5
    servers {{
        webtransport
    }}
}}
https://{DOMAIN}:{f.entry} {{
    bind {lab.IP}
    tls {{
        issuer acme {{
            dir {directory}
            trusted_roots "{(f.path / 'directory' / 'cert.pem').as_posix()}"
            disable_http_challenge
            alt_tlsalpn_port {f.entry}
        }}
    }}
    braidpath {{
        token_file "{f.token.as_posix()}"
        target {lab.addr(f.udp_port)}
        tcp_target {lab.addr(f.tcp_port)}
    }}
    respond "web origin"
}}
''')
        caddy(f, "validate")
        assert not list(cache.glob("certificates/**/*.crt"))
        server = caddy(f, "run")
        log = f.log
        ctx = ssl.create_default_context(cafile=str(root))
        lab.until(lambda: "certificate obtained successfully" in log.read_text(), 20)

        wait_for_certificate(f, 2)
        first, _ = https_cert(f.entry, ctx)
        assert f.cmd("get", "--entrance", lab.addr(f.entry), "--server-name", DOMAIN, "--ca", root) == "web origin"
        record("Caddy TLS-ALPN-01 issuance and verified HTTPS and HTTP/3 passed")
        if os.name == "posix":
            keys = list(cache.glob("certificates/**/*.key"))
            assert keys and all(p.stat().st_mode & 0o077 == 0 for p in keys)

        # Public roots must not silently trust this private issuer.
        f.trust = ["--server-name", DOMAIN]
        flags = ["--webtransport", "--paths", "1"]
        bad = f.client(extra=flags)
        lab.until(lambda: all(link["errors"] for link in f.state()["links"]))
        assert all(not link["session"] for link in f.state()["links"])
        f.kill(bad)
        f.trust += ["--ca", root]
        client = f.client(extra=flags)
        f.ready()
        with lab.tcp(f.fixed) as active:
            # Keep the same application connection alive beyond the first
            # certificate's expiry. A fresh client must get the new identity.
            expiry = ssl.cert_time_to_seconds(first["notAfter"])
            while time.time() <= expiry:
                echo(active, b"active")
                time.sleep(0.5)
            assert "certificate renewed successfully" in log.read_text()
            renewed, active_leaf = https_cert(f.entry, ctx)
            assert renewed["serialNumber"] != first["serialNumber"]
            record(f"renewed leaf {renewed['serialNumber']} expires {renewed['notAfter']}")
            echo(active, b"renewed")
            record("automatic renewal and continuous WebTransport stream passed")
        f.kill(client)
        game = f.client(game=True, extra=flags)
        f.ready()
        with lab.udp() as sock:
            sock.sendto(b"fresh", (lab.IP, f.forward))
            assert sock.recv(32) == b"fresh"
        f.kill(game)
        record("fresh game client verified the replacement after first certificate expiry")

        f.kill(ca)
        f.kill(server)
        # A second renewal may finish while the fresh game client connects.
        # With both processes stopped, the first PEM block is the exact leaf
        # that Caddy must load without access to the issuer.
        chain, = cache.glob("certificates/**/*.crt")
        pem, end, _ = chain.read_text().partition("-----END CERTIFICATE-----")
        stored_leaf = ssl.PEM_cert_to_DER_cert(pem + end)
        if stored_leaf != active_leaf:
            assert log.read_text().count("certificate renewed successfully") >= 2
            record("another renewal completed before shutdown")
        caddy(f, "run")
        wait_for_certificate(f, 2)
        offline, offline_leaf = https_cert(f.entry, ctx)
        record(f"offline leaf {offline['serialNumber']} expires {offline['notAfter']}")
        assert offline["serialNumber"] != first["serialNumber"]
        assert offline_leaf == stored_leaf
        f.client(extra=flags)
        f.ready()
        with lab.tcp(f.fixed) as sock:
            echo(sock, b"offline")
        record("offline restart reused the renewed certificate for HTTPS and WebTransport")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pebble", type=Path, help="path to the Pebble test executable")
    check(parser.parse_args().pebble.resolve())
