"""A site can enable and remove the BraidPath module in Caddy without replacing its web routes."""

import base64
import concurrent.futures
import hashlib
import http.client
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bench"))
from lab import BIN, IP, Lab, addr, exact, port, ports, tcp, udp, until

CADDY = Path(os.environ.get("CADDY_BIN", BIN.with_name("caddy"))).resolve()


class Upstream(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.received.append((self.path, self.headers, data))
        if self.path == "/api/hold":
            self.server.started.set()
            assert self.server.release.wait(8)
        self.send_response(201)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Backend", self.server.label)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path != "/socket" or self.headers.get("Upgrade", "").lower() != "websocket":
            self.send_error(404)
            return
        key = self.headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(hashlib.sha1(key.encode()).digest()).decode())
        self.end_headers()
        self.close_connection = True
        while header := self.rfile.read(2):
            assert header[0] == 0x82 and header[1] & 128
            mask = self.rfile.read(4)
            data = self.rfile.read(header[1] & 127)
            self.wfile.write(bytes((0x82, len(data))) + bytes(v ^ mask[i % 4] for i, v in enumerate(data)))

    def log_message(self, *args):
        pass


def backend(f, label):
    upstream = f.enter_context(http.server.ThreadingHTTPServer((IP, 0), Upstream))
    upstream.label = label
    upstream.received = []
    upstream.started, upstream.release = threading.Event(), threading.Event()
    threading.Thread(target=upstream.serve_forever, args=(0.05,), daemon=True).start()
    f.callback(upstream.shutdown)
    return upstream


def certificate_pin(cert):
    key = subprocess.check_output(["openssl", "x509", "-in", cert, "-noout", "-pubkey"])
    der = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "der"], input=key)
    return base64.b64encode(hashlib.sha256(der).digest()).decode()


def caddy_env(f):
    return dict(os.environ, HOME=str(f.path), XDG_DATA_HOME=str(f.path / "data"),
                XDG_CONFIG_HOME=str(f.path / "config"))


def caddy(f, action, check=True, executable=CADDY):
    cmd = [executable, action, "--config", f.config]
    if action == "reload":
        cmd += ["--address", addr(f.admin), "--force"]
    if action != "run":
        result = subprocess.run(cmd, cwd=f.path, env=caddy_env(f), text=True,
                                capture_output=True, timeout=12)
        if check and result.returncode:
            raise RuntimeError(result.stderr)
        return result
    f.log = f.path / f"caddy-{len(f.logs)}.log"
    f.logs.append(f.log)
    with f.log.open("wb") as log:
        f.gateway = subprocess.Popen(cmd, cwd=f.path, env=caddy_env(f), stdout=log, stderr=log)
    f.callback(f.kill, f.gateway)

    def ready():
        assert f.gateway.poll() is None, "Caddy exited during startup"
        with tcp(f.entry):
            return True

    until(ready)
    return f.gateway


def prepare(f):
    f.targets()
    f.config = f.path / "Caddyfile"
    f.site, f.other = f.path / "one", f.path / "two"
    f.cmd("init", "--dir", f.site)
    f.cmd("init", "--dir", f.other, "--name", "static.test")
    f.token = f.site / "token"
    f.trust = ["--server-name", "localhost", "--ca", f.site / "ca.pem"]
    f.docroot = f.path / "public"
    f.docroot.mkdir()
    (f.docroot / "index.html").write_bytes(b"static site")
    f.backends = [backend(f, label) for label in ("one", "two")]
    f.entry, f.plain, f.admin = ports(3, http3=True)


def short_leaf(f, path=None):
    path = path or f.site
    conf = f.path / "openssl.cnf"
    conf.write_text("""[req]
prompt = no
distinguished_name = dn
x509_extensions = leaf
[dn]
CN = localhost
[leaf]
subjectAltName = DNS:localhost
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
""")
    subprocess.run(["openssl", "req", "-x509", "-new", "-days", "10", "-sha256",
                    "-key", path / "key.pem", "-out", path / "cert.pem", "-config", conf],
                   check=True, capture_output=True)
    (path / "ca.pem").write_bytes((path / "cert.pem").read_bytes())


def config(f, enabled=True, text="home"):
    first, second = [addr(s.server_port) for s in f.backends]
    plugin = f'''
    braidpath {{
        token_file "{f.token.as_posix()}"
        target {addr(f.udp_port)}
        tcp_target {addr(f.tcp_port)}
    }}''' if enabled else ""
    return f'''{{
    admin {addr(f.admin)}
    auto_https off
    servers {{
        webtransport
    }}
}}
http://localhost:{f.plain} {{
    bind {IP}
    respond "{text}"
}}
https://localhost:{f.entry} {{
    bind {IP}
    tls "{f.site.as_posix()}/cert.pem" "{f.site.as_posix()}/key.pem"
    header ?Alt-Svc `h3=":{f.entry}"; ma=86400`{plugin}
    handle /api/* {{
        reverse_proxy {first} {second} {{
            lb_policy round_robin
            header_up X-Real-IP {{remote_host}}
        }}
    }}
    handle /socket {{
        reverse_proxy {first} {{
            stream_close_delay 30s
        }}
    }}
    handle {{
        respond "{text}"
    }}
}}
https://static.test:{f.entry} {{
    bind {IP}
    tls "{f.other.as_posix()}/cert.pem" "{f.other.as_posix()}/key.pem"
    header ?Alt-Svc `h3=":{f.entry}"; ma=86400`
    root * "{f.docroot.as_posix()}"
    file_server
}}
'''


def start(f, enabled=True):
    f.config.write_text(config(f, enabled))
    caddy(f, "run")


def replace_config(f, data, valid=True):
    f.config.write_text(data)
    result = caddy(f, "reload", check=False)
    assert (result.returncode == 0) == valid, result.stderr
    assert f.gateway.poll() is None


def tls(f, other=False, protocols=("http/1.1",)):
    ca = (f.other if other else f.site) / "ca.pem"
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.set_alpn_protocols(list(protocols))
    return ctx.wrap_socket(tcp(f.entry), server_hostname="static.test" if other else "localhost")


def h3(f, other=False):
    trust = ["--server-name", "static.test", "--ca", f.other / "ca.pem"] if other else f.trust
    return f.cmd("get", "--entrance", addr(f.entry), *trust)


def request(sock, path="/transport", host="localhost", body=None):
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode()
    if body is not None:
        request = f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
    sock.sendall(request)
    response = http_client_response(sock)
    return response.status, response.headers, response.read()


def http_client_response(sock):
    response = http.client.HTTPResponse(sock)
    response.begin()
    return response


def websocket(sock):
    sock.sendall(
        b"GET /socket HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
        b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        b"Sec-WebSocket-Version: 13\r\n\r\n"
    )
    response = http_client_response(sock)
    assert response.status == 101, response.status
    assert response.headers["Sec-WebSocket-Accept"] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    response.close()


def frame(sock, data):
    mask = os.urandom(4)
    sock.sendall(bytes((0x82, 128 + len(data))) + mask + bytes(v ^ mask[i % 4] for i, v in enumerate(data)))
    assert exact(sock, len(data) + 2) == bytes((0x82, len(data))) + data


def denied(f, other=False, token=None):
    trust = f.trust
    if other:
        f.trust = ["--server-name", "static.test", "--ca", f.other / "ca.pem"]
    proc = f.client(extra=["--webtransport", "--paths", "1"], token=token)
    until(lambda: all(link["errors"] for link in f.state()["links"]))
    assert all(not link["session"] for link in f.state()["links"])
    f.kill(proc)
    f.trust = trust


class Gateway(unittest.TestCase):
    def test_single_executable(self):
        with Lab() as f:
            prepare(f)
            f.config.write_text(config(f))
            directory = f.path / "bin"
            directory.mkdir()
            executable = directory / "caddy"
            shutil.copy(CADDY, executable)
            caddy(f, "run", executable=executable)
            with tls(f) as ws:
                websocket(ws)
                f.client(extra=["--webtransport", "--paths", "2"])
                f.ready(2)
                with tcp(f.fixed) as stream:
                    stream.sendall(b"embedded")
                    self.assertEqual(exact(stream, 8), b"embedded")
                    if sys.platform == "linux":
                        tasks = Path(f"/proc/{f.gateway.pid}/task")
                        children = {pid for p in tasks.glob("*/children") for pid in p.read_text().split()}
                        self.assertFalse(children)
                    self.assertEqual(list(directory.iterdir()), [executable])
                    self.assertEqual(h3(f), "home")
                    frame(ws, b"shared listener")

    def test_token_rotation_keeps_existing_session_isolated(self):
        with Lab() as f:
            prepare(f)
            start(f)
            f.client(extra=["--webtransport", "--paths", "1"])
            f.ready()
            with tcp(f.fixed) as active:
                active.sendall(b"before")
                self.assertEqual(exact(active, 6), b"before")
                prior = f.path / "prior"
                f.token.rename(prior)
                f.token.write_text(os.urandom(32).hex())
                replace_config(f, config(f))
                denied(f, token=prior)
                f.client(extra=["--webtransport", "--paths", "1"])
                f.ready()
                with tcp(f.fixed) as fresh:
                    fresh.sendall(b"fresh")
                    self.assertEqual(exact(fresh, 5), b"fresh")
                active.sendall(b"after")
                self.assertEqual(exact(active, 5), b"after")

    def test_client_checks_caddy_certificate_and_dns_name(self):
        with Lab() as f:
            prepare(f)
            # Serve a known certificate even when the client asks for an
            # unknown name, so the name check happens on the client.
            site = config(f).replace("    auto_https off", "    auto_https off\n    fallback_sni localhost")
            f.config.write_text(site)
            caddy(f, "run")
            trust = f.trust
            for name, root in (("localhost", f.other), ("unknown.test", f.site)):
                f.trust = ["--server-name", name, "--ca", root / "ca.pem"]
                denied(f)
                for link in f.state()["links"]:
                    self.assertEqual(link["tls"], "boringssl")
                    self.assertTrue(link["errors"] and all("bad certificate" in e for e in link["errors"].values()), link)
            f.trust = trust
            f.client(extra=["--webtransport", "--paths", "1"])
            f.ready()
            with tcp(f.fixed) as conn:
                conn.sendall(b"ok")
                self.assertEqual(exact(conn, 2), b"ok")

    def test_caddy_resumes_settings_and_recovers_after_ticket_rejection(self):
        with Lab() as f:
            prepare(f)
            start(f)
            relay = port(True)
            args = ["relay", "--listen", addr(relay), "--target", addr(f.entry), "--allow-source", IP]
            proc = f.start(*args)
            f.client([relay], extra=["--webtransport", "--paths", "1"])
            for result in ("cold", "accepted", "rejected"):
                if result != "cold":
                    f.kill(proc)
                    until(lambda: all(not link["session"] for link in f.state()["links"]), 12)
                    if result == "rejected":
                        f.kill(f.gateway)
                        # Caddy snapshots the 0-RTT policy on its UDP listener.
                        site = config(f).replace("        webtransport", "        webtransport\n        0rtt off")
                        f.config.write_text(site)
                        caddy(f, "run")
                    proc = f.start(*args)
                state = f.ready()
                for link in state["links"]:
                    counts = link["zero_rtt"]
                    if result == "cold":
                        self.assertEqual(counts["attempted"], 0)
                    else:
                        self.assertGreater(counts[result], 0)
                with tcp(f.fixed) as conn:
                    data = os.urandom(4096)
                    conn.sendall(data)
                    self.assertEqual(exact(conn, len(data)), data)
                self.assertEqual(h3(f, other=True), "static site")

    def test_application_https_keeps_its_own_identity(self):
        # Use the second site as a controlled HTTPS destination. The client
        # trusts only its certificate inside the BraidPath transport.
        with Lab() as f:
            prepare(f)
            f.tcp_port = f.entry
            start(f)
            f.client(extra=["--webtransport", "--paths", "1"])
            f.ready()
            dest = f.other / "cert.pem"
            ctx = ssl.create_default_context(cafile=str(f.other / "ca.pem"))
            with ctx.wrap_socket(tcp(f.fixed), server_hostname="static.test") as page:
                self.assertEqual(page.getpeercert(binary_form=True), ssl.PEM_cert_to_DER_cert(dest.read_text()))
                self.assertEqual(request(page, "/", "static.test")[2], b"static site")

    def test_media_segment_during_a_large_download(self):
        with Lab() as f:
            prepare(f)
            f.tcp_port = f.entry
            size = 64 << 20
            with (f.docroot / "archive").open("wb") as archive:
                archive.truncate(size)
            segment = os.urandom(256 << 10)
            (f.docroot / "segment.ts").write_bytes(segment)
            start(f)
            f.client(extra=["--webtransport", "--paths", "1"])
            f.ready()
            ctx = ssl.create_default_context(cafile=str(f.other / "ca.pem"))

            def connect():
                return f.enter_context(ctx.wrap_socket(tcp(f.fixed), server_hostname="static.test"))

            movie, download = connect(), connect()
            download.sendall(b"GET /archive HTTP/1.1\r\nHost: static.test\r\n\r\n")
            response = http_client_response(download)
            self.assertEqual(response.status, 200)
            self.assertEqual(response.read(1 << 20), bytes(1 << 20))

            def drain():
                total = 1 << 20
                while part := response.read(256 << 10):
                    total += len(part)
                return total

            # A transfer that continually reclaims its own write slots
            # can starve another socket even though both eventually finish.
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                file = pool.submit(drain)
                status, _, body = request(movie, "/segment.ts", "static.test")
                self.assertEqual(status, 200)
                self.assertEqual(body, segment)
                self.assertFalse(file.done(), "segment waited for the entire archive")
                self.assertEqual(file.result(), size)

    def test_game_does_not_keep_sending_startup_copies(self):
        with Lab() as f, udp() as sock:
            prepare(f)
            start(f)
            f.client(game=True, extra=["--webtransport", "--paths", "2"])
            f.ready(2)
            sock.connect((IP, f.forward))

            def received(n):
                for link in f.state()["links"]:
                    session = link["session"]
                    if session and session["datagrams_delivered"] >= n:
                        return sum(p["rx_bytes"] for p in session["paths"])

            # A media packet spans two fragments. Once the path has sent
            # enough packets, it should get one backup on loss-free loopback.
            for i in range(192):
                packet = i.to_bytes(4, "big") + os.urandom(1196)
                sock.send(packet)
                self.assertEqual(sock.recv(2048), packet)
                if i == 95:
                    before = until(lambda: received(96))
                time.sleep(0.002)
            after = until(lambda: received(192))
            self.assertLess(after - before, 3 * 96 * len(packet))

    def test_concurrent_flows(self):
        with Lab() as f:
            prepare(f)
            start(f)
            f.client(extra=["--webtransport", "--paths", "2"])
            f.ready(2)

            def transfer():
                payload = os.urandom(256 * 1024 + 17)
                with tcp(f.fixed) as stream:
                    stream.sendall(payload)
                    stream.shutdown(socket.SHUT_WR)
                    self.assertEqual(exact(stream, len(payload) + 3), payload + b"END")
                    self.assertEqual(stream.recv(1), b"")

            with concurrent.futures.ThreadPoolExecutor(3) as pool:
                flows = [pool.submit(transfer) for _ in range(3)]
                with udp() as sock:
                    packet = os.urandom(4096)
                    sock.sendto(packet, (IP, f.forward))
                    self.assertEqual(sock.recv(8192), packet)
                # An unrelated site shares the listener while the tunnel
                # is active, including when macOS batches the UDP reads.
                self.assertEqual(h3(f, other=True), "static site")
                self.assertEqual(h3(f), "home")
                for flow in flows:
                    flow.result()

    def test_one_way_failure_keeps_the_same_stream_and_fin(self):
        for direction in ("uplink", "downlink"):
            with self.subTest(direction=direction):
                self.check_one_way_failure(direction)

    def check_one_way_failure(self, direction):
        from collections import Counter
        from types import SimpleNamespace
        from measure import Shaper

        with Lab() as f, concurrent.futures.ThreadPoolExecutor(1) as pool:
            prepare(f)
            start(f)
            link = Shaper(f, f.entry, SimpleNamespace(delay_ms=0, mbps=160, queue_ms=24, loss=0), 1)
            lane = link.channels[0 if direction == "uplink" else 1]
            enqueue = lane.enqueue
            delivered = Counter()
            blocked = None

            def forward(now, packet, to, sock):
                # Uplink packets have one destination but separate sockets.
                leg = sock if direction == "uplink" else to
                if leg == blocked:
                    lane.stats["blackhole"] += 1
                    return
                delivered[leg] += len(packet)
                enqueue(now, packet, to, sock)

            lane.enqueue = forward
            f.client([link.port], extra=["--webtransport"])
            f.ready(2)
            with tcp(f.fixed) as stream:
                def exchange(n):
                    payload = os.urandom(n)
                    sent = pool.submit(stream.sendall, payload)
                    self.assertTrue(exact(stream, n) == payload)
                    sent.result()

                exchange((4 << 20) + 23)
                # Lose only the busy leg, including through FIN. Keep the
                # opposite direction and the companion socket operational.
                blocked = delivered.most_common(1)[0][0]
                exchange((2 << 20) + 41)
                self.assertGreater(lane.stats["blackhole"], 0)
                stream.shutdown(socket.SHUT_WR)
                self.assertEqual(exact(stream, 3), b"END")
                self.assertEqual(stream.recv(1), b"")

    def test_example_proxy(self):
        from test_transport import negotiate

        with Lab() as f:
            f.targets()
            f.entry, f.plain, f.admin = ports(3, http3=True)
            f.config = f.path / "Caddyfile"
            f.token = f.path / "local" / "token"
            f.token.parent.mkdir()
            f.token.write_text(os.urandom(32).hex())
            example = Path(__file__).with_name("Caddyfile").read_text()
            example = example.replace(":7080", f":{f.plain}").replace(":7443", f":{f.entry}")
            example = example.replace(":7201", f":{f.admin}")
            f.config.write_text(example)
            caddy(f, "validate")
            caddy(f, "run")
            store = f.path / "data/caddy"
            root = store / "pki/authorities/local/root.crt"
            f.trust = ["--server-name", "localhost", "--ca", root]
            with until(lambda: tcp(f.plain)) as plain:
                status, headers, _ = request(plain, "/check?q=1", f"localhost:{f.plain}")
                self.assertIn(status, (301, 302, 307, 308))
                self.assertEqual(headers["Location"], f"https://localhost:{f.entry}/check?q=1")
            def ready_page():
                # Issuance writes a leaf before Caddy publishes it to TLS.
                ctx = ssl.create_default_context(cafile=str(root))
                try:
                    return ctx.wrap_socket(tcp(f.entry), server_hostname="localhost")
                except ssl.SSLCertVerificationError:
                    raise
                except ssl.SSLError:
                    return None

            with until(ready_page) as page:
                self.assertEqual(request(page)[2], b"Web site online")
            self.assertEqual(h3(f), "Web site online")
            client = f.client(extra=["--webtransport", "--paths", "1"])
            f.ready()
            with tcp(f.socks) as sock:
                self.assertNotEqual(negotiate(sock, 1, f.tcp_port)[0], 0)

            def ordered_udp(allowed):
                with tcp(f.socks) as ctrl, udp() as assoc, udp() as target:
                    status, endpoint = negotiate(ctrl, 3, 0)
                    self.assertEqual(status, 0)
                    header = bytes([0, 0, 0, 1]) + socket.inet_aton(IP)
                    header += target.getsockname()[1].to_bytes(2, "big")
                    # Send a burst before the first reply, including a zero-length record.
                    packets = [b"first", b"", os.urandom(4096), b"fourth"]
                    for data in packets:
                        assoc.sendto(header + data, (IP, endpoint))
                    if not allowed:
                        target.settimeout(0.4)
                        with self.assertRaises(socket.timeout):
                            target.recvfrom(8192)
                        return
                    for data in packets:
                        packet, peer = target.recvfrom(8192)
                        self.assertEqual(packet, data)
                        target.sendto(packet, peer)
                    for data in packets:
                        self.assertEqual(assoc.recv(8192), header + data)

            ordered_udp(False)
            f.kill(client)
            replace_config(f, example.replace("\t\tproxy\n", "\t\tproxy\n\t\tproxy_allow_private\n"))
            f.client(extra=["--webtransport", "--paths", "1"])
            f.ready()
            with tcp(f.socks) as sock:
                self.assertEqual(negotiate(sock, 1, f.tcp_port)[0], 0)
                sock.sendall(b"proxy echo")
                self.assertEqual(exact(sock, 10), b"proxy echo")
            ordered_udp(True)

    def test_bad_module(self):
        with Lab() as f:
            prepare(f)
            good = config(f)
            for entry, message in [
                ("unknown", "unknown braidpath option"),
                ("proxy_allow_private", "requires proxy"),
                ("max_rate_bps 100", "at least 8000"),
                ("token_file /invalid", "duplicate braidpath option"),
            ]:
                f.config.write_text(good.replace("        token_file", f"        {entry}\n        token_file"))
                res = caddy(f, "validate", check=False)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn(message, res.stderr)

    def test_missing_token_only_disables_the_exit(self):
        with Lab() as f:
            prepare(f)
            current = config(f)
            missing = current.replace(f.token.as_posix(), (f.path / "missing").as_posix())
            f.config.write_text(missing)
            caddy(f, "run")
            self.assertIn("braidpath disabled", f.log.read_text())
            self.assertEqual(h3(f), "home")
            self.assertEqual(h3(f, other=True), "static site")
            denied(f)
            replace_config(f, current)
            client = f.client(extra=["--webtransport", "--paths", "1"])
            f.ready()
            f.kill(client)
            replace_config(f, missing)
            denied(f)
            self.assertEqual(h3(f), "home")

    def test_http_only(self):
        with Lab() as f:
            f.config, f.entry = f.path / "Caddyfile", port()
            f.config.write_text(f'''{{
    admin off
}}
http://localhost:{f.entry} {{
    bind {IP}
    respond "plain only"
}}
''')
            caddy(f, "run")
            with tcp(f.entry) as conn:
                self.assertEqual(request(conn)[2], b"plain only")

    def test_native_admin_and_modules(self):
        with Lab() as f:
            prepare(f)
            start(f)
            conn = http.client.HTTPConnection(IP, f.admin, timeout=3)
            try:
                conn.request("GET", "/config/")
                response = conn.getresponse()
                body = response.read()
                self.assertEqual(response.status, 200)
                self.assertIn(b'"handler":"braidpath"', body.replace(b" ", b""))
                self.assertNotIn(f.token.read_bytes().strip(), body)
                self.assertNotIn(b"PRIVATE KEY", body)
            finally:
                conn.close()
            modules = subprocess.check_output([CADDY, "list-modules"], env=caddy_env(f), text=True)
            for module in ("braidpath", "forward_proxy", "file_server", "reverse_proxy"):
                self.assertIn("http.handlers." + module, modules)

    def test_web_and_transport(self):
        with Lab() as f:
            prepare(f)
            start(f)
            with tls(f, protocols=("h2", "http/1.1")) as conn:
                self.assertEqual(conn.selected_alpn_protocol(), "h2")
            with tls(f, other=True) as conn:
                self.assertEqual(request(conn, "/", "static.test")[2], b"static site")
            self.assertEqual(h3(f, other=True), "static site")
            self.assertEqual(h3(f), "home")
            data = os.urandom(65536)
            with tls(f) as conn:
                self.assertEqual(conn.selected_alpn_protocol(), "http/1.1")
                status, headers, body = request(conn)
                self.assertEqual((status, body), (200, b"home"))
                self.assertIn(f'h3=":{f.entry}"', headers["Alt-Svc"])
                backends = set()
                for i in range(2):
                    status, headers, reply = request(conn, f"/api/post?q={i}", body=data)
                    self.assertEqual((status, reply), (201, data))
                    backends.add(headers["X-Backend"])
                self.assertEqual(backends, {"one", "two"})
            paths = set()
            for server in f.backends:
                (path, headers, received), = server.received
                self.assertEqual(received, data)
                self.assertEqual(headers.get("X-Real-IP"), IP)
                paths.add(path)
            self.assertEqual(paths, {"/api/post?q=0", "/api/post?q=1"})
            denied(f, other=True)
            denied(f, token=f.other / "token")
            for game in (False, True):
                client = f.client(game=game, extra=["--webtransport", "--paths", "2"])
                f.ready(2)
                with tcp(f.fixed) as stream, udp() as sock:
                    stream.sendall(data)
                    self.assertEqual(exact(stream, len(data)), data)
                    sock.sendto(b"datagram", (IP, f.forward))
                    self.assertEqual(sock.recv(32), b"datagram")
                f.kill(client)

    def test_hotplug(self):
        with Lab() as f:
            prepare(f)
            start(f, enabled=False)
            with tls(f) as ws:
                websocket(ws)
                frame(ws, b"before")
                with tcp(f.plain) as plain:
                    self.assertEqual(request(plain)[2], b"home")
                self.assertEqual(h3(f), "home")
                replace_config(f, config(f))
                with tls(f) as page:
                    self.assertEqual(request(page)[2], b"home")
                frame(ws, b"enabled")
                client = f.client(extra=["--webtransport", "--paths", "1"])
                f.ready()
                with tcp(f.fixed) as active:
                    for text, valid in (("edited", True), ("broken", False)):
                        update = config(f, text=text)
                        if not valid:
                            update = update.replace("token_file ", "token_typo ")
                        replace_config(f, update, valid)
                        active.sendall(b"keep")
                        self.assertEqual(exact(active, 4), b"keep")
                        frame(ws, text.encode())
                        with tls(f) as page:
                            self.assertEqual(request(page)[2], b"edited")
                        self.assertEqual(h3(f), "edited")
                    replace_config(f, config(f, enabled=False, text="web only"))
                    frame(ws, b"disabled")
                    self.assertEqual(h3(f), "web only")
                    self.assertEqual(h3(f, other=True), "static site")
                    active.sendall(b"drain")
                    self.assertEqual(exact(active, 5), b"drain")
                f.kill(client)
                denied(f)
                self.assertEqual(sum(len(s.received) for s in f.backends), 0)

    def test_http2_proxy(self):
        curl = shutil.which("curl")
        if not curl or "HTTP2" not in subprocess.check_output([curl, "-V"], text=True):
            self.skipTest("curl without HTTP/2")
        with Lab() as f:
            prepare(f)
            start(f)
            data = os.urandom(49152)
            response = f.path / "post"
            version = subprocess.check_output(
                [curl, "-q", "--noproxy", "*", "--resolve", f"localhost:{f.entry}:{IP}",
                 "--max-time", "8", "-sS", "--http2", "--cacert", f.site / "ca.pem", "-o", response,
                 "-w", "%{http_code} %{http_version}", "--data-binary", "@-", f"https://localhost:{f.entry}/api/post?q=h2"],
                input=data,
            )
            self.assertEqual(version, b"201 2")
            self.assertEqual(response.read_bytes(), data)
