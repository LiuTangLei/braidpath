"""Exercise the BoringSSL client against Caddy over dedicated WebTransport connections."""

import concurrent.futures
import json
import os
import signal
import socket
import ssl
import subprocess
import unittest

from test_gateway import BIN, IP, Lab, addr, caddy, config, exact, h3, port, prepare, short_leaf, tcp, udp, until


def admissions(f):
    # Never print HTTP headers from a credential-bearing client.
    result = []
    for line in f.log.read_text().splitlines():
        if not line.startswith("{"):
            continue
        row = json.loads(line)
        if row.get("msg") == "BraidPath WebTransport admission":
            result.append({k: row[k] for k in ("alpn", "resumed", "zero_rtt")})
    return result


def site(f):
    prepare(f)
    short_leaf(f)
    f.config.write_text(config(f).replace("    auto_https off", "    auto_https off\n    debug"))
    caddy(f, "run")


def connect(f, *extra, **kwargs):
    return f.client(extra=["--webtransport", *extra], **kwargs)


def exchange(f, size):
    data = os.urandom(size)
    with tcp(f.fixed, 20) as conn, concurrent.futures.ThreadPoolExecutor(1) as pool:
        def send():
            conn.sendall(data)
            conn.shutdown(socket.SHUT_WR)

        task = pool.submit(send)
        result = exact(conn, len(data) + 3)
        task.result()
        if result != data + b"END" or conn.recv(1):
            raise AssertionError("corrupt stream, missing FIN or trailing data")


class ChromeHandshake(unittest.TestCase):
    def check_paths(self, f, count, *, observe=None):
        state = f.ready(count, observe=observe)
        self.assertEqual({link["traffic"] for link in state["links"]}, {"tcp", "udp"})
        for link in state["links"]:
            self.assertEqual(link["transport"], "webtransport")
            self.assertEqual(link["tls"], "boringssl")
        self.assertTrue(all(x["alpn"] == "h3" for x in admissions(f)))
        return state

    def test_managed_domain(self):
        with Lab() as f:
            prepare(f)
            name = "gateway.test"
            # Keep the issuer, its private key and trust entirely inside Lab.
            manual = f'tls "{f.site.as_posix()}/cert.pem" "{f.site.as_posix()}/key.pem"'
            conf = config(f).replace("    auto_https off",
                                     "    debug\n    skip_install_trust\n    auto_https disable_redirects")
            conf = conf.replace(f"https://localhost:{f.entry}", f"https://{name}:{f.entry}")
            f.config.write_text(conf.replace(manual, "tls internal"))
            caddy(f, "run")
            root = until(lambda: next(f.path.glob("**/pki/authorities/local/root.crt"), None))
            ctx = ssl.create_default_context(cafile=str(root))

            def issued():
                try:
                    with tcp(f.entry) as sock, ctx.wrap_socket(sock, server_hostname=name) as tls:
                        return tls.getpeercert(binary_form=True)
                except ssl.SSLError:
                    return None

            leaf = f.path / "issued.pem"
            leaf.write_text(ssl.DER_cert_to_PEM_cert(until(issued)))
            f.trust = ["--server-name", name]
            rejected = connect(f, "--paths", "1")
            until(lambda: all(x["errors"] for x in f.state()["links"]), 16)
            self.assertFalse(any(x["session"] for x in f.state()["links"]))
            self.assertFalse(admissions(f))
            f.kill(rejected)
            mixed = f.path / "mixed.pem"
            mixed.write_bytes(root.read_bytes() + b"\n" + leaf.read_bytes())
            result = subprocess.run([BIN, "client", "--entrance", addr(f.entry), "--webtransport",
                                     "--ca", mixed, "--server-name", name, "--token-file", f.token,
                                     "--proxy-listen", addr(port())], capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"cannot mix", result.stderr)
            for trust in (root, leaf):
                with self.subTest(trust=trust.name):
                    f.trust = ["--server-name", name, "--ca", trust]
                    client = connect(f, "--paths", "1")
                    self.check_paths(f, 1)
                    exchange(f, 128 << 10)
                    f.kill(client)
            self.assertGreaterEqual(len(admissions(f)), 4)
            self.assertEqual(h3(f, other=True), "static site")

    def test_bound_paths_and_coexistence(self):
        with Lab() as f, udp(6) as sock:
            site(f)
            client = connect(f, "--source-ip", IP, "--paths", "2", game=True)
            self.check_paths(f, 2)
            self.assertGreaterEqual(len(admissions(f)), 4)
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                data = pool.submit(exchange, f, 32 << 20)
                for n in [1, 777, 1136, 1200, 4096]:
                    packet = os.urandom(n)
                    sock.sendto(packet, (IP, f.forward))
                    self.assertEqual(sock.recv(16384), packet)
                self.assertEqual(h3(f, other=True), "static site")
                data.result()
            f.kill(client)

    def test_resume_one_entrance_while_the_other_stays_up(self):
        with Lab() as f:
            site(f)
            relay = port(True)
            link = f.start("relay", "--listen", addr(relay), "--target", addr(f.entry), "--allow-source", IP)
            client = connect(f, "--paths", "2", entrances=[f.entry, relay])
            first = self.check_paths(f, 2)
            exchange(f, 4096)
            before = len(admissions(f))
            link.send_signal(signal.SIGSTOP)
            try:
                # Keep one path live in each group. The other entrance
                # must use the recovery race, even with a cached ticket.
                until(lambda: all(len((q["session"] or {}).get("paths", [])) == 1
                                  for q in f.state()["links"]), 14)
                exchange(f, 2048)
            finally:
                link.send_signal(signal.SIGCONT)
            restored = self.check_paths(f, 2)
            exchange(f, 65536)
            with udp(4) as sock:
                payload = os.urandom(517)
                sock.sendto(payload, (IP, f.forward))
                self.assertEqual(sock.recv(1024), payload)
            events = admissions(f)[before:]
            self.assertEqual(len(events), 2, events)
            self.assertTrue(all(x["resumed"] and x["zero_rtt"] for x in events), events)
            started = {q["traffic"]: q["zero_rtt"] for q in first["links"]}
            for q in restored["links"]:
                prev = started[q["traffic"]]
                self.assertEqual(q["zero_rtt"]["accepted"], prev["accepted"] + 1, q["zero_rtt"])
                self.assertEqual(q["zero_rtt"]["attempted"], prev["attempted"] + 1, q["zero_rtt"])
            f.kill(client)

    def test_resume_and_reject_early_data(self):
        with Lab() as f:
            site(f)
            relay = port(True)
            args = ["relay", "--listen", addr(relay), "--target", addr(f.entry), "--allow-source", IP]
            link = f.start(*args)
            count = 2
            client = connect(f, "--paths", str(count), entrances=[relay])
            # A successful retry clears the route error before ready().
            # Retain only stage labels, never request headers or addresses.
            timeouts = set()

            def opening(state):
                for link in state["links"]:
                    for error in link["errors"].values():
                        if error.startswith("WebTransport ") and error.endswith(" timed out"):
                            timeouts.add((link["traffic"], error))

            state = self.check_paths(f, count, observe=opening)
            exchange(f, 4096)
            attempts = [(q["traffic"], q["zero_rtt"]["attempted"]) for q in state["links"]]
            self.assertTrue(all(n == 0 for _, n in attempts), (attempts, sorted(timeouts)))
            for stage in ("accepted", "rejected"):
                previous = {q["traffic"]: q["zero_rtt"] for q in state["links"]}
                before = len(admissions(f))
                # Keep the relay bound through the outage. Otherwise the
                # kernel can reject a ClientHello before Caddy sees it.
                link.send_signal(signal.SIGSTOP)
                try:
                    if stage == "rejected":
                        # Restart during the outage. Waiting for disconnection
                        # first can consume the entire SETTINGS attempt while
                        # Caddy is still draining the old connections.
                        f.gateway.kill()
                        f.gateway.wait(timeout=5)
                        f.config.write_text(f.config.read_text().replace(
                            "        webtransport", "        webtransport\n        0rtt off"))
                        caddy(f, "run")
                        before = 0

                    def in_flight():
                        links = f.state()["links"]
                        return len(links) == 2 and all(
                            not q["session"] and
                            q["zero_rtt"]["attempted"] >= previous[q["traffic"]]["attempted"] + count
                            for q in links
                        )

                    until(in_flight, 18)
                    for q in f.state()["links"]:
                        for outcome in ("accepted", "rejected"):
                            self.assertEqual(q["zero_rtt"][outcome], previous[q["traffic"]][outcome])
                finally:
                    link.send_signal(signal.SIGCONT)
                state = self.check_paths(f, count)
                exchange(f, 1 << 20)
                with udp(4) as sock:
                    payload = os.urandom(517)
                    sock.sendto(payload, (IP, f.forward))
                    self.assertEqual(sock.recv(1024), payload)
                events = admissions(f)[before:]
                print(json.dumps({"stage": stage, "admissions": events,
                                  "outcomes": [q["zero_rtt"] for q in state["links"]]}))
                self.assertGreaterEqual(len(events), 2 * count)
                for q in state["links"]:
                    prior = previous[q["traffic"]]
                    for outcome in ("accepted", "rejected"):
                        delta = count if outcome == stage else 0
                        self.assertEqual(q["zero_rtt"][outcome], prior[outcome] + delta, q["zero_rtt"])
                self.assertTrue(all(x["zero_rtt"] == (stage == "accepted") for x in events))
            f.kill(client)

    def test_rejects_wrong_name_pin_and_token(self):
        with Lab() as f:
            site(f)
            for name, cert, error in [
                ("static.test", f.site, b"valid for"),
                ("static.test", f.other, b"14 days"),
            ]:
                result = subprocess.run([BIN, "client", "--entrance", addr(f.entry), "--webtransport",
                                         "--ca", cert / "cert.pem", "--server-name", name,
                                         "--token-file", f.token, "--proxy-listen", addr(port())],
                                        capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
            f.cmd("init", "--dir", f.path / "different")
            short_leaf(f, f.path / "different")
            for wrong_pin in (True, False):
                with self.subTest(wrong_pin=wrong_pin):
                    if wrong_pin:
                        other = f.path / "different" / "cert.pem"
                        f.trust[-1] = other
                    else:
                        f.trust[-1] = f.site / "cert.pem"
                    client = connect(f, "--paths", "1", token=f.token if wrong_pin else f.other / "token")
                    until(lambda: all(x["errors"] for x in f.state()["links"]), 16)
                    self.assertFalse(any(x["session"] for x in f.state()["links"]))
                    self.assertFalse(admissions(f))
                    f.kill(client)
            self.assertEqual(h3(f, other=True), "static site")


if __name__ == "__main__":
    unittest.main(verbosity=2)
