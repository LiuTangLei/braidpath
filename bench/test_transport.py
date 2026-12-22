"""Real process/socket contracts, including refusal, failover, and half-close."""

import json
import os
import socket
import socketserver
import struct
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from lab import IP, Echo, Lab, addr, exact, port, tcp, udp, until
from measure import Shaper


def negotiate(sock, cmd, target, domain=False):
    sock.sendall(b"\x05\x01\x00")
    assert exact(sock, 2) == b"\x05\x00"
    host = b"\x03\x09127.0.0.1" if domain else b"\x01" + socket.inet_aton(IP)
    sock.sendall(bytes([5, cmd, 0]) + host + struct.pack("!H", target))
    reply = exact(sock, 10)
    return reply[1], struct.unpack("!H", reply[8:])[0]


class Transport(unittest.TestCase):
    def setUp(self):
        self.lab = Lab().__enter__()
        self.addCleanup(self.lab.close)
        self.lab.targets()

    def exchange(self, sock, size):
        msg = os.urandom(size)
        sock.sendall(msg)
        self.assertEqual(exact(sock, size), msg)

    def socks(self, p):
        with tcp(p) as sock:
            self.assertEqual(negotiate(sock, 1, self.lab.tcp_port, True)[0], 0)
            self.exchange(sock, 204800)
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(sock, 3), b"END")
            self.assertEqual(sock.recv(1), b"")
        with tcp(p) as sock, udp() as assoc:
            status, endpoint = negotiate(sock, 3, 0)
            self.assertEqual(status, 0)
            header = (
                bytes([0, 0, 0, 1]) + socket.inet_aton(IP) + struct.pack("!H", self.lab.udp_port)
            )
            for n in [16, 4096, 0, 1080, 2112]:
                msg = header + os.urandom(n)
                assoc.sendto(msg, (IP, endpoint))
                self.assertEqual(assoc.recv(8192), msg)
            assoc.settimeout(0.04)
            with self.assertRaises(socket.timeout):
                assoc.recv(8192)

    def test_standalone_dual_path(self):
        lab = self.lab
        lab.single()
        relay = port(True)
        proc = lab.start(
            "relay", "--listen", addr(relay), "--target", addr(lab.entry), "--allow-source", IP
        )
        flags = ["--source-ip", IP]
        if os.name == "posix":
            flags += ["--status-socket", lab.path / "control"]
        lab.client([relay, lab.entry], extra=flags)
        lab.ready(2)
        if os.name == "posix":
            self.assertEqual(
                len(
                    json.loads(lab.cmd("client-status", "--socket", lab.path / "control"))[
                        "listeners"
                    ]
                ),
                3,
            )
        self.assertIn("BraidPath", lab.cmd("get", "--entrance", addr(lab.entry), *lab.trust))
        with udp() as sock:
            for n in [0, 1, 512, 4096]:
                payload = os.urandom(n)
                sock.sendto(payload, (IP, lab.forward))
                self.assertEqual(sock.recv(8192), payload)
        with tcp(lab.fixed) as sock:
            self.exchange(sock, 2**20)
            lab.kill(proc)
            self.exchange(sock, 2**19)
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(sock, 3), b"END")
        self.socks(lab.socks)

    def test_connect_preserves_pipelined_bytes(self):
        lab = self.lab
        lab.single()
        lab.client()
        lab.ready()
        with tcp(lab.socks) as sock:
            header = f"CONNECT {addr(lab.tcp_port)} HTTP/1.1\r\nHost: {addr(lab.tcp_port)}\r\n\r\n".encode()
            first = b"\x16\x03\x01\xff\x00first"
            sock.sendall(header + first)
            expected = b"HTTP/1.1 200 Connection Established\r\n\r\n" + first
            self.assertEqual(exact(sock, len(expected)), expected)
            self.exchange(sock, 8192)
        with tcp(lab.socks) as sock:
            sock.sendall(b"GET / HTTP/1.1\r\n\r\n")
            self.assertTrue(sock.recv(1024).startswith(b"HTTP/1.1 400"))

    def test_open_receipt_loss_does_not_repeat_first_write(self):
        connections = []

        class CountedEcho(Echo):
            def handle(self):
                connections.append(self.client_address)
                super().handle()

        with Lab() as lab:
            lab.targets(CountedEcho)
            lab.single()
            config = SimpleNamespace(delay_ms=2, mbps=50, queue_ms=15, loss=0)
            paths = [Shaper(lab, lab.entry, config, i) for i in range(2)]
            lab.client([p.port for p in paths])
            lab.ready(2)
            # Both requests can reach the exit. Withhold only the replies
            # until the client confirms that it tried the alternate path.
            for p in paths:
                p.channels[1].enabled = False
            with tcp(lab.fixed) as sock:
                sock.sendall(b"first")
                until(lambda: lab.state()["links"][0]["session"]["open_retries"], 1.5)
                for p in paths:
                    p.channels[1].enabled = True
                self.assertEqual(exact(sock, 5), b"first")
                self.exchange(sock, 65536)
                sock.shutdown(socket.SHUT_WR)
                self.assertEqual(exact(sock, 3), b"END")
            self.assertEqual(len(connections), 1)

    def test_private_denial_and_token(self):
        lab = self.lab
        lab.single(private=False)
        lab.client()
        lab.ready()
        with tcp(lab.socks) as sock:
            self.assertNotEqual(negotiate(sock, 1, lab.tcp_port)[0], 0)
        with tcp(lab.fixed) as sock:
            self.exchange(sock, 500)
        with tcp(lab.socks) as sock:
            sock.sendall(f"CONNECT {addr(lab.tcp_port)} HTTP/1.1\r\n\r\n".encode())
            self.assertTrue(sock.recv(1024).startswith(b"HTTP/1.1 502"))
        bad = lab.path / "wrong"
        bad.write_text("0" * 64)
        lab.client(token=bad)
        until(lambda: lab.state()["links"][0]["errors"])
        self.assertIsNone(lab.state()["links"][0]["session"])
        with self.assertRaises(RuntimeError):
            lab.cmd("init", "--dir", lab.identity)

    def test_identity_and_cli_boundaries(self):
        lab = self.lab
        node = lab.path / "invalid-node"
        with self.assertRaisesRegex(RuntimeError, "invalid node ID"):
            lab.cmd(
                "mesh-server",
                "--dir",
                node,
                "--id",
                "bad/name",
                "--listen",
                addr(0),
                "--advertise",
                addr(12345),
            )
        self.assertFalse(node.exists())
        with self.assertRaisesRegex(RuntimeError, "unexpected argument"):
            lab.cmd("client", "--adaptive")
        lab.single()
        lab.launch(
            [
                "client",
                "--tcp-listen",
                addr(port()),
                "--entrance",
                addr(lab.entry),
                "--ca",
                lab.identity / "cert.pem",
                "--server-name",
                "wrong.invalid",
                "--token-file",
                lab.token,
            ]
        )
        until(lambda: lab.state()["links"][0]["errors"])
        self.assertIsNone(lab.state()["links"][0]["session"])

    def test_rate_cap_reserves_whole_udp_packets_and_paces_tcp(self):
        lab = self.lab
        lab.single()
        lab.client(extra=["--group-rate-bps", "0:800000", "--rate-bps", "1600000"])
        lab.ready()
        with udp() as sock:
            data = os.urandom(4096)
            sock.sendto(data, (IP, lab.forward))
            self.assertEqual(sock.recv(8192), data)
        with tcp(lab.fixed) as sock:
            start = time.monotonic()
            self.exchange(sock, 65536)
            self.assertGreater(time.monotonic() - start, 0.55)

    def test_ipv6_entrance_and_source_ip(self):
        lab = self.lab
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as check:
                check.bind(("::1", 0))
                entry = f"[::1]:{check.getsockname()[1]}"
        except OSError:
            self.skipTest("no IPv6 loopback")
        identity = lab.path / "v6"
        lab.cmd("init", "--dir", identity)
        lab.start(
            "server",
            "--listen",
            entry,
            "--cert",
            identity / "cert.pem",
            "--key",
            identity / "key.pem",
            "--token-file",
            identity / "token",
            "--tcp-target",
            addr(lab.tcp_port),
        )
        local = port()
        lab.launch(
            [
                "client",
                "--entrance",
                entry,
                "--source-ip",
                "::1",
                "--server-name",
                "localhost",
                "--ca",
                identity / "cert.pem",
                "--token-file",
                identity / "token",
                "--tcp-listen",
                addr(local),
            ]
        )
        self.assertEqual(len(lab.ready()["links"]), 1)
        with tcp(local) as sock:
            self.exchange(sock, 65536)

    def test_mesh_both_modes_and_exit_restart(self):
        lab = self.lab
        a, b = port(True), port(True)
        node_a = [
            "mesh-server",
            "--id",
            "a",
            "--dir",
            lab.path / "a",
            "--listen",
            addr(a),
            "--advertise",
            addr(a),
            "--proxy",
            "--proxy-allow-private",
            "--tcp-target",
            addr(lab.tcp_port),
            "--target",
            addr(lab.udp_port),
        ]
        proc = lab.start(*node_a)
        key = lab.path / "a" / "server-key.json"
        until(key.exists)
        lab.start(
            "mesh-server",
            "--id",
            "b",
            "--dir",
            lab.path / "b",
            "--listen",
            addr(b),
            "--advertise",
            addr(b),
            "--join",
            addr(a),
            "--join-key",
            key,
            "--relay-ports",
            "46100-46115",
        )
        until((lab.path / "b" / "peers.json").exists)
        args = [
            "--connect",
            addr(b),
            "--connection-key",
            lab.path / "a" / "client-key.json",
            "--dir",
            lab.path / "client",
        ]
        state = json.loads(lab.cmd("mesh-status", *args))
        self.assertEqual({m["id"] for m in state["nodes"]}, {"a", "b"})
        default, game, fixed = port(), port(), port()
        lab.launch(
            [
                "proxy-client",
                *args,
                "--socks5",
                "a=" + addr(default),
                "--game-exit",
                "a",
                "--game-listen",
                addr(game),
                "--tcp-forward",
                "a=" + addr(fixed),
            ]
        )
        lab.ready(2)
        self.socks(default)
        self.socks(game)
        with tcp(fixed) as sock:
            self.exchange(sock, 65536)
            lab.kill(proc)
            sock.settimeout(9)
            try:
                self.assertEqual(sock.recv(10), b"")
            except ConnectionResetError:
                pass
        until(lambda: all(not x["session"] for x in lab.state()["links"]))
        lab.start(*node_a)
        lab.ready()
        with tcp(fixed) as sock:
            self.exchange(sock, 10000)
        forward, target = port(True), port()
        lab.launch(
            [
                "mesh-client",
                *args[:-1],
                lab.path / "fixed",
                "--exit",
                "a",
                "--listen",
                addr(forward),
                "--tcp-listen",
                addr(target),
            ]
        )
        lab.ready(2)
        with tcp(target) as sock, udp() as datagrams:
            self.exchange(sock, 40960)
            datagrams.sendto(b"fixed", (IP, forward))
            self.assertEqual(datagrams.recv(512), b"fixed")

    def test_replace_unreachable_entrance_and_parallel_flows(self):
        lab = self.lab
        lab.single()
        bad = port(True)
        lab.client([bad, lab.entry], extra=["--paths", "1"])
        state = lab.ready()
        self.assertEqual(state["links"][0]["session"]["paths"][0]["remote"], addr(lab.entry))

        def send(n):
            with tcp(lab.fixed) as sock:
                self.exchange(sock, n)
                sock.shutdown(socket.SHUT_WR)
                self.assertEqual(exact(sock, 3), b"END")

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(send, [8192 + 5000 * i for i in range(32)]))
        until(lambda: lab.state()["links"][0]["session"]["streams"] == 0)

    def test_opaque_path_restart_starts_clean_sequence_space(self):
        lab = self.lab
        lab.single()
        relay = port(True)
        command = [
            "relay",
            "--listen",
            addr(relay),
            "--target",
            addr(lab.entry),
            "--allow-source",
            IP,
        ]
        first = lab.start(*command)
        lab.client([relay], game=True)
        lab.ready()
        with udp() as sock:
            for _ in range(40):
                data = os.urandom(512)
                sock.sendto(data, (IP, lab.forward))
                self.assertEqual(sock.recv(1024), data)
            lab.kill(first)
            until(lambda: all(not link["session"] for link in lab.state()["links"]))
            lab.start(*command)
            lab.ready()
            sock.sendto(b"new generation", (IP, lab.forward))
            self.assertEqual(sock.recv(1024), b"new generation")

    def test_server_speaks_first_and_empty_udp_opens(self):
        class Greeting(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.sendall(b"WELCOME")
                assert exact(self.request, 3) == b"ACK"
                self.request.shutdown(socket.SHUT_WR)

        with Lab() as lab:
            lab.targets(Greeting)
            lab.single()
            lab.client()
            lab.ready()
            with tcp(lab.fixed) as sock:
                self.assertEqual(exact(sock, 7), b"WELCOME")
                sock.sendall(b"ACK")
                self.assertEqual(sock.recv(1), b"")
            with tcp(lab.socks) as sock, udp() as assoc:
                status, endpoint = negotiate(sock, 3, 0)
                self.assertEqual(status, 0)
                header = (
                    bytes([0, 0, 0, 1]) + socket.inet_aton(IP) + struct.pack("!H", lab.udp_port)
                )
                assoc.sendto(header, (IP, endpoint))
                self.assertEqual(assoc.recv(1024), header)

    def test_probe_directions(self):
        lab = self.lab
        for direction in ["send", "receive"]:
            ready = lab.path / f"{direction}-ready"
            result = lab.path / f"{direction}-result"
            common = ["--run-id", os.urandom(16).hex(), "--count", 20, "--pps", 100, "--size", 300]
            proc = lab.start(
                "sink",
                "--listen",
                addr(0),
                "--role",
                "receive" if direction == "send" else "reverse-source",
                "--ready-file",
                ready,
                "--result-file",
                result,
                *common,
            )
            target = until(lambda path=ready: json.loads(path.read_text()))["address"]
            client = json.loads(lab.cmd("probe", "--target", target, "--mode", direction, *common))
            self.assertEqual(proc.wait(5), 0)
            server = json.loads(result.read_text())
            for report in [server, client]:
                self.assertEqual(report.get("sent", report.get("received")), 20)


if __name__ == "__main__":
    unittest.main()
