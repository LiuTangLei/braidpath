"""Real process/socket contracts, including refusal, failover, and half-close."""

import errno
import json
import os
import socket
import socketserver
import struct
import sys
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

from lab import IP, Echo, Lab, addr, exact, port, ports, tcp, udp, until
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

    def test_local_proxy_uses_one_loopback_port_and_rejects_private_exits(self):
        proc = self.lab.start("local-proxy", "--port", "0")
        log = self.lab.logs[-1]
        address = until(lambda: next((line.split()[-1] for line in log.read_text().splitlines()
                                      if line.startswith("SOCKS5 / HTTP CONNECT ")), None))
        host, number = address.rsplit(":", 1)
        self.assertEqual(host, IP)
        p = int(number)
        self.assertGreater(p, 0)
        with self.assertRaisesRegex(RuntimeError, "local-proxy --port 0"):
            self.lab.cmd("local-proxy", "--port", p)
        with tcp(p) as sock:
            self.assertEqual(negotiate(sock, 1, self.lab.tcp_port)[0], 5)
        with tcp(p) as sock:
            sock.sendall(f"CONNECT {addr(self.lab.tcp_port)} HTTP/1.1\r\n\r\n".encode())
            self.assertEqual(exact(sock, 12), b"HTTP/1.1 502")
        with tcp(p) as sock:
            status, relay = negotiate(sock, 3, 0)
            self.assertEqual(status, 0)
            self.assertGreater(relay, 0)
        self.lab.kill(proc)
        with self.assertRaises(ConnectionRefusedError):
            tcp(p).close()

    def test_relay_return_burst_keeps_boundaries_and_peer_address(self):
        with udp(0.2) as target, udp() as first, udp() as second:
            entry = port(True)
            self.lab.start(
                "relay", "--listen", addr(entry), "--target", addr(target.getsockname()[1]),
                "--allow-source", IP,
            )

            def associate(client, marker):
                client.sendto(marker, (IP, entry))
                try:
                    data, peer = target.recvfrom(1024)
                except TimeoutError:
                    return None
                return peer if data == marker else None

            # Probe startup on a disposable socket. On Windows an ICMP
            # error from before bind can surface on the next receive.
            with udp() as probe:
                stale = until(lambda: associate(probe, b"ready"))
            # The old port is now closed. Neither a delayed reply nor
            # its ICMP error may take down the shared UDP listener.
            target.sendto(b"late", stale)
            a = until(lambda: associate(first, b"one"))
            b = until(lambda: associate(second, b"two"))
            self.assertNotEqual(a, b)
            # More than one full batch, including short final messages.
            burst = [os.urandom(n) for n in [1, 26, 175, 1200, 1472, 3] * 4 + [8192, 0]]
            for data in burst:
                target.sendto(data, a)
                target.sendto(b"b" + data, b)
            for data in burst:
                self.assertEqual(first.recvfrom(65536), (data, (IP, entry)))
                self.assertEqual(second.recvfrom(65536), (b"b" + data, (IP, entry)))

            if sys.platform == "linux":
                # One kernel-segmented message, more than a batch of
                # datagrams. The last segment is shorter than the stride.
                pieces = [os.urandom(1200) for _ in range(21)] + [b"end"]
                control = [(socket.IPPROTO_UDP, getattr(socket, "UDP_SEGMENT", 103),
                            struct.pack("=H", 1200))]
                try:
                    target.sendmsg(pieces, control, 0, a)
                except OSError as e:
                    if e.errno not in (errno.ENOPROTOOPT, errno.EOPNOTSUPP):
                        raise
                else:
                    for piece in pieces:
                        self.assertEqual(first.recvfrom(65536), (piece, (IP, entry)))

    def test_game_qualifies_additional_sockets_before_admission(self):
        self.check_game_qualification(False)

    def test_webtransport_game_qualification(self):
        self.check_game_qualification(True)

    def check_game_qualification(self, wt):
        lab = self.lab
        lab.single(stats=True, webtransport=wt)
        link = Shaper(lab, lab.entry, SimpleNamespace(
            delay_ms=5, mbps=50, queue_ms=24, loss=0
        ), 125)
        downstream = link.channels[1]
        enqueue = downstream.enqueue
        candidates, blocked = {}, set()

        def return_path(now, packet, to, sock):
            # Deliver the TLS flights on each tuple. On the first two
            # tuples, discard short-header packets after the handshake.
            index = candidates.setdefault(to, len(candidates))
            if index < 2 and not packet[0] & 0x80:
                blocked.add(to)
                return
            enqueue(now, packet, to, sock)

        downstream.enqueue = return_path
        local = port(True)
        lab.launch([
            "client", "--listen", addr(local), "--game-mode", "--paths", "2",
            *lab.trust, "--token-file", lab.token, "--entrance", addr(lab.entry),
            "--entrance", addr(link.port), *(["--webtransport"] if wt else []),
        ])
        state = lab.ready(2)
        self.assertEqual(len(candidates), 3)
        self.assertEqual(len(blocked), 2)
        paths = state["links"][0]["session"]["paths"]
        self.assertEqual({p["remote"] for p in paths}, {addr(lab.entry), addr(link.port)})

        def admitted():
            sessions = lab.exit_state()["sessions"]
            return len(sessions) == 1 and len(sessions[0]["paths"]) == 2

        until(admitted)
        with udp() as sock:
            sock.sendto(b"play", (IP, local))
            self.assertEqual(sock.recv(4096), b"play")

    def test_game_uses_two_direct_queues_but_delivers_once(self):
        lab = self.lab
        lab.single()
        client = lab.client(game=True, extra=["--paths", "2"])
        lab.ready()

        def paths():
            return {
                link["traffic"]: (link["session"] or {}).get("paths", [])
                for link in lab.state()["links"]
            }

        until(lambda: all(len(paths()[kind]) == 2 for kind in ("udp", "tcp")))
        with tcp(lab.fixed) as sock:
            for size in [1, 127, 2048, 5000]:
                self.exchange(sock, size)
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(sock, 3), b"END")
            self.assertEqual(sock.recv(1), b"")
        until(lambda: all(p["payload_tx"] > 0 for p in paths()["tcp"]))
        with udp() as sock:
            for i in range(16):
                msg = struct.pack("!Q", i)
                sock.sendto(msg, (IP, lab.forward))
                self.assertEqual(sock.recv(1024), msg)
            until(lambda: all(p["payload_tx"] + p["protection_tx"] > 0 for p in paths()["udp"]))
            sock.settimeout(0.05)
            with self.assertRaises(socket.timeout):
                sock.recv(1024)
        lab.kill(client)
        lab.client(game=True, extra=["--paths", "1"])
        lab.ready()
        self.assertEqual(len(paths()["udp"]), 1)
        self.assertEqual(len(paths()["tcp"]), 1)

    def test_game_ranks_each_direction_and_follows_a_reversal(self):
        lab = self.lab
        lab.single(stats=True)
        legs = []
        for seed, (up, down) in enumerate([(25, 25), (5, 90), (90, 5)]):
            link = Shaper(lab, lab.entry, SimpleNamespace(
                delay_ms=up, mbps=50, queue_ms=24, loss=0
            ), seed)
            link.channels[1].delay = down / 1000
            legs.append(link)
        local = port(True)
        args = [
            "client", "--listen", addr(local), "--game-mode", "--paths", "3",
            *lab.trust, "--token-file", lab.token,
        ]
        for link in legs:
            args.extend(["--entrance", addr(link.port)])
        lab.launch(args)
        lab.ready(3)

        def leaders(up, down):
            client = lab.state()["links"][0]["session"]["paths"]
            sessions = lab.exit_state()["sessions"]
            if not sessions:
                return None
            server = sessions[0]["paths"]
            if len(server) != 3 or any(
                p["outbound_extra_us"] is None for p in client + server
            ):
                return None
            key = lambda p: p["outbound_extra_us"]
            first, last = min(client, key=key), min(server, key=key)
            routes = {p["route"]: p["remote"] for p in client}
            if (first["remote"], routes.get(last["route"])) == (addr(up.port), addr(down.port)):
                return first["payload_tx"], last["payload_tx"]
            return None

        with udp() as sock:
            for i, j in [(1, 2), (2, 1)]:
                if i == 2:
                    for leg in legs:
                        a, b = leg.channels
                        a.delay, b.delay = b.delay, a.delay
                # The two processes publish independently. During a reversal
                # a partial set of probe replies can briefly rank the new
                # leaders first. Wait for one full idle probe period before
                # sending the single datagram whose route we assert below.
                since = None

                def settled(up=legs[i], down=legs[j]):
                    nonlocal since
                    current = leaders(up, down)
                    if current is None:
                        since = None
                    elif since is None:
                        since = time.monotonic()
                    elif time.monotonic() - since >= 0.5:
                        return current

                before = until(settled)
                body = bytes([i]) * 128
                sock.sendto(body, (IP, local))
                self.assertEqual(sock.recv(4096), body)

                def sent(up=legs[i], down=legs[j], initial=before):
                    after = leaders(up, down)
                    return after and all(a > b for a, b in zip(after, initial))

                until(sent)

    def test_game_keeps_both_entrances_when_using_spare_slots(self):
        lab = self.lab
        lab.single()
        relay = port(True)
        proc = lab.start(
            "relay", "--listen", addr(relay), "--target", addr(lab.entry), "--allow-source", IP
        )
        lab.client([lab.entry, relay], game=True, extra=["--paths", "4"])
        for link in lab.ready(4)["links"]:
            endpoints = [p["remote"] for p in link["session"]["paths"]]
            self.assertCountEqual(endpoints, [addr(lab.entry), addr(relay)] * 2)
        with udp() as sock:
            for i in range(12):
                if i == 6:
                    lab.kill(proc)
                data = struct.pack("!I", i) + bytes(124)
                sock.sendto(data, (IP, lab.forward))
                self.assertEqual(sock.recv(1024), data)
                time.sleep(0.008)
            sock.settimeout(0.05)
            with self.assertRaises(socket.timeout):
                sock.recv(1024)

    def test_single_entrance_keeps_default_backup_free_of_bulk(self):
        lab = self.lab
        lab.single()
        lab.client()
        lab.ready(2)

        def sent():
            link = next(v for v in lab.state()["links"] if v["traffic"] == "tcp")
            return {p["standby"]: p["payload_tx"] for p in link["session"]["paths"]}

        with tcp(lab.fixed) as sock:
            self.exchange(sock, 128)
            until(lambda: all(sent().get(backup, 0) >= 128 for backup in (False, True)))
            self.exchange(sock, 256 * 1024)
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(sock, 3), b"END")
            self.assertEqual(sock.recv(1), b"")
        until(lambda: sent()[False] >= 250 * 1024)
        self.assertLess(sent()[True], 8192)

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

    def test_active_udp_compares_same_route_then_stops_when_idle(self):
        lab = self.lab
        lab.single(webtransport=True)
        lab.client(extra=["--webtransport"])
        lab.ready()

        def measured():
            link = next(item for item in lab.state()["links"] if item["traffic"] == "udp")
            return sum(p["outbound_extra_us"] is not None for p in link["session"]["paths"])

        with udp() as sock:
            end = time.monotonic() + 6
            while time.monotonic() < end:
                sock.sendto(b"active", (IP, lab.forward))
                self.assertEqual(sock.recv(512), b"active")
                if measured() >= 2:
                    break
                time.sleep(0.008)
            else:
                self.fail("no same-route UDP direction samples")
        until(lambda: measured() == 0)

    def test_paired_webtransport_dials_share_the_initial_race(self):
        lab = self.lab
        lab.single(webtransport=True)
        # H3 settings take longer than the extra dial timer. The primary
        # and companion already race over two separate sockets per link.
        route = Shaper(lab, lab.entry, SimpleNamespace(
            delay_ms=105, mbps=50, queue_ms=24, loss=0
        ), 10)
        upstream = route.channels[0]
        enqueue = upstream.enqueue
        sockets = set()

        def record(now, packet, to, sock):
            sockets.add(sock)
            enqueue(now, packet, to, sock)

        upstream.enqueue = record
        lab.client([route.port], extra=["--webtransport", "--paths", "2"])
        state = lab.ready(2)
        self.assertEqual({link["traffic"] for link in state["links"]}, {"tcp", "udp"})
        self.assertEqual(len(sockets), 4)

    def test_silent_webtransport_path_rejoins_the_same_tcp_stream(self):
        lab = self.lab
        lab.single(webtransport=True)
        route = Shaper(lab, lab.entry, SimpleNamespace(
            delay_ms=4, mbps=50, queue_ms=24, loss=0
        ), 9)
        lab.client([lab.entry, route.port], extra=["--webtransport", "--paths", "2"])
        lab.ready(2)

        def tcp_link():
            return next(link for link in lab.state()["links"] if link["traffic"] == "tcp")

        with tcp(lab.fixed) as stream:
            self.exchange(stream, 256 * 1024)
            for lane in route.channels:
                lane.enabled = False
            until(lambda: "path silent" in tcp_link()["errors"].values())
            self.assertEqual(len(tcp_link()["session"]["paths"]), 1)
            self.exchange(stream, 8193)
            for lane in route.channels:
                lane.enabled = True
            lab.ready(2)
            self.assertFalse(tcp_link()["errors"])
            self.exchange(stream, (1 << 20) + 31)
            stream.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(stream, 3), b"END")
            self.assertEqual(stream.recv(1), b"")

    def test_webtransport_ticket_accept_and_restart(self):
        lab = self.lab
        lab.single(webtransport=True)
        relay = port(True)
        args = ["relay", "--listen", addr(relay), "--target", addr(lab.entry), "--allow-source", IP]
        proc = lab.start(*args)
        lab.client([relay], extra=["--webtransport", "--paths", "1"])
        state = lab.ready()
        for result in ("accepted", "rejected"):
            before = {link["traffic"]: link["zero_rtt"] for link in state["links"]}
            time.sleep(0.2)
            lab.kill(proc)
            until(lambda: all(not link["session"] for link in lab.state()["links"]), 12)
            if result == "rejected":
                lab.kill(lab.server)
                lab.start(*lab.server_cmd)
            proc = lab.start(*args)
            state = lab.ready()
            after = {link["traffic"]: link["zero_rtt"] for link in state["links"]}
            self.assertEqual(before.keys(), after.keys())
            for traffic, counts in after.items():
                self.assertGreater(counts["attempted"], before[traffic]["attempted"], state)
                self.assertEqual(counts["attempted"], counts["accepted"] + counts["rejected"])
            # Both links consume single-use tickets from the same server-name
            # pool. After restart the first rejection can issue a fresh ticket
            # before the second link reconnects.
            observed = [counts[result] > before[k][result] for k, counts in after.items()]
            self.assertTrue(all(observed) if result == "accepted" else any(observed), state)
            with tcp(lab.fixed) as sock:
                self.exchange(sock, 4096)

    def test_webtransport_domain_and_admission(self):
        lab = self.lab
        lab.single(webtransport=True)
        entrance = f"localhost:{lab.entry}"
        flags = ["--webtransport", "--paths", "1"]
        bad = lab.path / "wrong"
        bad.write_text("0" * 64)
        lab.client([entrance], extra=flags, token=bad)
        until(lambda: all(link["errors"] for link in lab.state()["links"]))
        self.assertTrue(all(not link["session"] for link in lab.state()["links"]))
        lab.client([entrance], extra=flags)
        lab.ready()
        with tcp(lab.socks) as sock:
            self.assertEqual(negotiate(sock, 1, lab.tcp_port)[0], 0)
            self.exchange(sock, 131072)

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
        first_byte = threading.Event()

        class CountedEcho(Echo):
            def handle(self):
                connections.append(self.client_address)
                self.request.settimeout(5)
                if self.request.recv(1, socket.MSG_PEEK):
                    first_byte.set()
                super().handle()

        with Lab() as lab:
            lab.targets(CountedEcho)
            lab.single()
            config = SimpleNamespace(delay_ms=2, mbps=50, queue_ms=15, loss=0)
            paths = [Shaper(lab, lab.entry, config, i) for i in range(2)]
            lab.client([p.port for p in paths])
            lab.ready(2)
            # Both requests can reach the exit. Withhold only the replies
            # until the alternate has been tried. The target must see the
            # start of a large write without a second flight of credit.
            for p in paths:
                p.channels[1].enabled = False
            with tcp(lab.fixed) as sock:
                first_write = b"first" + os.urandom(65536)
                sock.sendall(first_write)
                self.assertTrue(first_byte.wait(1.5))
                until(lambda: lab.state()["links"][0]["session"]["open_retries"], 1.5)
                for p in paths:
                    p.channels[1].enabled = True
                self.assertEqual(exact(sock, len(first_write)), first_write)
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
                lab.identity / "ca.pem",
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
                identity / "ca.pem",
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
        a, b = ports(2, udp=True)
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
        default, game, fixed = ports(3)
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

    def test_parallel_stripes_release_shared_path_credit(self):
        lab = self.lab
        lab.single()
        relay = port(True)
        lab.start(
            "relay", "--listen", addr(relay), "--target", addr(lab.entry), "--allow-source", IP
        )
        lab.client([relay, lab.entry])
        lab.ready(2)
        barrier = threading.Barrier(4, timeout=6)

        def round_trip(index):
            body = os.urandom((2 << 20) + 19 * index)
            with tcp(lab.fixed) as sock:
                barrier.wait()

                def write():
                    sock.sendall(body)
                    sock.shutdown(socket.SHUT_WR)

                sent = writers.submit(write)
                self.assertEqual(exact(sock, len(body)), body)
                sent.result()
                self.assertEqual(exact(sock, 3), b"END")
                self.assertEqual(sock.recv(1), b"")

        with ThreadPoolExecutor(4) as writers, ThreadPoolExecutor(4) as readers:
            list(readers.map(round_trip, range(4)))

        def drained():
            state = next(v for v in lab.state()["links"] if v["traffic"] == "tcp")["session"]
            return (
                state
                and len(state["paths"]) == 2
                and all(p["payload_tx"] and not p["flight"] for p in state["paths"])
                and not state["stream_bytes_in_flight"]
                and not state["pending_receive_bytes"]
                and not state["streams"]
            )

        until(drained)

    def test_stalled_reader_isolated_and_resumes_at_the_exact_byte(self):
        lab = self.lab
        listener = lab.enter_context(socket.socket())
        listener.bind((IP, 0))
        listener.listen()
        listener.settimeout(8)
        lab.tcp_port = listener.getsockname()[1]
        lab.single(stats=True)

        def remote():
            return lab.exit_state()["sessions"]

        def local():
            return next(x["session"] for x in lab.state()["links"] if x["traffic"] == "tcp")

        body = os.urandom((6 << 20) + 317)
        for game in (False, True):
            with self.subTest(game=game), ThreadPoolExecutor(1) as pool:
                process = lab.client(game=game)
                lab.ready(2)
                with socket.socket() as slow:
                    slow.settimeout(20)
                    slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
                    slow.connect((IP, lab.fixed))
                    slow.shutdown(socket.SHUT_WR)
                    with listener.accept()[0] as source:
                        source.settimeout(20)
                        self.assertEqual(source.recv(1), b"")
                        sending = pool.submit(source.sendall, body)
                        until(lambda: local()["receiver_pauses"] and any(
                            s["backpressured_streams"] for s in remote()
                        ))
                        # The first endpoint still isn't consuming anything.
                        with tcp(lab.fixed) as other, listener.accept()[0] as target:
                            target.settimeout(8)
                            other.sendall(b"request")
                            self.assertEqual(exact(target, 7), b"request")
                            target.sendall(body[:32769])
                            target.shutdown(socket.SHUT_WR)
                            self.assertEqual(exact(other, 32769), body[:32769])
                            self.assertEqual(other.recv(1), b"")
                            other.shutdown(socket.SHUT_WR)
                            self.assertEqual(target.recv(1), b"")
                        self.assertEqual(exact(slow, len(body)), body)
                        sending.result()
                        source.shutdown(socket.SHUT_WR)
                        self.assertEqual(slow.recv(1), b"")
                until(lambda: all(
                    not s["streams"] and not s["backpressured_streams"]
                    and not s["stream_bytes_in_flight"] and not s["pending_receive_bytes"]
                    for s in [local(), *remote()]
                ))
                lab.kill(process)

    def test_delivery_survives_a_one_way_outage_and_releases_both_ends(self):
        lab = self.lab
        lab.single(stats=True)
        paths = [
            Shaper(lab, lab.entry, SimpleNamespace(
                delay_ms=delay, mbps=50, queue_ms=24, loss=0
            ), seed)
            for seed, delay in enumerate([3, 9])
        ]
        lab.client([p.port for p in paths])
        lab.ready(2)

        def local():
            return next(x["session"] for x in lab.state()["links"] if x["traffic"] == "tcp")

        with tcp(lab.fixed) as sock:
            self.exchange(sock, 256 * 1024)
            until(lambda: all(p["payload_tx"] for p in local()["paths"]))
            upstream, downstream = paths[0].channels
            before = upstream.stats["bytes"]
            downstream.enabled = False
            self.exchange(sock, (1 << 20) + 17)
            self.assertGreater(upstream.stats["bytes"], before)
            self.assertGreater(downstream.stats["blackhole"], 0)
            # Keep the reverse leg down through the FIN and reply.
            sock.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(sock, 3), b"END")
            self.assertEqual(sock.recv(1), b"")

        def drained():
            remote = lab.exit_state()["sessions"]
            peers = [s for s in remote if s["progress_reports_tx"]]
            return bool(peers) and all(
                not s["streams"]
                and not s["stream_bytes_in_flight"]
                and not s["pending_receive_bytes"]
                and all(not p["flight"] for p in s["paths"])
                for s in [local(), *peers]
            )

        until(drained)

    def test_shared_outage_keeps_the_request_before_its_fin(self):
        self.check_shared_outage(1, 2)

    def test_separate_entrances_can_lose_the_same_first_flight(self):
        self.check_shared_outage(3, 3)

    def check_shared_outage(self, entrances, connections):
        lab = self.lab
        listener = lab.enter_context(socket.socket())
        listener.bind((IP, 0))
        listener.listen()
        listener.settimeout(8)
        lab.tcp_port = listener.getsockname()[1]
        lab.single()
        link = SimpleNamespace(delay_ms=56, mbps=100, queue_ms=20, loss=0)
        paths = [Shaper(lab, lab.entry, link, 17 + i) for i in range(entrances)]
        lab.client([p.port for p in paths], game=True, extra=["--paths", str(connections)])
        lab.ready(connections)

        def local():
            return next(x["session"] for x in lab.state()["links"] if x["traffic"] == "tcp")

        with tcp(lab.fixed) as app, listener.accept()[0] as peer:
            peer.settimeout(6)
            peer.sendall(b"ready")
            self.assertEqual(exact(app, 5), b"ready")
            # A shared outage drops the first flight on all entrances.
            upstream = [p.channels[0] for p in paths]
            payload = os.urandom(128)
            for lane in upstream:
                lane.enabled = False
            app.sendall(payload)
            app.shutdown(socket.SHUT_WR)
            until(lambda: all(lane.stats["blackhole"] for lane in upstream)
                  and sum(lane.stats["blackhole"] for lane in upstream) >= connections + 1)
            for lane in upstream:
                lane.enabled = True
            self.assertEqual(exact(peer, len(payload)), payload)
            self.assertEqual(peer.recv(1), b"")
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(app.recv(1), b"")
        until(lambda: not local()["streams"] and local()["tail_probes_tx"] > 0)
        # Data and FIN have independent budgets of two each.
        self.assertLessEqual(local()["tail_probes_tx"], 4)

    def test_half_close_and_next_open_survive_two_missing_return_paths(self):
        lab = self.lab
        listener = lab.enter_context(socket.socket())
        listener.bind((IP, 0))
        listener.listen(4)
        listener.settimeout(6)
        lab.tcp_port = listener.getsockname()[1]
        lab.single(stats=True)
        paths = [
            Shaper(lab, lab.entry, SimpleNamespace(
                delay_ms=delay, mbps=95, queue_ms=22, loss=0
            ), seed)
            for seed, delay in enumerate([2, 7, 28])
        ]
        lab.client([p.port for p in paths], extra=["--paths", "3"])
        lab.ready(3)

        def remote():
            return max(lab.exit_state()["sessions"],
                       key=lambda s: s["progress_reports_tx"])

        def drained():
            local = next(x["session"] for x in lab.state()["links"] if x["traffic"] == "tcp")
            return all(not s["streams"] and not s["stream_bytes_in_flight"]
                       and not s["pending_receive_bytes"] for s in (local, remote()))

        with tcp(lab.fixed) as app, listener.accept()[0] as peer:
            peer.settimeout(6)
            app.sendall(b"query")
            app.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(peer, 5), b"query")
            self.assertEqual(peer.recv(1), b"")
            peer.sendall(b"start")
            self.assertEqual(exact(app, 5), b"start")
            until(lambda: remote()["progress_reports_tx"] and not remote()["stream_bytes_in_flight"])
            for p in paths[:2]:
                p.channels[0].enabled = False
            peer.sendall(b"finish")
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(app, 6), b"finish")
            self.assertEqual(app.recv(1), b"")
        until(drained, 4)
        self.assertTrue(all(p.channels[0].stats["blackhole"] for p in paths[:2]))

        with tcp(lab.fixed) as app, listener.accept()[0] as peer:
            peer.settimeout(6)
            app.sendall(b"next")
            app.shutdown(socket.SHUT_WR)
            self.assertEqual(exact(peer, 4), b"next")
            self.assertEqual(peer.recv(1), b"")
            peer.shutdown(socket.SHUT_WR)
            self.assertEqual(app.recv(1), b"")
        until(drained, 4)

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

    def test_first_fixed_udp_request_while_webtransport_is_connecting(self):
        lab = self.lab
        lab.single(webtransport=True)
        route = Shaper(lab, lab.entry, SimpleNamespace(
            delay_ms=85, mbps=50, queue_ms=24, loss=0
        ), 11)
        lab.client([route.port], extra=["--webtransport", "--paths", "1"])
        state = until(lab.state)
        link = next(link for link in state["links"] if link["traffic"] == "udp")
        self.assertIsNone(link["session"])
        with udp() as sock:
            packet = os.urandom(48)
            sock.sendto(packet, (IP, lab.forward))
            self.assertEqual(sock.recv(512), packet)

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
