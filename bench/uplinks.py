"""One application TCP connection over separately queued Linux interfaces.

Run inside an offline disposable container. All addresses are documentation
prefixes. The peer owns one target socket and one WebTransport listener.
"""

import argparse
import hashlib
import json
import socket
import subprocess
import sys
import time
from pathlib import Path

from lab import BIN, Lab, addr, exact, port, tcp, until
from measure import payload, utc

EXIT = "203.0.113.7"
TARGET = 41001
PEER = ["ip", "netns", "exec", "peer"]
# (prefix, one-way delay in ms, client upload and download rates in Mbps)
LINKS = {"a": ("192.0.2", 6, 42, 100), "b": ("198.51.100", 10, 30, 72)}


def run(*args):
    return subprocess.check_output(list(map(str, args)), text=True)


def prepare():
    if not Path("/.dockerenv").exists() or [
        i["ifname"]
        for i in json.loads(run("ip", "-j", "link", "show", "up"))
        if "ifname" in i
    ] != ["lo"]:
        raise RuntimeError("requires a fresh --network none Docker container")
    run("ip", "netns", "add", "peer")
    run(*PEER, "ip", "link", "set", "lo", "up")
    run(*PEER, "ip", "addr", "add", EXIT + "/32", "dev", "lo")
    for table, (name, (prefix, delay, up, down)) in enumerate(LINKS.items(), 101):
        dev = "link_" + name
        run(
            "ip",
            "link",
            "add",
            dev,
            "type",
            "veth",
            "peer",
            "name",
            dev,
            "netns",
            "peer",
        )
        for scope, host, rate in [([], ".1", up), (PEER, ".2", down)]:
            run(*scope, "ip", "addr", "add", prefix + host + "/30", "dev", dev)
            run(*scope, "ip", "link", "set", dev, "up")
            run(
                *scope,
                "ethtool",
                "-K",
                dev,
                "gro",
                "off",
                "gso",
                "off",
                "tso",
                "off",
                "tx-udp-segmentation",
                "off",
            )
            run(
                *scope,
                "tc",
                "qdisc",
                "add",
                "dev",
                dev,
                "root",
                "netem",
                "limit",
                max(40, rate * (delay + 18) // 10),
                "delay",
                f"{delay}ms",
                "rate",
                f"{rate}mbit",
            )
        route = [EXIT + "/32", "via", prefix + ".2", "dev", dev]
        run("ip", "route", "add", *route, "metric", table)
        run("ip", "route", "add", *route, "table", table)
        run("ip", "rule", "add", "from", prefix + ".1", "table", table)


def receive(sock, size):
    digest = hashlib.sha256()
    while size:
        block = sock.recv(min(size, 256 << 10))
        if not block:
            raise EOFError(f"missing {size} bytes")
        digest.update(block)
        size -= len(block)
    return digest.digest()


def origin(down, up, ready):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", TARGET))
        listener.listen()
        listener.settimeout(20)
        ready.touch()
        with listener.accept()[0] as conn:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conn.settimeout(60)
            while True:
                op = exact(conn, 1)
                if op == b"D":
                    for block in payload(down):
                        conn.sendall(block)
                elif op == b"U":
                    conn.sendall(receive(conn, up))
                elif op == b"E":
                    conn.sendall(exact(conn, 64))
                elif op == b"X":
                    break
                else:
                    raise ValueError("bad request")
        listener.setblocking(False)
        try:
            listener.accept()[0].close()
        except BlockingIOError:
            return
        raise RuntimeError("more than one target connection")


def counters():
    return {
        i["ifname"]: {key: i["stats64"][key]["bytes"] for key in ("rx", "tx")}
        for i in json.loads(run("ip", "-j", "-s", "link"))
        if i.get("ifname", "").startswith("link_")
    }


def echo(sock, seq):
    data = seq.to_bytes(64, "big")
    start = time.monotonic()
    sock.sendall(b"E" + data)
    if exact(sock, 64) != data:
        raise ValueError("echo mismatch")
    return round(1000 * (time.monotonic() - start), 3)


def transfer(lab, sock, op, size, names):
    digest = hashlib.sha256()
    for block in payload(size):
        digest.update(block)
    before = counters()
    start = time.monotonic()
    sock.sendall(op)
    if op == b"D":
        actual = receive(sock, size)
    else:
        for block in payload(size):
            sock.sendall(block)
        actual = exact(sock, 32)
    elapsed = time.monotonic() - start
    if actual != digest.digest():
        raise ValueError("content mismatch")
    after = counters()
    delta = {
        i: {k: v - before[i][k] for k, v in row.items()} for i, row in after.items()
    }
    # Include a fresh stats sample, outside the timed transfer.
    stamp = lab.state()["unix_ms"]

    def fresh():
        state = lab.state()
        return state if state["unix_ms"] > stamp else None

    state = until(fresh)
    paths = state["links"][0]["session"]["paths"]
    key = "rx" if op == b"D" else "tx"
    if {p["uplink"] for p in paths} != set(range(len(names))) or any(
        delta["link_" + n][key] < 65536 for n in names
    ):
        raise RuntimeError(f"missing uplink traffic: {delta}")
    return {
        "bytes": size,
        "sha256": actual.hex(),
        "seconds": elapsed,
        "mbps": size * 8e-6 / elapsed,
        "interfaces": delta,
        "paths": paths,
    }


def trial(args):
    prepare()
    down, up = args.download << 20, args.upload << 20
    with Lab() as lab:
        identity = lab.path / "id"
        lab.cmd("init", "--dir", identity)
        token = identity / "token"
        ready = lab.path / "ready"
        target = subprocess.Popen(
            [*PEER, sys.executable, __file__, "origin", str(down), str(up), ready]
        )
        lab.callback(lab.kill, target)
        until(ready.exists)
        endpoint = f"{EXIT}:4433"
        gateway = subprocess.Popen(
            [
                *PEER,
                BIN,
                "server",
                "--listen",
                endpoint,
                "--tcp-target",
                addr(TARGET),
                "--cert",
                identity / "cert.pem",
                "--key",
                identity / "key.pem",
                "--token-file",
                token,
                "--webtransport-domain",
                "localhost",
            ],
            stdout=subprocess.DEVNULL,
        )
        lab.callback(lab.kill, gateway)
        until(lambda: endpoint in run(*PEER, "ss", "-Hunl"))
        local = port()
        cmd = [
            "client",
            "--tcp-listen",
            addr(local),
            "--entrance",
            endpoint,
            "--webtransport",
            "--ca",
            identity / "cert.pem",
            "--server-name",
            "localhost",
            "--token-file",
            token,
            "--paths",
            str(len(args.links)),
        ]
        for name in args.links:
            if args.source:
                cmd.extend(["--source-ip", LINKS[name][0] + ".1"])
            else:
                cmd.extend(["--interface", "link_" + name])
        start = time.monotonic()
        lab.launch(cmd)
        with until(lambda: tcp(local, 60)) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            first = echo(sock, 0)
            cold = 1000 * (time.monotonic() - start)
            lab.ready(len(args.links))
            warm = [echo(sock, i) for i in range(1, 41)]
            download = transfer(lab, sock, b"D", down, args.links)
            upload = transfer(lab, sock, b"U", up, args.links)
            tail = [echo(sock, i) for i in range(41, 81)]
            sock.sendall(b"X")
            if sock.recv(1) or target.wait(timeout=4) != 0:
                raise RuntimeError("target did not finish cleanly")
        return {
            "cold_ms": cold,
            "first_ms": first,
            "warm_ms": warm,
            "tail_ms": tail,
            "download": download,
            "upload": upload,
            "target_connections": 1,
        }


def main():
    if sys.argv[1:2] == ["origin"]:
        return origin(int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--links", choices=["a", "b", "ab"], default="ab")
    parser.add_argument(
        "--source",
        action="store_true",
        help="bind source addresses instead of interfaces",
    )
    parser.add_argument("--download", type=int, default=48, help="MiB to download")
    parser.add_argument("--upload", type=int, default=16, help="MiB to upload")
    args = parser.parse_args()
    if not (1 <= args.upload <= 128 and 1 <= args.download <= 256):
        parser.error("expected 1..128 MiB up and 1..256 MiB down")
    record = {
        "start": utc(),
        "sha256": hashlib.sha256(BIN.read_bytes()).hexdigest(),
        "version": run(BIN, "--version").strip(),
        "args": vars(args),
        "links": LINKS,
    }
    try:
        record.update(trial(args))
    except Exception as exc:
        record["error"] = str(exc)
        raise
    finally:
        record["end"] = utc()
        print(json.dumps(record), flush=True)


if __name__ == "__main__":
    main()
