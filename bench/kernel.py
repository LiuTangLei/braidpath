"""Disposable Linux container only. Shape the encrypted hop in both directions."""

import argparse
import hashlib
import json
import subprocess
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from lab import BIN, ROOT, Lab, addr
from measure import Transfer, transfer, utc


def command(*args):
    return subprocess.check_output(list(map(str, args)), text=True)


def prepare(port, args):
    # Never attach a qdisc to a host or a networked container.
    if not Path("/.dockerenv").exists():
        raise RuntimeError("run in a fresh --network none Docker container")
    interfaces = json.loads(command("ip", "-j", "link", "show", "up"))
    if [item["ifname"] for item in interfaces if "ifname" in item] != ["lo"]:
        raise RuntimeError("loopback must be the only active link")
    command(
        "ethtool",
        "-K",
        "lo",
        "gro",
        "off",
        "gso",
        "off",
        "tso",
        "off",
        "tx-udp-segmentation",
        "off",
    )
    if "tx-udp-segmentation: off" not in command("ethtool", "-k", "lo"):
        raise RuntimeError("UDP segmentation still enabled")
    command(
        "tc",
        "qdisc",
        "add",
        "dev",
        "lo",
        "root",
        "handle",
        "1:",
        "prio",
        "bands",
        "3",
        "priomap",
        *([0] * 16),
    )
    # Delay plus queue in packets of 1,480 bytes, per direction.
    limit = max(12, round((args.delay_ms + args.queue_ms) * args.mbps * 1000 / (8 * 1480)))
    for n, field in enumerate(["dport", "sport"], 2):
        command(
            "tc",
            "qdisc",
            "add",
            "dev",
            "lo",
            "parent",
            f"1:{n}",
            "handle",
            f"{n}0:",
            "netem",
            "limit",
            limit,
            "delay",
            f"{args.delay_ms}ms",
            "loss",
            f"{args.loss}%",
            f"{args.correlation}%",
            "rate",
            f"{args.mbps}mbit",
        )
        command(
            "tc",
            "filter",
            "add",
            "dev",
            "lo",
            "parent",
            "1:",
            "protocol",
            "ip",
            "prio",
            n,
            "u32",
            "match",
            "ip",
            "protocol",
            "17",
            "0xff",
            "match",
            "ip",
            field,
            port,
            "0xffff",
            "flowid",
            f"1:{n}",
        )


def counters():
    return [
        q
        for q in json.loads(command("tc", "-s", "-j", "qdisc", "show", "dev", "lo"))
        if q["kind"] == "netem"
    ]


def trial(args, record, fixture=Lab):
    with fixture() as lab, ThreadPoolExecutor(max_workers=1) as executor:
        lab.targets(Transfer)
        lab.single(stats=args.timeline)
        prepare(lab.entry, args)
        started = time.monotonic()
        lab.client(game=args.game)
        lab.ready()
        fixed = lab.fixed
        if args.side_game:
            default_stats = lab.stats
            lab.client(game=True)
            lab.ready()
        # Give every implementation the same minimum setup interval.
        time.sleep(max(0, started + 1.5 - time.monotonic()))
        record("setup", {"seconds": time.monotonic() - started})
        start = counters()
        if len(start) != 2 or not all(q["packets"] for q in start):
            raise RuntimeError("encrypted hop did not traverse the two shaped directions")
        record("ready", start)
        if args.timeline:
            import threading

            done = threading.Event()

            def sample():
                while not done.wait(0.1):
                    try:
                        state = lab.state()
                        if args.side_game:
                            state["default"] = json.loads(default_stats.read_text())
                        state["exit"] = json.loads(lab.server_stats.read_text())
                        record("sample", state)
                    except (FileNotFoundError, json.JSONDecodeError) as exc:
                        record("sample_error", str(exc))

            monitor = threading.Thread(target=sample, daemon=True)
            monitor.start()
            lab.callback(monitor.join)
            lab.callback(done.set)
        for direction in ("U", "D"):
            before = counters()
            bulk = executor.submit(transfer, fixed, direction, args.mib)
            time.sleep(0.15)
            samples = lab.path / ("samples-" + direction)
            udp = json.loads(
                lab.cmd(
                    "probe",
                    "--target",
                    addr(lab.forward),
                    "--size",
                    128,
                    "--count",
                    args.count,
                    "--pps",
                    200,
                    "--deadline-ms",
                    2 * args.delay_ms + 25,
                    "--samples-file",
                    samples,
                    "--drain-ms",
                    400,
                    timeout=args.count / 200 + 6,
                )
            )
            udp["transfer_pending_at_probe_end"] = not bulk.done()
            times = json.loads(samples.read_text())
            udp["missing_indices"] = [i for i, t in enumerate(times["arrival_us"]) if t is None]
            udp["last_send_us"] = times["sent_us"][-1]
            record(f"echo_{direction}", udp)
            result = bulk.result(timeout=75)
            time.sleep(0.2)
            after = counters()
            result["directions"] = [
                {k: b[k] - a[k] for k in ("bytes", "packets", "drops")}
                for a, b in zip(before, after)
            ]
            record(f"tcp_{direction}", result)


def main(fixture=Lab, binary=BIN):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("window")
    p.add_argument("--delay-ms", type=int, default=10)
    p.add_argument("--mbps", type=int, default=50)
    p.add_argument("--queue-ms", type=int, default=15)
    p.add_argument("--loss", type=float, default=0, help="percent on each direction")
    p.add_argument(
        "--correlation", type=float, default=0, help="netem random loss correlation in percent"
    )
    p.add_argument("--mib", type=int, default=8)
    p.add_argument("--count", type=int, default=200)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--game", action="store_true")
    mode.add_argument(
        "--side-game",
        action="store_true",
        help="share the shaped hop between ordinary TCP and a separate Game listener",
    )
    p.add_argument("--timeline", action="store_true")
    args = p.parse_args()
    if not args.window.isidentifier():
        p.error("use a neutral window name")
    if min(args.mbps, args.count, args.mib) <= 0 or min(args.delay_ms, args.queue_ms) < 0:
        p.error("positive bandwidth, counts and transfer size required")
    if not (0 <= args.loss < 100 and 0 <= args.correlation <= 100):
        p.error("expected percentages, with loss below 100")
    out = ROOT / "local" / "v1"
    out.mkdir(parents=True, exist_ok=True)
    with (out / (args.window + ".jsonl")).open("x") as file:
        import threading

        lock = threading.Lock()

        def record(event, data):
            with lock:
                print(json.dumps(dict(utc=utc(), event=event, data=data)), file=file, flush=True)
            if event not in ("ready", "sample"):
                print(event, data, flush=True)

        record(
            "start",
            dict(args=vars(args), binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest()),
        )
        try:
            trial(args, record, fixture)
        except BaseException:
            record("failed", dict(error=traceback.format_exc()))
            raise


if __name__ == "__main__":
    main()
