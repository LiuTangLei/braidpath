"""Verify the two handlers on one listener with a loopback-only CONNECT target."""
import asyncio
import base64
import datetime
import os
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor

from aioquic.asyncio import connect, QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived, HeadersReceived, ResetReceived, StopReceived
from aioquic.quic.configuration import QuicConfiguration
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived as Data, ResponseReceived, StreamReset

from test_gateway import Lab, IP, addr, prepare, caddy, config, tcp, exact, h3

PAYLOAD = b"local integration check"


def log(*msg):
    print(datetime.datetime.now(datetime.timezone.utc).isoformat(), *msg, flush=True)


def headers(f, auth):
    return [(b":method", b"CONNECT"), (b":authority", addr(f.tcp_port).encode()),
            (b"proxy-authorization", auth), (b"padding", b"test")]


def padded():
    return len(PAYLOAD).to_bytes(2, "big") + b"\x00" + PAYLOAD


def echoed(data):
    if len(data) < 3:
        return False
    n = int.from_bytes(data[:2], "big")
    if len(data) < 3 + n + data[2]:
        return False
    assert data[3:3+n] == PAYLOAD
    return True


def check_h2(f, auth):
    ctx = ssl.create_default_context(cafile=str(f.site / "cert.pem"))
    ctx.set_alpn_protocols(["h2"])
    with ctx.wrap_socket(tcp(f.entry, 5), server_hostname="localhost") as conn:
        assert conn.selected_alpn_protocol() == "h2"
        h = H2Connection(config=H2Configuration(client_side=True, validate_outbound_headers=False))
        h.initiate_connection()
        for stream, value, expected in ((1, b"Basic invalid", b"407"), (3, auth, b"200")):
            h.send_headers(stream, headers(f, value))
            conn.sendall(h.data_to_send())
            received = bytearray()
            ready = False
            while not ready:
                buf = conn.recv(65536)
                assert buf, "connection closed before echo"
                for e in h.receive_data(buf):
                    if getattr(e, "stream_id", 0) != stream:
                        continue
                    if isinstance(e, ResponseReceived):
                        reply = dict(e.headers)
                        assert reply[b":status"] == expected, reply[b":status"]
                        if expected == b"407":
                            ready = True
                        else:
                            assert reply.get(b"padding")
                            h.send_data(stream, padded())
                    elif isinstance(e, Data) and stream == 3:
                        received.extend(e.data)
                        ready = echoed(received)
                    elif isinstance(e, StreamReset) and stream == 3:
                        raise AssertionError(f"CONNECT reset {e.error_code}")
                conn.sendall(h.data_to_send())
        h.end_stream(3)
        conn.sendall(h.data_to_send())
    log("HTTP/2 rejected invalid credentials, authenticated CONNECT echoed application data")


class Proxy(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.events = asyncio.Queue()
        self.stopped = set()

    def quic_event_received(self, event):
        for item in self.http.handle_event(event):
            if isinstance(item, StopReceived):
                # The request side can close before the final response bytes
                # arrive. aioquic has already reset its sender at this point.
                self.stopped.add(item.stream_id)
            elif isinstance(item, (HeadersReceived, DataReceived, ResetReceived)):
                self.events.put_nowait(item)

    async def tunnel(self, request):
        stream = self._quic.get_next_available_stream_id()
        self.http.send_headers(stream, request)
        self.transmit()
        received = bytearray()
        while True:
            e = await asyncio.wait_for(self.events.get(), 5)
            assert e.stream_id == stream
            if isinstance(e, ResetReceived):
                raise AssertionError(f"CONNECT reset {e.error_code}")
            if isinstance(e, HeadersReceived):
                reply = dict(e.headers)
                assert reply[b":status"] == b"200", reply[b":status"]
                assert reply.get(b"padding")
                assert stream not in self.stopped, "CONNECT stopped before sending the request"
                self.http.send_data(stream, padded(), end_stream=False)
                self.transmit()
            if isinstance(e, DataReceived):
                received.extend(e.data)
                if echoed(received):
                    if stream not in self.stopped:
                        self.http.send_data(stream, b"", end_stream=True)
                        self.transmit()
                    break
            assert not e.stream_ended, "CONNECT finished without an echo"


async def check_h3(f, auth):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
    cfg.load_verify_locations(str(f.site / "cert.pem"))
    async with connect(IP, f.entry, configuration=cfg, create_protocol=Proxy) as conn:
        await conn.tunnel(headers(f, auth))
    log("HTTP/3 authenticated CONNECT echoed application data")


def verify():
    with Lab() as f:
        prepare(f)
        password = os.urandom(24).hex()
        auth = b"Basic " + base64.b64encode(("fixture:" + password).encode())
        # Standard CONNECT's authority names its destination. Caddy routes
        # it separately from site-specific WebTransport extended CONNECT.
        f.config.write_text(config(f) + f'''
https://:{f.entry} {{
    bind {IP}
    @tunnel method CONNECT
    forward_proxy @tunnel {{
        basic_auth fixture {password}
        ports {f.tcp_port}
        acl {{
            allow {IP}
            deny all
        }}
    }}
}}
''')
        caddy(f, "run")
        f.client(extra=["--webtransport", "--paths", "2"])
        f.ready(2)
        started = threading.Event()
        done = threading.Event()

        def transfer():
            payload = os.urandom(192 * 1024)
            total = 0
            with tcp(f.fixed) as stream:
                while not done.is_set():
                    block = total.to_bytes(8, "big") + payload
                    stream.sendall(block)
                    assert exact(stream, len(block)) == block
                    total += len(block)
                    started.set()
                stream.sendall(b"after")
                assert exact(stream, 5) == b"after"
            return total

        # Keep the same two-path session busy throughout both CONNECTs.
        with ThreadPoolExecutor(1) as pool:
            flow = pool.submit(transfer)
            try:
                assert started.wait(8), "BraidPath transfer did not start"
                check_h2(f, auth)
                asyncio.run(check_h3(f, auth))
                assert h3(f) == "home"
                assert h3(f, other=True) == "static site"
            finally:
                done.set()
                total = flow.result()
        log("BraidPath echoed", total, "bytes on the shared listener. Both HTTP/3 sites passed.")


if __name__ == "__main__":
    verify()
