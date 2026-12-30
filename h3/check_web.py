"""Verify HTTP/3 multiplexing and draining requests during Caddy reloads."""
import asyncio
import datetime
import os
import subprocess
from pathlib import Path

from aioquic.asyncio import connect, QuicConnectionProtocol
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

from test_gateway import IP, Lab, config, prepare, replace_config, start, until


class Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.http = H3Connection(self._quic)
        self.pending = {}

    def quic_event_received(self, event):
        for e in self.http.handle_event(event):
            if not isinstance(e, (DataReceived, HeadersReceived)):
                continue
            done, headers, data = self.pending[e.stream_id]
            if isinstance(e, HeadersReceived):
                headers.update(dict(e.headers))
            else:
                data.extend(e.data)
            if e.stream_ended and not done.done():
                done.set_result((headers, bytes(data)))

    async def request(self, path, content=None):
        stream = self._quic.get_next_available_stream_id()
        done = asyncio.get_running_loop().create_future()
        self.pending[stream] = (done, {}, bytearray())
        headers = [(b":method", b"GET" if content is None else b"POST"), (b":scheme", b"https"),
                   (b":authority", b"localhost"), (b":path", path.encode())]
        if content is not None:
            headers.append((b"content-length", str(len(content)).encode()))
        self.http.send_headers(stream, headers, end_stream=content is None)
        if content is not None:
            self.http.send_data(stream, content, end_stream=True)
        self.transmit()
        return await asyncio.wait_for(done, 5.0)


async def verify():
    with Lab() as f:
        prepare(f)
        start(f, False)
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
        cfg.load_verify_locations(str(f.site / "cert.pem"))
        previous = b"home"
        for enable, home in [(True, "active"), (False, "deactivated")]:
            # Caddy drains its old HTTP/3 server on reload. A started request
            # must finish there and a fresh connection must see the new site.
            for backend in f.backends:
                backend.started.clear()
                backend.release.clear()
            async with connect(IP, f.entry, configuration=cfg, create_protocol=Client) as client:
                data = os.urandom(192 * 1024)
                upstream = asyncio.create_task(client.request("/api/hold", data))
                await asyncio.to_thread(until, lambda: any(s.started.is_set() for s in f.backends), 4)
                page = await client.request("/transport")
                assert page[0][b":status"] == b"200" and page[1] == previous
                try:
                    await asyncio.to_thread(replace_config, f, config(f, enable, text=home))
                finally:
                    for backend in f.backends:
                        backend.release.set()
                headers, body = await upstream
                assert headers[b":status"] == b"201" and body == data
            async with connect(IP, f.entry, configuration=cfg, create_protocol=Client) as fresh:
                page = await fresh.request("/transport")
                assert page[0][b":status"] == b"200" and page[1] == home.encode()
            previous = home.encode()
            print(datetime.datetime.now(datetime.timezone.utc).isoformat(), home,
                  "GET", page[0][b":status"], "in-flight POST", headers[b":status"], len(body), flush=True)
        print("PASS: active HTTP/3 requests completed across activation and removal.")


def verify_shared_connection():
    with Lab() as f:
        prepare(f)
        start(f)
        # Use the upstream Go client without the server's quic-go patches.
        subprocess.run(
            ["go", "test", "-mod=readonly", "-count=1", "-timeout=30s", "-v", "./testdata"],
            cwd=Path(__file__).resolve().parent, check=True,
            env={**os.environ, "TEST_SITE": str(f.site), "TEST_PORT": str(f.entry)},
        )


if __name__ == "__main__":
    asyncio.run(verify())
    verify_shared_connection()
