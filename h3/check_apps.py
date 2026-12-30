"""Run Git, curl and FFmpeg together on one loopback gateway and proxy."""

import argparse
import datetime
import hashlib
import json
import os
import subprocess
import time

from test_gateway import IP, Lab, addr, caddy, prepare, replace_config, short_leaf, until


def report(action, **data):
    print(json.dumps(dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                          action=action, **data)), flush=True)


def transport_options(parser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--native", action="store_true", help="compare with the native server")
    group.add_argument("--boringssl", action="store_true", help="use the BoringSSL handshake client")


def tunnel(native):
    return [] if native else ["--webtransport"]


def file_site(f, native, boringssl):
    prepare(f)
    if boringssl:
        short_leaf(f)
    # The site and tunnel share one Caddy listener. Keep keys outside the site.
    plugin = "" if native else f"""
    braidpath {{
        token_file "{f.token.as_posix()}"
        proxy
        proxy_allow_private
    }}"""
    f.config.write_text(f"""{{
    admin {addr(f.admin)}
    auto_https off
    servers {{
        webtransport
    }}
}}
https://localhost:{f.entry} {{
    bind {IP}
    tls "{f.site.as_posix()}/cert.pem" "{f.site.as_posix()}/key.pem"{plugin}
    root * "{f.docroot.as_posix()}"
    file_server
}}
""")
    caddy(f, "run")
    site = f"https://localhost:{f.entry}"
    ca = f.site / "cert.pem"
    if native:
        f.single()
    return site, ca


def exercise(f, native, boringssl):
    site, ca = file_site(f, native, boringssl)
    f.client(extra=tunnel(native))
    state = f.ready()
    if boringssl:
        assert all(x["transport"] == "webtransport" and x["tls"] == "boringssl" for x in state["links"])
    proxy = "http://" + addr(f.socks)
    # Ignore personal credentials, proxy exclusions, Git hooks and user config.
    env = dict(PATH=os.environ["PATH"], HOME=str(f.path), TZ="UTC", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
    options = dict(cwd=f.path, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)

    def run(*args):
        return subprocess.run(args, **options, check=True, timeout=25).stdout

    git_cmd = ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test",
               "-c", f"http.proxy={proxy}", "-c", f"http.sslCAInfo={ca}"]

    def git(*args):
        return run(*git_cmd, *args)

    # Only publish generated files. Use Git's static HTTP transport on Caddy.
    repo = f.docroot / "sample.git"
    git("init", "-q", "-b", "main", "source")
    git("init", "-q", "--bare", "-b", "main", repo)

    def publish(version):
        (f.path / "source" / "data").write_bytes(os.urandom(512 << 10))
        git("-C", "source", "add", "data")
        git("-C", "source", "commit", "-qm", version)
        git("-C", "source", "push", "-q", repo, "main")
        git("-C", repo, "update-server-info")
        return git("-C", "source", "rev-parse", "HEAD")

    first = publish("first")
    ffmpeg = ["ffmpeg", "-nostdin", "-v", "error"]
    playlist = f.docroot / "video.m3u8"
    run(*ffmpeg, "-f", "lavfi", "-i", "testsrc2=size=320x180:rate=20:duration=4",
        "-c:v", "mpeg2video", "-g", "20", "-f", "hls", "-hls_time", "1", playlist)
    frames = ["-map", "0:v", "-f", "framehash", "-hash", "sha256", "-"]
    reference = run(*ffmpeg, "-i", playlist, *frames)
    archive = os.urandom(24 << 20)
    (f.docroot / "archive").write_bytes(archive)
    request = ["curl", "-q", "-fsS", "--max-time", "20", "--proxy", proxy, "--noproxy", "",
               "--cacert", ca]
    curl = [*request, "--output", "download", site + "/archive"]
    partial = f.path / "download"
    run(*curl, "--range", "0-1048575")
    assert partial.read_bytes() == archive[:1 << 20]
    # The cap keeps the download open during playback even on fast machines.
    download = subprocess.Popen([*curl, "--continue-at", "-", "--limit-rate", "3M"], **options)
    f.callback(f.kill, download)
    until(lambda: partial.stat().st_size > 1 << 20)
    # Reloading the origin can close an idle HTTPS keep-alive socket.
    # Compare a direct player against the tunnel through the same reload.
    players = {}
    for name, route in (("direct", []), ("tunnel", ["-http_proxy", proxy])):
        marker = f.path / name
        proc = subprocess.Popen([*ffmpeg, "-progress", marker, "-re", *route, "-tls_verify", "1",
                                 "-ca_file", ca, "-i", site + "/video.m3u8", *frames],
                                stderr=subprocess.PIPE, **options)
        f.callback(f.kill, proc)
        players[name] = proc
    until(lambda: all((f.path / name).exists() and (f.path / name).stat().st_size for name in players))
    start = time.monotonic()
    clone = subprocess.Popen([*git_cmd, "clone", "-q", site + "/sample.git", "checkout"], **options)
    f.callback(f.kill, clone)
    until(lambda: (f.path / "checkout/.git").is_dir())
    active = clone.poll() is None
    replace_config(f, f.config.read_text().replace(
        "    file_server", '    respond /reload-check "updated"\n    file_server'))
    assert run(*request, site + "/reload-check") == b"updated"
    assert all(p.poll() is None for p in players.values()) and download.poll() is None
    assert clone.wait(timeout=25) == 0
    assert git("-C", "checkout", "rev-parse", "HEAD") == first
    report("clone_and_reload", ms=round(1000 * (time.monotonic() - start), 2), clone_active=active)
    latest = publish("second")
    start = time.monotonic()
    git("-C", "checkout", "pull", "-q", "--ff-only")
    assert git("-C", "checkout", "rev-parse", "HEAD") == latest
    assert (f.path / "checkout/data").read_bytes() == (f.path / "source/data").read_bytes()
    report("pull", ms=round(1000 * (time.monotonic() - start), 2))
    for name, player in players.items():
        result, errors = player.communicate(timeout=15)
        hashes = [line for line in result.splitlines() if not line.startswith(b"#")]
        report("playback", route=name, frames=len(hashes), code=player.returncode,
               exact=result == reference, eof=errors.count(b"End of file"),
               diagnostics=errors.decode(errors="replace").splitlines())
        assert player.returncode == 0 and result == reference and len(hashes) == 80
    assert download.poll() is None, "download did not overlap playback"
    rc = download.wait(timeout=20)
    report("resume", curl=rc, bytes=partial.stat().st_size, expected=len(archive))
    assert rc == 0
    assert hashlib.sha256(partial.read_bytes()).digest() == hashlib.sha256(archive).digest()
    received = sum(p["rx_bytes"] for link in f.state()["links"] if link["session"]
                   for p in link["session"]["paths"])
    assert received >= len(archive), "too little traffic through the proxy"
    report("complete", frames=len(hashes), bytes=len(archive), received=received)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    transport_options(parser)
    args = parser.parse_args()
    with Lab() as lab:
        report("start", label="window_a" if args.native else "window_b", version=lab.cmd("--version").strip(),
               boringssl=args.boringssl)
        exercise(lab, args.native, args.boringssl)
