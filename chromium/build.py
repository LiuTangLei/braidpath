#!/usr/bin/env python3
"""Build the BoringSSL handshake client without building a browser."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
WORK = REPO / "target" / "chromium"

# Chromium 154.0.8037.49, third_party/boringssl/README.chromium in
# klzgrad/naiveproxy@6acbded5dc48d0c5abcb08364c6bcdbf451329b1.
BORINGSSL = ("google/boringssl", "ac39ea6853833c1f18fd23614091d11855e71752",
              "4f63100e80fd525737f2b03cb102cc652a4c2249a69801d70e7711a5c760d3c1")
PROVIDER = ("quinn-rs/quinn-boring", "8aeaa43a82ffa75cb4621a7fb1211c10f047d02e",
              "9e433105b782b3dcd0f346a1bb409ce0d21a8da12614aa72c7768eb11657c3b4")
QUINN = ("quinn", "0.11.12",
         "4051e23e9185c255a7e33ef59cdbca87a22d359052eecd22fc6b901fb37d9d11")
PROTO = ("quinn-proto", "0.11.19",
         "0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe")


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def sources(dep):
    repo, rev, digest = dep
    name = repo.split("/")[-1]
    folder = WORK / name
    patch = HERE / (name + ".patch")
    stamp = rev
    if dep != BORINGSSL:
        stamp += hashlib.sha256(patch.read_bytes()).hexdigest()
    if not (folder / ".source").is_file() or (folder / ".source").read_text() != stamp:
        if dep in (QUINN, PROTO):
            archive = WORK / f"{name}-{rev}.crate"
            url = f"https://static.crates.io/crates/{name}/{archive.name}"
        else:
            archive = WORK / (rev + ".tar.gz")
            url = f"https://codeload.github.com/{repo}/tar.gz/{rev}"
        with tempfile.TemporaryDirectory(dir=WORK) as temp:
            tmp = Path(temp)
            if not archive.is_file():
                run("curl", "--proto", "=https", "-fsSL", "--retry", "2", "-o", tmp / "download", url)
                (tmp / "download").replace(archive)
            with archive.open("rb") as f:
                if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                    raise SystemExit(f"SHA-256 mismatch for {archive}")
            src = tmp / "source"
            src.mkdir()
            run("tar", "-xf", archive, "-C", src, "--strip-components=1")
            if dep != BORINGSSL:
                run("patch", "-s", "-f", "-p1", "-i", patch, cwd=src)
            (src / ".source").write_text(stamp)
            if folder.exists():
                folder.rename(tmp / "previous")
            src.rename(folder)
    if dep == PROVIDER:
        profile = folder / "src" / "wt_profile.rs"
        body = (HERE / "transport.rs").read_bytes()
        if not profile.is_file() or profile.read_bytes() != body:
            profile.write_bytes(body)
    return folder


def wrapper(path, command, target=None):
    # cc-rs may pass Rust's four-part target to the compiler. Zig expects a
    # three-part target and has already received it in the wrapper.
    strip = ""
    if target:
        strip = f"""for arg do
  shift
  if [ "$arg" != "--target={target}" ]; then set -- "$@" "$arg"; fi
done
"""
    script = f'#!/bin/sh\n{strip}exec zig {command} "$@"\n'
    if not path.exists() or path.read_text() != script:
        path.write_text(script)
        path.chmod(0o755)
    return path


def linux(arch, src, env, jobs):
    """Build static Linux clients with the target C++ runtime from Zig."""
    system = f"{arch}-linux-musl"
    target = f"{arch}-unknown-linux-musl"
    key = target.replace("-", "_")
    output = WORK / system
    output.mkdir(exist_ok=True)
    tools = {
        "C_COMPILER": wrapper(output / "cc", f"cc -target {system} -fno-sanitize=all", target),
        "CXX_COMPILER": wrapper(output / "c++", f"c++ -target {system} -fno-sanitize=all", target),
        "AR": wrapper(output / "ar", "ar"),
        "RANLIB": wrapper(output / "ranlib", "ranlib"),
    }
    tools["ASM_COMPILER"] = tools["C_COMPILER"]
    run("cmake", "-S", src, "-B", output, "-G", "Ninja", "-DCMAKE_SYSTEM_NAME=Linux",
        f"-DCMAKE_SYSTEM_PROCESSOR={arch}", "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTING=OFF",
        "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY", "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
        *(f"-DCMAKE_{k}={v}" for k, v in tools.items()))
    run("cmake", "--build", output, "--target", "ssl", "crypto", "-j", str(jobs))

    # Ask Zig for this target's headers and runtime. Keep Rust's own musl
    # startup files, unwind handling and LLD target-specific linker flags.
    def verbose(*args, source=""):
        return subprocess.run(["zig", *args, "-target", system, "-v", "-"], input=source,
                              check=True, text=True, capture_output=True).stderr

    includes = verbose("cc", "-E", "-x", "c")
    headers = includes.split("#include <...> search starts here:")[-1].split("End of search list.")[0]
    dirs = [v.strip() for v in headers.splitlines() if "/libc/include/" in v]
    if not dirs:
        raise SystemExit("Missing target headers in zig cc output")
    env.update({
        "CC_" + key: str(tools["C_COMPILER"]),
        "AR_" + key: str(tools["AR"]),
        "BINDGEN_EXTRA_CLANG_ARGS_" + key: shlex.join(
            ["--target=" + system] + [f"-isystem{d}" for d in dirs]),
        "BORING_BSSL_PATH": str(output),
        "BORING_BSSL_INCLUDE_PATH": str(src / "include"),
        "BORING_BSSL_RUST_CPPLIB": "c++",
    })
    log = verbose("c++", "-static", "-O3", "-fno-sanitize=all", "-o", str(output / "runtime"),
                  "-x", "c++", source="int main() {return 0;}")
    command = next(line for line in reversed(log.splitlines()) if line.startswith("ld.lld "))
    libs = {p.name: p.parent for p in map(Path, shlex.split(command)) if p.suffix == ".a"}
    flags = ["-C", "linker=rust-lld"]
    for name in ("c++", "c++abi", "unwind"):
        flags.append(f"-Lnative={libs[f'lib{name}.a']}")
    return target, [*flags, "-lstatic=c++abi", "-lstatic=unwind"]


def build():
    default = {("Darwin", "arm64"): "mac-arm64", ("Linux", "aarch64"): "linux-arm64",
               ("Linux", "x86_64"): "linux-x64"}.get((platform.system(), platform.machine()))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=["mac-arm64", "linux-arm64", "linux-x64"], default=default)
    parser.add_argument("-j", "--jobs", type=int, default=4)
    parser.add_argument("--test", action="store_true", help="run the native handshake unit tests")
    args = parser.parse_args()
    if not args.target or args.jobs < 1:
        parser.error("select a target and at least one job")
    if (args.test or args.target == "mac-arm64") and args.target != default:
        parser.error("use a native build host for macOS or --test")

    WORK.mkdir(parents=True, exist_ok=True)
    quinn = sources(QUINN)
    proto = sources(PROTO)
    provider = sources(PROVIDER)
    src = sources(BORINGSSL)
    env = os.environ.copy()
    cargo = WORK / "cargo"
    env.update(CARGO_TARGET_DIR=str(cargo), BORING_BSSL_ASSUME_PATCHED="1",
               CARGO_BUILD_JOBS=str(args.jobs), CMAKE_GENERATOR="Ninja")
    command = ["cargo", "test" if args.test else "rustc", "--release", "--locked",
               "--manifest-path", HERE / "Cargo.toml"]
    if args.target.startswith("linux") and not args.test:
        arch = "aarch64" if args.target == "linux-arm64" else "x86_64"
        target, flags = linux(arch, src, env, args.jobs)
        command += ["--target", target, "--", *flags]
        cargo /= target
    else:
        env["BORING_BSSL_SOURCE_PATH"] = str(src)
    run(*command, cwd=REPO, env=env)
    if args.test:
        return

    result = WORK / args.target / "braidpath-chromium"
    result.parent.mkdir(exist_ok=True)
    shutil.copy2(cargo / "release" / result.name, result)
    licenses = [HERE / "NOTICE", src / "LICENSE"]
    for project in (provider, quinn, proto):
        licenses.extend([project / "LICENSE-MIT", project / "LICENSE-APACHE"])
    result.with_name("LICENSES.txt").write_bytes(b"\n\n".join(f.read_bytes() for f in licenses))
    print(result)


if __name__ == "__main__":
    build()
