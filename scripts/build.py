#!/usr/bin/env python3
"""Build the BraidPath CLI."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[1]
HERE = REPO / "chromium"
WORK = REPO / "target" / "chromium"
TARGETS = {row["asset"].removeprefix("braidpath-").removesuffix(".exe"): row["target"]
           for row in json.loads((REPO / "scripts/release-targets.json").read_text())}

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
                # These are zero-context patches in a generated, ignored tree.
                run("git", "apply", "--no-index", "--unidiff-zero", "--whitespace=nowarn", patch,
                    cwd=src, env={**os.environ, "GIT_CEILING_DIRECTORIES": str(tmp)})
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


def wrapper(path, command, compiler=False):
    # cc-rs may pass Rust's four-part target to the compiler. Zig expects a
    # three-part target and has already received it in the wrapper.
    strip = ""
    if compiler:
        strip = """for arg do
  shift
  case "$arg" in --target=*-unknown-linux-*) ;; *) set -- "$@" "$arg" ;; esac
done
"""
    script = f'#!/bin/sh\n{strip}exec zig {command} "$@"\n'
    if not path.exists() or path.read_text() != script:
        path.write_text(script)
        path.chmod(0o755)
    return path


def linux(target, src, env, jobs):
    """Build static Linux clients with the target C++ runtime from Zig."""
    arch = target.split("-")[0]
    system = target.replace("-unknown", "").replace("i686", "x86").replace("armv7", "arm")
    cpu = {"arm": "arm1176jzf_s", "armv7": "generic+v7a+vfp3d16-neon"}.get(arch)
    cpu_args = [f"-mcpu={cpu}"] if cpu else []
    options = " ".join(["-target", system, *cpu_args, "-fno-sanitize=all"])
    key = target.replace("-", "_")
    output = WORK / target.replace("-unknown", "")
    output.mkdir(exist_ok=True)
    tools = {
        "C_COMPILER": wrapper(output / "cc", f"cc {options}", compiler=True),
        "CXX_COMPILER": wrapper(output / "c++", f"c++ {options}", compiler=True),
        "AR": wrapper(output / "ar", "ar"),
        "RANLIB": wrapper(output / "ranlib", "ranlib"),
    }
    tools["ASM_COMPILER"] = tools["C_COMPILER"]
    run("cmake", "-S", src, "-B", output, "-G", "Ninja", "-DCMAKE_SYSTEM_NAME=Linux",
        f"-DCMAKE_SYSTEM_PROCESSOR={arch}", "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTING=OFF",
        "-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY", "-DCMAKE_POSITION_INDEPENDENT_CODE=ON",
        *(["-DOPENSSL_NO_ASM=ON"] if arch == "arm" else []),
        *(f"-DCMAKE_{k}={v}" for k, v in tools.items()))
    run("cmake", "--build", output, "--target", "ssl", "crypto", "-j", str(jobs))

    # Ask Zig for this target's headers and runtime. Keep Rust's own musl
    # startup files, unwind handling and LLD target-specific linker flags.
    def verbose(*args, source=""):
        return subprocess.run(["zig", *args, "-target", system, *cpu_args, "-v", "-"], input=source,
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
            ["--target=" + target.replace("-unknown", "")] + [f"-isystem{d}" for d in dirs]),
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
    return [*flags, "-lstatic=c++abi", "-lstatic=unwind"]


def build():
    host = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "aarch64": "arm64", "i386": "386", "i686": "386"}.get(machine, machine)
    default = f"{host}-{arch}"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, help="defaults to the host platform")
    parser.add_argument("-j", "--jobs", type=int, default=4)
    parser.add_argument("--test", action="store_true", help="run the native handshake unit tests")
    args = parser.parse_args()
    explicit = args.target is not None
    args.target = args.target or default
    if args.target not in TARGETS or args.jobs < 1:
        parser.error("select a target and at least one job")
    target = TARGETS[args.target]
    if args.test and args.target != default:
        parser.error("use a native host for --test")
    if not args.target.startswith(("linux-", host + "-")):
        parser.error("use a matching host for non-Linux builds")

    WORK.mkdir(parents=True, exist_ok=True)
    quinn = sources(QUINN)
    proto = sources(PROTO)
    provider = sources(PROVIDER)
    src = sources(BORINGSSL)
    env = os.environ.copy()
    if (REPO / ".git").exists():
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip()
        env["BRAIDPATH_CLIENT_BUILD"] = f"BraidPath build {revision}"
    cargo = WORK / "cargo"
    env.update(CARGO_TARGET_DIR=str(cargo), BORING_BSSL_ASSUME_PATCHED="1",
               CARGO_BUILD_JOBS=str(args.jobs))
    if host != "windows":
        env["CMAKE_GENERATOR"] = "Ninja"
    elif args.target == default == "windows-arm64":
        # boring-sys disables unsupported MSVC assembly for cross builds
        # only. Use the same settings on a native Windows ARM64 runner.
        toolchain = WORK / "windows-arm64.cmake"
        runtime = "MultiThreaded" if "+crt-static" in env.get("RUSTFLAGS", "") else "MultiThreadedDLL"
        toolchain.write_text('set(OPENSSL_NO_ASM ON CACHE BOOL "")\n'
                             f'set(CMAKE_MSVC_RUNTIME_LIBRARY "{runtime}")\n')
        env["CMAKE_TOOLCHAIN_FILE_aarch64_pc_windows_msvc"] = str(toolchain)
    command = ["cargo", "test" if args.test else "rustc", "--release", "--locked",
               "--manifest-path", HERE / "Cargo.toml"]
    if args.target.startswith("linux-") and not args.test:
        command += ["--target", target, "--", *linux(target, src, env, args.jobs)]
        cargo /= target
    else:
        env["BORING_BSSL_SOURCE_PATH"] = str(src)
        if args.target != default or host == "windows":
            command += ["--target", target]
            cargo /= target
    run(*command, cwd=REPO, env=env)
    if args.test:
        return

    program = "braidpath.exe" if args.target.startswith("windows-") else "braidpath"
    result = REPO / "target" / ("release" if args.target == default and not explicit else args.target) / program
    result.parent.mkdir(exist_ok=True)
    shutil.copy2(cargo / "release" / program, result)
    licenses = [HERE / "NOTICE", src / "LICENSE"]
    for project in (provider, quinn, proto):
        licenses.extend([project / "LICENSE-MIT", project / "LICENSE-APACHE"])
    result.with_name("LICENSES.txt").write_bytes(b"\n\n".join(f.read_bytes() for f in licenses))
    print(result)


if __name__ == "__main__":
    build()
