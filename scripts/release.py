#!/usr/bin/env python3
"""Shared release matrix, binary identity checks, and complete-release checksums."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import struct
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = json.loads((ROOT / 'scripts/release-targets.json').read_text())
H3_PLATFORMS = {
    'linux-amd64': ('ubuntu-24.04', 'linux-x64'),
    'linux-arm64': ('ubuntu-24.04-arm', 'linux-arm64'),
    'darwin-arm64': ('macos-15', 'mac-arm64'),
}
GO_LICENSES = {
    'caddy': 'github.com/caddyserver/caddy/v2',
    'forwardproxy': 'github.com/caddyserver/forwardproxy',
    'quic-go': 'github.com/quic-go/quic-go',
    'webtransport-go': 'github.com/quic-go/webtransport-go',
}
PROGRAMS = {'caddy': 'caddy', 'chromium': 'braidpath-chromium'}


def require(condition, message):
    # Release validation must also run when Python optimization is enabled.
    if not condition:
        raise ValueError(message)


def package_version():
    def version(path):
        package = path.read_text().split('[package]', 1)[1].split('\n[', 1)[0]
        return re.search(r'^version = "([^"]+)"$', package, re.MULTILINE).group(1)
    current = version(ROOT / 'Cargo.toml')
    require(version(ROOT / 'chromium/Cargo.toml') == current, 'Chrome handshake client version mismatch')
    return current


def validate_binary(path, asset):
    validate_header(Path(path).read_bytes(), asset)


def validate_header(data, asset):
    arch = asset.removesuffix('.exe').rsplit('-', 1)[1]
    if '-linux-' in asset or '-freebsd-' in asset:
        require(data[:4] == b'\x7fELF' and data[5] == 1, f'{asset}: expected little-endian ELF')
        require(data[4] == (1 if arch in ('386', 'armv6', 'armv7') else 2), f'{asset}: wrong word size')
        require(struct.unpack_from('<H', data, 18)[0] == {'amd64': 62, '386': 3, 'arm64': 183, 'armv6': 40, 'armv7': 40}[arch], f'{asset}: wrong machine')
    elif '-darwin-' in asset:
        require(data[:4] == b'\xcf\xfa\xed\xfe', f'{asset}: expected Mach-O 64')
        require(struct.unpack_from('<I', data, 4)[0] == {'amd64': 0x1000007, 'arm64': 0x100000C}[arch], f'{asset}: wrong machine')
    elif '-windows-' in asset:
        require(data[:2] == b'MZ', f'{asset}: expected PE executable')
        start = struct.unpack_from('<I', data, 0x3C)[0]
        require(data[start:start+4] == b'PE\0\0', f'{asset}: invalid PE signature')
        require(struct.unpack_from('<H', data, start+4)[0] == {'amd64': 0x8664, '386': 0x14C, 'arm64': 0xAA64}[arch], f'{asset}: wrong machine')
    else:
        raise ValueError(f'Unknown release asset: {asset}')


def package(target, output, source=None):
    item = next(item for item in TARGETS if item['target'] == target)
    executable = 'braidpath.exe' if item['asset'].endswith('.exe') else 'braidpath'
    source = Path(source) if source else ROOT / 'target' / target / 'release' / executable
    validate_binary(source, item['asset'])
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, output / item['asset'])


def archive_name(kind, platform):
    return f'braidpath-{kind}-{package_version()}-{platform}.tar.gz'


def write_archive(output, kind, platform, binary, files):
    name = archive_name(kind, platform)
    prefix = name.removesuffix('.tar.gz')
    validate_binary(binary, prefix)
    output.mkdir(parents=True, exist_ok=True)
    with (output / name).open('wb') as raw, gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w') as tar:
            for path, data in {**files, PROGRAMS[kind]: binary.read_bytes()}.items():
                member = tarfile.TarInfo(f'{prefix}/{path}')
                member.size = len(data)
                member.mode = 0o755 if path == PROGRAMS[kind] else 0o644
                tar.addfile(member, io.BytesIO(data))


def release_revision():
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT).strip() + b'\n'


def package_h3(platform, output, gateway, client):
    revision = release_revision()
    build = subprocess.check_output(['go', 'version', '-m', gateway], text=True)
    require(f'vcs.revision={revision.decode().strip()}' in build and 'vcs.modified=false' in build,
            'Caddy must be built from the clean release commit')
    shared = {'LICENSE': (ROOT / 'LICENSE').read_bytes(), 'NOTICE': (ROOT / 'NOTICE').read_bytes(),
              'revision': revision, 'README.md': (ROOT / 'docs/webtransport.md').read_bytes()}
    caddy = {'Caddyfile': (ROOT / 'h3/Caddyfile').read_bytes()}
    for name, module in GO_LICENSES.items():
        folder = subprocess.check_output([
            'go', 'list', '-mod=readonly', '-m', '-f', '{{if .Replace}}{{.Replace.Dir}}{{else}}{{.Dir}}{{end}}',
            module], cwd=ROOT / 'h3', text=True).strip()
        require(folder, f'Missing source for {module}')
        caddy['licenses/' + name] = (Path(folder) / 'LICENSE').read_bytes()
    write_archive(output, 'caddy', platform, gateway, {**shared, **caddy})
    write_archive(output, 'chromium', platform, client, {
        **shared, 'LICENSES.txt': client.with_name('LICENSES.txt').read_bytes()})


def validate_archive(directory, kind, platform):
    name = archive_name(kind, platform)
    prefix = name.removesuffix('.tar.gz')
    program = PROGRAMS[kind]
    files = {'LICENSE', 'NOTICE', 'revision', 'README.md', program}
    if kind == 'caddy':
        files.add('Caddyfile')
        files.update('licenses/' + module for module in GO_LICENSES)
    else:
        files.add('LICENSES.txt')
    with tarfile.open(directory / name, 'r:gz') as tar:
        require(sorted(tar.getnames()) == sorted(f'{prefix}/{p}' for p in files),
                f'{name}: unexpected archive contents')
        for member in tar:
            require(member.isfile() and member.size, f'{name}: invalid member {member.name}')
        # A rebuild of the same version has identical filenames across commits.
        revision = tar.extractfile(f'{prefix}/revision').read()
        require(revision == release_revision(), f'{name}: wrong release revision')
        binary = tar.getmember(f'{prefix}/{program}')
        require(binary.mode == 0o755, f'{name}: {program} must be executable')
        validate_header(tar.extractfile(binary).read(64), prefix)
    return name


def checksums(directory, *, verify=False):
    directory = Path(directory)
    # An incomplete matrix must never be presented as a complete release.
    names = [item['asset'] for item in TARGETS] + ['install.sh', 'install.ps1', 'LICENSE', 'NOTICE']
    manifest = directory / 'SHA256SUMS'
    # The workflow uploads dist/*, not just the files in the manifest.
    files = list(directory.iterdir())
    for file in files:
        require(not file.is_symlink() and file.is_file(), f'Not a regular release file: {file.name}')
    for item in TARGETS:
        validate_binary(directory / item['asset'], item['asset'])
    names.extend(validate_archive(directory, kind, platform) for platform in H3_PLATFORMS for kind in PROGRAMS)
    extras = {file.name for file in files} - set(names) - {manifest.name}
    require(not extras, f'Unexpected release files: {sorted(extras)}')
    lines = []
    for name in sorted(names):
        digest = hashlib.sha256((directory / name).read_bytes()).hexdigest()
        lines.append(f'{digest}  {name}\n')
    expected = ''.join(lines).encode('ascii')
    if verify:
        require(manifest.read_bytes() == expected, 'SHA256SUMS does not match release files')
    else:
        manifest.write_bytes(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    matrix = commands.add_parser('matrix')
    matrix.add_argument('kind', choices=['cross', 'native', 'freebsd', 'h3'])
    stage = commands.add_parser('package')
    stage.add_argument('--target', required=True)
    stage.add_argument('--output', default='dist')
    stage.add_argument('--source')
    h3 = commands.add_parser('package-h3')
    h3.add_argument('--platform', required=True, choices=H3_PLATFORMS)
    h3.add_argument('--gateway', type=Path, required=True)
    h3.add_argument('--client', type=Path, required=True)
    h3.add_argument('--output', type=Path, default=Path('dist'))
    sums = commands.add_parser('checksums')
    sums.add_argument('directory')
    verify = commands.add_parser('verify-bundle')
    verify.add_argument('directory')
    commands.add_parser('check-version', help='read the smoke-tested binary version from stdin')
    tag = commands.add_parser('check-tag')
    tag.add_argument('tag')
    args = parser.parse_args()
    if args.command == 'matrix':
        if args.kind == 'h3':
            rows = [dict(platform=key, runner=runner, client=client)
                    for key, (runner, client) in H3_PLATFORMS.items()]
        else:
            rows = [item for item in TARGETS if item['kind'] == args.kind]
        print(json.dumps({'include': rows}, separators=(',', ':')))
    elif args.command == 'package-h3':
        package_h3(args.platform, args.output, args.gateway, args.client)
    elif args.command == 'package':
        package(args.target, args.output, args.source)
    elif args.command == 'checksums':
        checksums(args.directory)
    elif args.command == 'verify-bundle':
        checksums(args.directory, verify=True)
    elif args.command == 'check-version':
        expected = 'braidpath ' + package_version()
        require(sys.stdin.read().splitlines() == [expected], f'Expected binary version: {expected}')
        print(expected)
    else:
        require(args.tag == 'v' + package_version(), 'Release tag must match Cargo.toml version')


if __name__ == '__main__':
    main()
