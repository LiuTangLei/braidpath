"""Release-boundary checks that run on Unix and Windows."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

import release


def binary_header(asset):
    """Minimal format fixtures, not executable smoke-test replacements."""
    arch = asset.removesuffix('.exe').rsplit('-', 1)[1]
    data = bytearray(128)
    if '-linux-' in asset or '-freebsd-' in asset:
        data[:6] = b'\x7fELF' + bytes([1 if arch in ('386', 'armv6', 'armv7') else 2, 1])
        struct.pack_into('<H', data, 18, {'amd64': 62, '386': 3, 'arm64': 183, 'armv6': 40, 'armv7': 40}[arch])
    elif '-darwin-' in asset:
        data[:4] = b'\xcf\xfa\xed\xfe'
        struct.pack_into('<I', data, 4, {'amd64': 0x1000007, 'arm64': 0x100000C}[arch])
    else:
        data[:2] = b'MZ'
        struct.pack_into('<I', data, 0x3C, 64)
        data[64:68] = b'PE\0\0'
        struct.pack_into('<H', data, 68, {'amd64': 0x8664, '386': 0x14C, 'arm64': 0xAA64}[arch])
    if asset in {item['asset'] for item in release.TARGETS}:
        data.extend(b'BraidPath build ' + release.release_revision().strip())
        data.extend(b'WebTransport leaf validity must not exceed 14 days')
    return data


class ReleaseBoundaryTests(unittest.TestCase):
    def test_freebsd_arm64_is_not_an_official_release_target(self):
        freebsd = [t['target'] for t in release.TARGETS if t['kind'] == 'freebsd']
        self.assertEqual(freebsd, ['x86_64-unknown-freebsd'])

    def test_optimized_python_rejects_wrong_machine_before_packaging(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            binary = directory / 'input'
            binary.write_bytes(binary_header('braidpath-linux-amd64'))
            output = directory / 'dist'
            result = subprocess.run([
                sys.executable, '-O', str(release.ROOT / 'scripts/release.py'),
                'package', '--target', 'aarch64-unknown-linux-musl',
                '--source', str(binary), '--output', str(output),
            ], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('wrong machine', result.stderr)
            self.assertFalse(output.exists())

    def test_ordinary_and_stale_clients_are_rejected_even_with_the_expected_architecture(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / 'client'
            for suffix in (b'', b'BraidPath build ' + b'0' * 40):
                binary.write_bytes(binary_header('fixture-linux-amd64') + suffix)
                with self.assertRaisesRegex(ValueError, 'missing Chrome client or wrong revision'):
                    release.validate_binary(binary, 'braidpath-linux-amd64')

    def test_optimized_python_rejects_wrong_release_tag(self):
        result = subprocess.run([
            sys.executable, '-O', str(release.ROOT / 'scripts/release.py'),
            'check-tag', 'v0.0.0-wrong-release',
        ], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Release tag must match', result.stderr)

    def test_smoke_output_must_match_exact_package_version(self):
        expected = 'braidpath ' + release.package_version()
        for line, valid in [(expected + '\n', True), (expected + '\r\n', True),
                            ('braidpath 0.0.0', False), (expected + '-rc', False),
                            ('', False), (expected + '\n' + expected, False)]:
            with self.subTest(line=line):
                result = subprocess.run(
                    [sys.executable, '-O', str(release.ROOT / 'scripts/release.py'), 'check-version'],
                    input=line.encode('ascii'), capture_output=True,
                )
                self.assertEqual(result.returncode == 0, valid, result.stderr)

    def stage_h3(self, directory):
        binary = directory / 'program'
        files = {name: name.encode() for name in ['LICENSE', 'NOTICE', 'README.md']}
        files['revision'] = release.release_revision()
        caddy = {'Caddyfile': b'site', **{'licenses/' + k: k.encode() for k in release.GO_LICENSES}}
        for platform in release.H3_PLATFORMS:
            binary.write_bytes(binary_header('fixture-' + platform))
            release.write_archive(directory, platform, binary, {**files, **caddy})
        binary.unlink()
        (directory / 'LICENSES.txt').write_bytes((release.ROOT / 'chromium/NOTICE').read_bytes())

    def test_same_version_archive_from_another_commit_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            binary = directory / 'program'
            binary.write_bytes(binary_header('fixture-linux-arm64'))
            files = {k: k.encode() for k in ['LICENSE', 'NOTICE', 'README.md', 'Caddyfile']}
            files.update({'licenses/' + k: k.encode() for k in release.GO_LICENSES})
            files['revision'] = b'0' * 40 + b'\n'
            release.write_archive(directory, 'linux-arm64', binary, files)
            with self.assertRaisesRegex(ValueError, 'wrong release revision'):
                release.validate_archive(directory, 'linux-arm64')

    def test_archived_gateway_must_match_platform_and_include_licenses(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            self.stage_h3(directory)
            path = directory / release.archive_name('linux-arm64')
            self.assertTrue(path.is_file())
            binary = directory / 'program'
            binary.write_bytes(binary_header('fixture-linux-amd64'))
            with self.assertRaisesRegex(ValueError, 'wrong machine'):
                release.write_archive(directory, 'linux-arm64', binary, {})
            binary.write_bytes(binary_header('fixture-linux-arm64'))
            release.write_archive(directory, 'linux-arm64', binary, {})
            with self.assertRaisesRegex(ValueError, 'unexpected archive contents'):
                release.validate_archive(directory, 'linux-arm64')

    def test_complete_manifest_matches_all_platform_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            names = [item['asset'] for item in release.TARGETS]
            for name in names:
                (directory / name).write_bytes(binary_header(name))
            for name in ['install.sh', 'install.ps1', 'LICENSE', 'NOTICE']:
                names.append(name)
                (directory / name).write_bytes(name.encode('ascii'))
            with self.assertRaises(FileNotFoundError):
                release.checksums(directory)
            self.stage_h3(directory)
            names.append('LICENSES.txt')
            names.extend(release.archive_name(platform) for platform in release.H3_PLATFORMS)
            release.checksums(directory)
            manifest = directory / 'SHA256SUMS'
            original = manifest.read_bytes()
            release.checksums(directory, verify=True)
            lines = manifest.read_text().splitlines()
            self.assertEqual(lines, [
                hashlib.sha256((directory / name).read_bytes()).hexdigest() + '  ' + name
                for name in sorted(names)
            ])
            (directory / 'unused-old-asset').write_bytes(b'old')
            with self.assertRaisesRegex(ValueError, 'Unexpected release files'):
                release.checksums(directory)
            self.assertEqual(manifest.read_bytes(), original)
            (directory / 'unused-old-asset').unlink()
            (directory / 'leftovers').mkdir()
            with self.assertRaisesRegex(ValueError, 'Not a regular release file'):
                release.checksums(directory, verify=True)
            (directory / 'leftovers').rmdir()
            (directory / 'NOTICE').write_text('corrupted')
            with self.assertRaisesRegex(ValueError, 'does not match'):
                release.checksums(directory, verify=True)
            self.assertEqual(manifest.read_bytes(), original)


if __name__ == '__main__':
    unittest.main()
