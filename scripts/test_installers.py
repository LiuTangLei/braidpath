"""Isolated installer contracts. No root writes, downloads, or host services."""
import hashlib
import io
import json
import os
import re
import shlex
import sys
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import unittest

import release

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'install.sh'


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='braidpath-installer-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.prefix = self.root / "prefix with 'quote"
        self.mock = self.root / 'commands'
        self.mock.mkdir()
        self.env = dict(os.environ, PATH=str(self.mock) + os.pathsep + os.environ['PATH'], TEST_OS='Linux', TEST_ARCH='x86_64', TEST_BITS='64', TEST_PAYLOAD=str(self.root))
        self.command('uname', 'case "$1" in -s) echo "$TEST_OS";; -m) echo "$TEST_ARCH";; esac')
        self.command('getconf', 'echo "$TEST_BITS"')
        self.command('sysctl', 'echo 0')
        self.binary = self.root / 'fixture'
        self.binary.write_text('#!/bin/sh\nif [ "$1" = --version ]; then echo "braidpath 1.1.3"; elif [ "$1" = --help ]; then echo "BraidPath build fixture"; else printf "%s\\n" "$@"; fi\n')
        self.binary.chmod(0o755)

    def command(self, name, body):
        path = self.mock / name
        path.write_text('#!/bin/sh\nset -eu\n' + body + '\n')
        path.chmod(0o755)

    def run_install(self, *args, success=True, prefix=True):
        result = subprocess.run(['sh', str(SCRIPT), *(['--prefix', str(self.prefix)] if prefix else []), *map(str, args)], env=self.env, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def download_fixture(self):
        asset = 'braidpath-linux-amd64'
        (self.root / asset).write_bytes(self.binary.read_bytes())
        digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        (self.root / 'SHA256SUMS').write_text(f'{digest}  {asset}\n')
        (self.root / 'latest').write_text('{"tag_name":"v1.1.3"}')
        self.command('curl', '''url=; output=
while [ "$#" -gt 0 ]; do
 case "$1" in https://*) url=$1; shift;; -o) output=$2; shift 2;; *) shift;; esac
done
[ -n "$url" ] && [ -n "$output" ]
cp "$TEST_PAYLOAD/${url##*/}" "$output"''')

    def archive_fixture(self, version='1.1.4', revision='a' * 40):
        name = f'braidpath-caddy-{version}-linux-amd64'
        path = self.root / (name + '.tar.gz')
        files = {'revision': revision + '\n'}
        files['Caddyfile'] = 'local site\n'
        files['caddy'] = """#!/bin/sh
case "$1" in
  list-modules) echo http.handlers.braidpath; echo http.handlers.forward_proxy;;
  build-info) echo vcs.revision=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;;
  *) exit 1;;
esac
"""
        with tarfile.open(path, 'w:gz') as tar:
            for filename, value in files.items():
                entry = tarfile.TarInfo(f'{name}/{filename}')
                entry.size = len(value)
                tar.addfile(entry, io.BytesIO(value.encode()))
        with (self.root / 'SHA256SUMS').open('a') as sums:
            sums.write(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n')
        return path

    def test_components_use_published_platforms_and_reject_unsupported_before_writes(self):
        for platform in release.H3_PLATFORMS:
            system, arch = platform.split('-')
            self.env.update(TEST_OS=system.title(), TEST_ARCH=arch)
            result = self.run_install('--print-target', '--component', 'caddy',
                                      '--version', 'v' + release.package_version())
            self.assertEqual(result.stdout.strip(), release.archive_name(platform))
        self.env.update(TEST_OS='Darwin', TEST_ARCH='x86_64')
        self.run_install('--component', 'caddy', success=False)
        self.env.update(TEST_OS='Linux', TEST_ARCH='arm64')
        self.run_install('--component', 'caddy', '--service', 'systemd', success=False)
        self.run_install('--component', 'chromium', success=False)
        self.assertFalse(self.prefix.exists())

    def test_components_coexist_and_upgrade_without_touching_other_programs_or_secrets(self):
        self.download_fixture()
        self.run_install()
        original = self.prefix / 'bin/caddy'
        original.write_text('existing Caddy')
        gateway = self.prefix / 'bin/braidpath-caddy'
        client = self.prefix / 'bin/braidpath'
        config = self.prefix / 'etc/braidpath-caddy/Caddyfile'
        token = config.parent / 'local/token'
        self.archive_fixture('1.1.3')
        self.run_install('--component', 'caddy')
        self.assertIn('braidpath-caddy 1.1.3', self.run_install('--component', 'caddy', '--check').stdout)
        self.assertEqual(config.read_text(), 'local site\n')
        self.assertEqual(token.stat().st_mode & 0o777, 0o600)
        self.assertRegex(token.read_text().strip(), '^[a-f0-9]{64}$')
        saved = token.read_bytes()
        config.write_text('my site')
        archive = self.archive_fixture()
        self.run_install('--component', 'caddy', '--local', archive, '--sha256',
                         hashlib.sha256(archive.read_bytes()).hexdigest())
        self.assertIn('1.1.4', self.run_install('--component', 'caddy', '--check').stdout)
        self.assertEqual(client.read_bytes(), self.binary.read_bytes())
        self.run_install('--remove', '--component', 'caddy')
        self.assertFalse(gateway.exists())
        self.assertTrue(client.exists())
        self.assertEqual(config.read_text(), 'my site')
        self.assertEqual(token.read_bytes(), saved)
        self.assertEqual(original.read_text(), 'existing Caddy')
        self.assertTrue((self.prefix / 'libexec/braidpath-run').exists())
        self.assertTrue((self.prefix / 'bin/braidpath').exists())

    def test_failed_archive_update_preserves_installation(self):
        archive = self.archive_fixture()
        self.run_install('--component', 'caddy', '--local', archive)
        gateway = self.prefix / 'bin/braidpath-caddy'
        receipt = self.prefix / 'lib/braidpath-caddy/installed'
        saved = (gateway.read_bytes(), receipt.read_bytes())
        wrong = self.archive_fixture('1.1.5', 'b' * 40)
        for args in [('--local', wrong), ('--local', archive, '--sha256', '0' * 64)]:
            self.run_install('--component', 'caddy', *args, success=False)
            self.assertEqual((gateway.read_bytes(), receipt.read_bytes()), saved)
        self.assertFalse(list(gateway.parent.glob('.braidpath-caddy.*')))

    def test_all_unix_release_targets_and_32_bit_userspace(self):
        cases = [('Linux','x86_64','64','linux-amd64'), ('Linux','x86_64','32','linux-386'), ('Linux','i686','32','linux-386'), ('Linux','aarch64','64','linux-arm64'), ('Linux','aarch64','32','linux-armv7'), ('Linux','armv7l','32','linux-armv7'), ('Linux','armv6l','32','linux-armv6'), ('Darwin','x86_64','64','darwin-amd64'), ('Darwin','arm64','64','darwin-arm64'), ('FreeBSD','amd64','64','freebsd-amd64')]
        assets = {t['asset'] for t in release.TARGETS}
        for system, arch, bits, suffix in cases:
            with self.subTest(system=system,arch=arch,bits=bits):
                self.env.update(TEST_OS=system,TEST_ARCH=arch,TEST_BITS=bits)
                result = self.run_install('--print-target')
                self.assertEqual(result.stdout.strip(), 'braidpath-' + suffix)
                self.assertIn(result.stdout.strip(), assets)

    def test_freebsd_arm64_requires_source_build_without_writes(self):
        for architecture in ['aarch64', 'arm64']:
            with self.subTest(architecture=architecture):
                self.env.update(TEST_OS='FreeBSD', TEST_ARCH=architecture)
                result = self.run_install('--print-target', success=False)
                self.assertIn('No supported release asset', result.stderr)
                self.assertFalse(self.prefix.exists())

    def test_rosetta_uses_native_arm64(self):
        self.env.update(TEST_OS='Darwin', TEST_ARCH='x86_64')
        self.command('sysctl', 'echo 1')
        self.assertEqual(self.run_install('--print-target').stdout.strip(), 'braidpath-darwin-arm64')

    def test_new_installs_are_manual_and_upgrades_remember_the_manager(self):
        home = self.root / 'home'
        self.env.update(TEST_OS='Darwin', TEST_ARCH='arm64', HOME=str(home))
        self.command('id', 'echo 501')
        self.command('launchctl', 'exit 1')
        self.run_install('--local', self.binary, prefix=False)
        unit = home / 'Library/LaunchAgents/org.braidpath.plist'
        self.assertFalse(unit.exists())
        self.run_install('--remove', prefix=False)
        self.run_install('--local', self.binary, '--service', 'auto', prefix=False)
        self.assertTrue(unit.exists())
        self.binary.write_text(self.binary.read_text().replace('1.1.3', '1.1.4'))
        self.run_install('--local', self.binary, prefix=False)
        self.assertIn('launchd\nbraidpath 1.1.4', (home / '.local/lib/braidpath/installed').read_text())
        self.run_install('--remove', prefix=False)
        self.assertFalse(unit.exists())
        self.assertTrue((home / '.config/braidpath/args').exists())

    def test_unknown_platform_and_architecture_are_rejected(self):
        for system, arch in [('Linux','mips'), ('Linux','s390x'), ('NetBSD','x86_64')]:
            self.env.update(TEST_OS=system,TEST_ARCH=arch)
            self.run_install('--print-target',success=False)

    def test_install_upgrade_uninstall_preserves_config_and_keys(self):
        digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.run_install('--local',self.binary,'--sha256',digest)
        config = self.prefix / 'etc/braidpath/args'
        self.assertIn('--listen\n127.0.0.1:4433\n--advertise\n127.0.0.1:4433\n', config.read_text())
        self.assertIn('--relay-ports\n44400-44463\n--proxy\n', config.read_text())
        state = self.prefix / 'var/lib/braidpath/node'
        state.mkdir()
        key = state / 'server-key.json'
        key.write_text('keep this secret')
        config.write_text('get\n--entrance\n127.0.0.1:9001\n')
        self.binary.write_text(self.binary.read_text().replace('1.1.3', '1.1.4'))
        update = self.run_install('--local', self.binary)
        self.assertIn('self-test', update.stdout)
        self.assertIn('braidpath 1.1.4', (self.prefix / 'lib/braidpath/installed').read_text())
        self.assertEqual(config.read_text(),'get\n--entrance\n127.0.0.1:9001\n')
        self.run_install('--remove')
        self.assertFalse((self.prefix/'bin/braidpath').exists())
        self.assertEqual(key.read_text(),'keep this secret')
        self.assertTrue(config.exists())

    def test_local_trial_prints_a_copyable_command_for_supported_manual_installs(self):
        for version in ('1.1.3', '1.1.3-rc.1', '1.1.10'):
            with self.subTest(version=version):
                fixture = self.binary.read_text()
                self.binary.write_text(re.sub(r'braidpath 1\.1\.[\w.-]+', f'braidpath {version}', fixture))
                output = self.run_install('--local', self.binary).stdout
                hints = [line for line in output.splitlines() if 'local-proxy' in line]
                command, = hints
                self.assertEqual(shlex.split(command.split(': ', 1)[1]),
                                 [str(self.prefix / 'bin/braidpath'), 'local-proxy', '--port', '0'])

    def test_old_client_cannot_replace_managed_install(self):
        self.run_install('--local', self.binary)
        client = self.prefix / 'bin/braidpath'
        saved = client.read_bytes()
        self.binary.write_text(self.binary.read_text().replace('BraidPath build fixture', 'USAGE'))
        result = self.run_install('--local', self.binary, success=False)
        self.assertIn('1.1.3 or newer', result.stderr)
        self.assertEqual(client.read_bytes(), saved)

    def test_runner_does_not_evaluate_configuration(self):
        self.run_install('--local',self.binary)
        config = self.prefix / 'etc/braidpath/args'
        marker = self.root / 'must-not-exist'
        values = ['echo','with spaces',f'$(touch {marker})',f'`touch {marker}`','single \' and " double']
        config.write_bytes(('# comment\r\n\r\n'+'\r\n'.join(values)).encode())
        result = subprocess.check_output([str(self.prefix/'libexec/braidpath-run'),str(config)],text=True)
        self.assertEqual(result.splitlines(),values)
        self.assertFalse(marker.exists())

    def test_previous_series_requires_a_separate_prefix(self):
        self.run_install('--local', self.binary)
        receipt = self.prefix/'lib/braidpath/installed'
        binary = self.prefix/'bin/braidpath'
        for version in ('0.7.7', '1.0.1'):
            with self.subTest(version=version):
                old = f'BraidPath installer v1\nnone\nbraidpath {version}\n'
                receipt.write_text(old)
                binary.write_bytes(b'previous installation')
                result = self.run_install('--local', self.binary, success=False)
                self.assertIn('separate --prefix', result.stderr)
                self.assertEqual(binary.read_bytes(), b'previous installation')
                self.assertEqual(receipt.read_text(), old)
                self.assertFalse((receipt.parent/'install.lock').exists())

    def test_reject_wrong_series_before_installing(self):
        result = self.run_install('--version', 'v1.0.1', success=False)
        self.assertIn('1.1.x release', result.stderr)
        self.binary.write_text(self.binary.read_text().replace('1.1.3', '1.0.1'))
        result = self.run_install('--local', self.binary, success=False)
        self.assertIn('1.1.x executable', result.stderr)
        self.assertFalse((self.prefix/'bin/braidpath').exists())

    def test_self_test_runs_before_replacement_and_preserves_the_installation(self):
        self.run_install('--local', self.binary)
        files = [self.prefix / p for p in (
            'bin/braidpath', 'etc/braidpath/args', 'libexec/braidpath-run', 'lib/braidpath/installed',
        )]
        before = [p.read_bytes() for p in files]
        self.binary.write_text(
            '#!/bin/sh\ncase "$1" in\n'
            '  --version) echo "braidpath 1.1.3";;\n'
            '  --help) echo "BraidPath build fixture";;\n'
            '  self-test) echo "fixture self-test"; exit 42;;\n'
            '  *) exit 1;;\nesac\n'
        )
        result = self.run_install('--local', self.binary, '--self-test', success=False)
        self.assertIn('fixture self-test', result.stdout)
        self.assertNotIn('Installed braidpath', result.stdout)
        self.assertEqual([p.read_bytes() for p in files], before)
        self.assertEqual(list((self.prefix / 'bin').iterdir()), [files[0]])
        self.binary.write_text(self.binary.read_text().replace('exit 42', 'exit 0'))
        result = self.run_install('--self-test', '--local', self.binary)
        self.assertLess(result.stdout.index('fixture self-test'), result.stdout.index('Installed braidpath'))
        self.assertNotIn('Local test:', result.stdout)
        self.assertEqual(files[0].read_bytes(), self.binary.read_bytes())
        self.assertEqual(files[1].read_bytes(), before[1])

    def test_self_test_is_only_an_install_option_for_clients(self):
        for option in (['--remove'], ['--check'], ['--print-target'], ['--component', 'caddy']):
            self.run_install('--self-test', *option, '--dry-run', success=False)
        self.assertFalse(self.prefix.exists())

    def test_checksum_failure_preserves_installed_binary(self):
        self.run_install('--local',self.binary)
        before=(self.prefix/'bin/braidpath').read_bytes()
        self.run_install('--local',self.binary,'--sha256','0'*64,success=False)
        self.assertEqual((self.prefix/'bin/braidpath').read_bytes(),before)
        self.assertFalse((self.prefix/'lib/braidpath/install.lock').exists())

    def test_verified_download_and_update_check(self):
        self.download_fixture()
        self.run_install()
        result=self.run_install('--check')
        self.assertIn('Installed: braidpath 1.1.3',result.stdout)
        self.assertIn('Latest: v1.1.3',result.stdout)

    def test_duplicate_missing_and_corrupt_downloads_fail_closed(self):
        self.download_fixture()
        manifest=self.root/'SHA256SUMS'
        original=manifest.read_text()
        for invalid in [original+original,'','0'*64+'  braidpath-linux-amd64\n']:
            manifest.write_text(invalid)
            self.run_install(success=False)
            self.assertFalse((self.prefix/'bin/braidpath').exists())

    def test_wrong_version_and_unmanaged_binary_are_not_replaced(self):
        self.download_fixture()
        self.run_install('--version','v1.1.9',success=False)
        self.prefix.joinpath('bin').mkdir(parents=True)
        destination=self.prefix/'bin/braidpath'
        destination.write_text('user file')
        self.run_install('--local',self.binary,success=False)
        self.assertEqual(destination.read_text(),'user file')

    def test_dry_run_and_bad_arguments_do_not_write(self):
        self.run_install('--dry-run')
        self.assertFalse(self.prefix.exists())
        for args in [('--version',),('--version','../../escape'),('--version','v1;echo'),('--remove','--local',self.binary),('--check','--remove'),('--service','bad'),('--sha256','0'*64)]:
            self.run_install(*args,success=False)
        self.assertFalse(self.prefix.exists())

    def test_unrecognized_receipt_does_not_adopt_an_existing_program(self):
        metadata = self.prefix/'lib/braidpath'
        metadata.mkdir(parents=True)
        (metadata/'installed').write_text('not an installer receipt\nnone\n')
        self.prefix.joinpath('bin').mkdir()
        destination = self.prefix/'bin/braidpath'
        destination.write_text('user program')
        self.run_install('--local', self.binary, success=False)
        self.assertEqual(destination.read_text(), 'user program')

    def test_concurrent_installer_is_rejected(self):
        lock=self.prefix/'lib/braidpath/install.lock'
        lock.mkdir(parents=True)
        self.run_install('--local',self.binary,success=False)
        self.assertTrue(lock.is_dir())
        self.assertFalse((self.prefix/'bin/braidpath').exists())


class ReleaseTests(unittest.TestCase):
    def test_asset_and_target_names_are_unique(self):
        self.assertEqual(len(release.TARGETS),11)
        for field in ['asset','target']:
            self.assertEqual(len({t[field] for t in release.TARGETS}),len(release.TARGETS))

    def test_release_cli_dispatches_package_and_tag_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'binary'
            data = bytearray(64)
            data[:6] = b'\x7fELF\x02\x01'
            struct.pack_into('<H', data, 18, 183)
            data.extend(b'BraidPath build ' + release.release_revision().strip())
            data.extend(b'WebTransport leaf validity must not exceed 14 days')
            binary.write_bytes(data)
            subprocess.run([sys.executable, str(ROOT/'scripts/release.py'), 'package', '--target', 'aarch64-unknown-linux-musl', '--source', str(binary), '--output', str(root/'dist')], check=True)
            self.assertEqual((root/'dist/braidpath-linux-arm64').read_bytes(), data)
            version = re.search(r'^version = "([^"]+)"$', (ROOT/'Cargo.toml').read_text(), re.MULTILINE).group(1)
            subprocess.run([sys.executable, str(ROOT/'scripts/release.py'), 'check-tag', 'v'+version], check=True)

    def test_wrong_binary_machine_and_missing_assets_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'binary'
            data=bytearray(64)
            data[:6]=b'\x7fELF\x02\x01'
            struct.pack_into('<H',data,18,183)
            path.write_bytes(data)
            release.validate_header(data,'braidpath-linux-arm64')
            with self.assertRaises(ValueError): release.validate_binary(path,'braidpath-linux-amd64')
            with self.assertRaises(FileNotFoundError): release.checksums(directory)


if __name__ == '__main__':
    unittest.main()
