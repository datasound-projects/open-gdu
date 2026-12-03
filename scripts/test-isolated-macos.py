#!/usr/bin/env python3
"""Run compiled test binaries with a disposable home and a write-restricted sandbox."""

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile


def docker_fixture(sandbox, policy, executable, env):
    test = 'workspace::docker::tests::docker_socket_request_and_stalled_cancellation'
    # Cargo uses the same filename prefix for the library and application harnesses.
    listed = subprocess.check_output([str(sandbox), '-p', policy, executable, '--list', '--exact', test],
                                     env=env, text=True, timeout=10)
    if f'{test}: test' not in listed.splitlines():
        return
    with tempfile.TemporaryDirectory(prefix='open-gdu-socket-', dir='/private/tmp') as scratch, \
         socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        path = Path(scratch) / 'fixture.sock'
        listener.bind(str(path))
        listener.listen()
        listener.settimeout(8)
        socket_policy = policy + f'(allow network-outbound (remote unix-socket (path-literal "{path}")))'
        with subprocess.Popen([str(sandbox), '-p', socket_policy, executable, '--ignored', '--exact', test],
                              env=env | {'OPEN_GDU_TEST_DOCKER_SOCKET': str(path)}) as test_process:
            try:
                for respond in (True, False):
                    stream, _ = listener.accept()
                    with stream:
                        stream.settimeout(8)
                        with stream.makefile('rb') as reader:
                            request = reader.readline(1024)
                            if request != b'GET /v1.44/system/df HTTP/1.1\r\n':
                                raise RuntimeError('Docker inspection used an unexpected endpoint or method.')
                            while reader.readline(1024) not in (b'\r\n', b''):
                                pass
                        if respond:
                            payload = b'{"LayersSize":256,"Images":[{"Id":"sample","Size":256}]}'
                            stream.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: '
                                           + str(len(payload)).encode() + b'\r\nConnection: close\r\n\r\n' + payload)
                        elif stream.recv(1):
                            raise RuntimeError('Expected the stalled Docker request to close on cancellation.')
                if test_process.wait(timeout=8):
                    raise RuntimeError('Docker socket verification failed.')
            except Exception:
                if test_process.poll() is None:
                    test_process.kill()
                raise


def native_volume_checks(command, rust, env, root):
    required = {
        'growth::tests::live_capacity_matches_native_blocks_after_a_write',
        'operations::local::tests::native_trash_moves_a_reviewed_disposable_folder',
        'app::navigation_tests::mixed_basket_trashes_reviewed_paths_across_folders_and_keeps_retained_copy',
    }
    tests = {}
    for path in rust:
        if path.name.startswith('open_gdu-'):
            executable = [*command, str(path.resolve(strict=True))]
            listing = subprocess.check_output([*executable, '--list', '--ignored'], env=env, text=True)
            for name in required:
                if f'{name}: test' in listing.splitlines():
                    tests[name] = executable
    if required != tests.keys():
        raise RuntimeError(f'Missing native regression tests: {sorted(required - tests.keys())}')

    volume = root / 'native-trash-volume'
    volume.mkdir()
    image = root / 'fixture.dmg'
    subprocess.run(['hdiutil', 'create', '-quiet', '-size', '256m', '-fs', 'APFS',
                    '-volname', 'Open-GDU fixture', str(image)], check=True)
    subprocess.run(['hdiutil', 'attach', '-quiet', '-nobrowse', '-mountpoint', str(volume),
                    str(image)], check=True)
    try:
        if volume.stat().st_dev == root.stat().st_dev:
            raise RuntimeError('The disposable volume did not mount.')
        (volume / '.open-gdu-test-volume').write_text('disposable APFS fixture\n')
        # Match the per-user Trash directory on a mounted writable volume.
        trash = volume / '.Trashes' / str(os.getuid())
        trash.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name, executable in sorted(tests.items()):
            subprocess.run([*executable, '--ignored', '--exact', name, '--nocapture'],
                           env=env | {'OPEN_GDU_TRASH_TEST_VOLUME': str(volume)}, check=True, timeout=120)
    finally:
        subprocess.run(['hdiutil', 'detach', '-quiet', str(volume)], check=True)


def run_tests(args):
    sandbox = Path('/usr/bin/sandbox-exec')
    if not sandbox.is_file() or Path('/etc/gdu.yaml').exists():
        raise SystemExit('Requires macOS Seatbelt and a host without a system GDU configuration.')
    rust = list(args.rust)
    if args.cargo_artifacts:
        with args.cargo_artifacts.open() as log:
            for line in log:
                artifact = json.loads(line)
                if artifact.get('profile', {}).get('test') and artifact.get('executable'):
                    rust.append(Path(artifact['executable']))
        if not rust:
            raise SystemExit('Cargo did not produce any test executables.')
    with tempfile.TemporaryDirectory(prefix='open-gdu-tests-') as sandbox_root, \
         tempfile.TemporaryDirectory(prefix='open-gdu-boundary-') as boundary:
        root = Path(sandbox_root).resolve()
        for sub in ('home', 'home/.Trash', 'tmp', 'app-data', 'config'):
            (root / sub).mkdir()
        # The regression suites exercise an established installation. First-run
        # and migration tests each create a separate, empty profile.
        (root / 'app-data' / 'setup.json').write_text('true')
        sentinel = Path(boundary).resolve() / 'synthetic-sentinel'
        sentinel.write_text('outside the sandbox\n')
        (root / 'outside-link').symlink_to(sentinel)
        policy = ('(version 1)(allow default)(deny network*)(deny file-write*)'
                  f'(allow file-write* (subpath "{root}") (literal "/dev/null"))')
        env = {
            'PATH': '/usr/bin:/bin', 'HOME': str(root / 'home'), 'TMPDIR': str(root / 'tmp'),
            'XDG_CONFIG_HOME': str(root / 'config'), 'XDG_DATA_HOME': str(root / 'app-data'),
            'OPEN_GDU_DATA': str(root / 'app-data'),
            'OPEN_GDU_ENGINE': str(args.engine.resolve(strict=True)),
            'OPEN_GDU_CLASSIFIER': str(args.classifier.resolve(strict=True)),
        }
        command = [str(sandbox), '-p', policy]
        subprocess.run([*command, '/usr/bin/touch', str(root / 'write-check')], env=env, check=True)
        for path in (sentinel, root / 'outside-link'):
            blocked = subprocess.run(
                [*command, '/bin/sh', '-c', 'printf changed > "$1"', 'check', str(path)],
                env=env, capture_output=True,
            )
            if blocked.returncode == 0 or sentinel.read_text() != 'outside the sandbox\n':
                raise SystemExit('Sandbox boundary validation failed.')
        print('Sandbox write boundary and symlink escape checks passed.', flush=True)
        for path in dict.fromkeys(rust):
            executable = [*command, str(path.resolve(strict=True))]
            subprocess.run([*executable, '--test-threads=1'],
                           env=env, check=True, timeout=180)
            if path.name.startswith('open_gdu-'):
                docker_fixture(sandbox, policy, executable[-1], env)
            if path.name.startswith('security_workflow-'):
                # Only the harness binds a disposable loopback socket. The tested app
                # processes remain unable to make network requests.
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                    listener.bind(('127.0.0.1', 0))
                    listener.listen(1)
                    socket_env = env | {
                        'OPEN_GDU_TEST_SOCKET_PID': str(os.getpid()),
                        'OPEN_GDU_TEST_SOCKET_PORT': str(listener.getsockname()[1]),
                    }
                    subprocess.run([*executable, '--ignored', '--exact',
                                    'native_loopback_listener_is_observed', '--nocapture'],
                                   env=socket_env, check=True, timeout=180)
            if args.large_fixture and path.name.startswith(('assistant_query-', 'file_inspection-')):
                stress_env = env | {
                    'OPEN_GDU_QUERY_FIXTURE': str(args.large_fixture.resolve(strict=True)),
                }
                subprocess.run([*executable, '--ignored', '--nocapture'],
                               env=stress_env, check=True, timeout=180)
            if args.storage_checks and path.name.startswith('intelligence_workflow-'):
                subprocess.run([*executable, '--ignored', '--exact',
                                'native_events_invalidate_the_watched_scope', '--nocapture'],
                               env=env, check=True, timeout=30)
                if args.large_fixture:
                    stress_env = env | {
                        'OPEN_GDU_QUERY_FIXTURE': str(args.large_fixture.resolve(strict=True)),
                    }
                    subprocess.run([*executable, '--ignored', '--exact',
                                    'measures_large_workspace_and_snapshot_comparison', '--nocapture'],
                                   env=stress_env, check=True, timeout=180)
        if args.go:
            subprocess.run([*command, str(args.go.resolve(strict=True)), '-test.v'],
                           env=env, check=True, timeout=180)
        if args.native_volume_checks:
            native_volume_checks(command, rust, env, root)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', type=Path, default=Path('tools/gdu'))
    parser.add_argument('--classifier', type=Path, default=Path('tools/gdu-classify'))
    parser.add_argument('--rust', type=Path, nargs='*', default=[])
    parser.add_argument('--cargo-artifacts', type=Path)
    parser.add_argument('--go', type=Path)
    parser.add_argument('--large-fixture', type=Path, help='disposable, synthetic GDU fixture')
    parser.add_argument('--storage-checks', action='store_true', help='run opt-in native storage checks')
    parser.add_argument('--native-volume-checks', action='store_true',
                        help='check live capacity and reviewed Trash operations on a disposable disk image')
    run_tests(parser.parse_args())
