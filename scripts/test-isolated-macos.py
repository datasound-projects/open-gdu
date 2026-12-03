#!/usr/bin/env python3
"""Run compiled test binaries with a disposable home and a write-restricted sandbox."""

import argparse
from contextlib import contextmanager
import errno
import json
import os
import plistlib
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import uuid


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


def detach_fixture_image(image, disk, container, volume, label):
    # APFS may keep the backing disk busy while any synthesized volume is mounted.
    # Recheck the attachment before each retry in case Disk Arbitration released it already.
    mounts = (volume.with_name(label + '-peer'), volume)
    image = image.resolve()
    for attempt in range(5):
        images = plistlib.loads(subprocess.check_output(['hdiutil', 'info', '-plist'], timeout=15))['images']
        attachment = next((entry for entry in images if entry.get('image-path')
                           and Path(entry['image-path']).resolve() == image), None)
        if attachment is None:
            if Path(disk).exists() or any(os.path.ismount(path) for path in mounts):
                raise RuntimeError(f'Cannot verify the attachment for {image.name}; {disk} or its mount still exists.')
            return
        devices = {part['dev-entry'] for part in attachment['system-entities'] if 'dev-entry' in part}
        if disk not in devices or (container and container not in devices):
            raise RuntimeError(f'Unexpected device for disposable image {image.name}.')
        for path in mounts if container else ():
            if not os.path.ismount(path):
                continue
            info = plistlib.loads(subprocess.check_output(['diskutil', 'info', '-plist', str(path)], timeout=15))
            if (info.get('MountPoint') != str(path) or '/dev/' + info['APFSContainerReference'] != container
                    or info.get('VolumeName') != (label if path == volume else path.name)):
                raise RuntimeError(f'Refusing to unmount unexpected fixture volume at {path}.')
            result = subprocess.run(['diskutil', 'unmount', info['DeviceIdentifier']], timeout=30)
            if result.returncode:
                diagnostic_targets = ['+f', '--', str(path)]
                break
        else:
            diagnostic_targets = ['--', str(image), disk]
            result = subprocess.run(['hdiutil', 'detach', disk], timeout=30)
            if result.returncode == 0:
                return
            if result.returncode != errno.EBUSY:
                result.check_returncode()
        if attempt < 4:
            time.sleep(attempt + 1)
    print(f'Could not detach fixture {image.name}: backing {disk}, container {container}.', file=sys.stderr)
    # Report only process IDs/commands for the affected mount or image and its own partition map.
    try:
        subprocess.run(['lsof', '-nP', '-Fpc', *diagnostic_targets], timeout=10)
        subprocess.run(['diskutil', 'list', disk], timeout=15)
    finally:
        result.check_returncode()


@contextmanager
def fixture_volume(root, size, mountpoint=None):
    label = 'GDU-Fixture-' + uuid.uuid4().hex[:12]
    image = root / (label + '.sparseimage')
    volume = mountpoint or Path('/Volumes') / label
    opts = ['-mountpoint', str(mountpoint)] if mountpoint else []
    subprocess.run(['hdiutil', 'create', '-quiet', '-size', size, '-type', 'SPARSE',
                    '-layout', 'GPTSPUD', '-fs', 'APFS', '-volname', label, str(image)], check=True)
    attached = plistlib.loads(subprocess.check_output(
        ['hdiutil', 'attach', '-plist', '-nobrowse', *opts, str(image)], timeout=60))['system-entities']
    disk = next(entry['dev-entry'] for entry in attached if entry.get('content-hint') == 'GUID_partition_scheme')
    container = None
    try:
        device = next(entry['dev-entry'] for entry in attached if entry.get('mount-point') == str(volume))
        info = plistlib.loads(subprocess.check_output(['diskutil', 'info', '-plist', device]))
        candidate = '/dev/' + info['APFSContainerReference']
        if (candidate not in {entry['dev-entry'] for entry in attached}
                or volume.stat().st_dev == root.stat().st_dev):
            raise RuntimeError('The disposable volume did not mount separately.')
        container = candidate
        (volume / '.open-gdu-test-volume').write_text('disposable APFS fixture\n')
        yield volume, device, container
    finally:
        detach_fixture_image(image, disk, container, volume, label)


def shared_pool_check(executable, name, env, root, volume, device, container):
    # diskutil uses /Volumes for non-administrator mounts. The labels are unique to this disk image.
    peer = volume.with_name(volume.name + '-peer')
    if peer.exists():
        raise RuntimeError('Fixture mountpoint already in use.')
    subprocess.run(['diskutil', 'apfs', 'addVolume', container, 'APFS', peer.name,
                    '-reserve', '160m', '-quota', '300m'], check=True, timeout=60)
    for path in (volume, peer):
        info = plistlib.loads(subprocess.check_output(['diskutil', 'info', '-plist', str(path)]))
        if (info.get('MountPoint') != str(path)
                or '/dev/' + info['APFSContainerReference'] != container):
            raise RuntimeError('Unexpected fixture mount identity.')
    (peer / '.open-gdu-test-volume').write_text('disposable APFS fixture\n')
    # Extend the test process's existing isolation only to the two verified fixture volumes.
    executable = list(executable)
    executable[2] += f'(allow file-write* (subpath "{volume}") (subpath "{peer}"))'
    env = env | {'OPEN_GDU_TEST_POOL': str(volume), 'OPEN_GDU_TEST_PEER': str(peer),
                 'OPEN_GDU_TEST_MOUNT_CONTROL': str(root)}
    with subprocess.Popen([*executable, '--ignored', '--exact', name, '--nocapture'], env=env) as proc:
        try:
            for marker, action in [('ready-to-detach', ['unmount', device]),
                                   ('ready-to-reattach', ['mount', device])]:
                deadline = time.monotonic() + 40
                while not (root / marker).is_file():
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f'Mount test stopped before {marker}.')
                    time.sleep(.05)
                subprocess.run(['diskutil', *action], check=True, timeout=30)
            if proc.wait(timeout=30):
                raise RuntimeError('Shared APFS pool test failed.')
        finally:
            if proc.poll() is None:
                proc.kill()


def native_volume_checks(command, rust, env, root):
    pool_test = 'app::live_capacity_tests::shared_pool_activity_and_actual_remount'
    required = {
        pool_test,
        'app::live_capacity_tests::live_capacity_follows_the_volume_through_removal_and_wake',
        'operations::local::tests::checked_basket_can_remove_a_large_scanned_folder',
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
    with fixture_volume(root, '256m', volume):
        # Match the per-user Trash directory on a mounted writable volume.
        trash = volume / '.Trashes' / str(os.getuid())
        trash.mkdir(mode=0o700, parents=True, exist_ok=True)
        pool_executable = tests.pop(pool_test)
        for name, executable in sorted(tests.items()):
            subprocess.run([*executable, '--ignored', '--exact', name, '--nocapture'],
                           env=env | {'OPEN_GDU_TRASH_TEST_VOLUME': str(volume),
                                      'OPEN_GDU_TEST_CAPACITY_ROOT': str(volume)}, check=True, timeout=180)
    # Small APFS containers have only one volume slot. Sparse backing allocates the written blocks.
    with fixture_volume(root, '6g') as (pool, device, container):
        shared_pool_check(pool_executable, pool_test, env, root, pool, device, container)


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
