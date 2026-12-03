#!/usr/bin/env python3
"""Repeat scans of a synthetic fixture, reporting macOS time and GDU parity."""

import argparse
import csv
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def fixture(root, count):
    if root.is_dir():
        return
    building = root.with_suffix('.building')
    building.mkdir()
    for start in range(0, count, 1000):
        if start % 16000 == 0 and shutil.disk_usage(building).free < 512 << 20:
            raise SystemExit('Fixture generation stopped at the workspace disk-space reserve.')
        folder = building / f'batch-{start // 1000:04}'
        folder.mkdir()
        for index in range(start, min(start + 1000, count)):
            with (folder / f'item-{index:08}.txt').open('xb') as file:
                if index % 64 == 0:
                    file.write(b'\0' * 512)
    building.rename(root)


def measured(command):
    run = subprocess.run(['/usr/bin/time', '-l', *command], text=True, capture_output=True)
    if run.returncode:
        raise RuntimeError(run.stderr)
    timing = re.search(r'([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys', run.stderr)
    rss = re.search(r'(\d+)\s+maximum resident set size', run.stderr)
    return run.stdout, dict(zip(('wall_s', 'user_s', 'sys_s'), map(float, timing.groups()))) | {'rss_bytes': int(rss[1])}


def check(workspace, binary, engine, count, repeat, baseline=None, fixtures=None):
    if count < 1 or repeat < 1:
        raise ValueError('The fixture size and repetition count must be positive.')
    root = (fixtures or workspace) / f'fixture-{count}'
    if fixtures:
        if not root.is_dir():
            raise ValueError(f'Synthetic fixture is missing: {root}')
    else:
        fixture(root, count)
    with tempfile.TemporaryDirectory(dir=workspace) as temp:
        paths = Path(temp)
        export = paths / 'gdu.json'
        command = [str(engine), '--non-interactive', '--no-progress', '--no-color', '--no-cross',
                   '--output-attrs=name,asize,dsize,shsize,items,mtime,notreg,ino',
                   '--config-file', str(paths / 'none.yaml'), '--log-file', str(paths / 'gdu.log'),
                   '--output-file', str(export), '--', str(root)]
        programs = {'official': command, 'open_gdu': [str(binary), '--benchmark', str(root)]}
        if baseline:
            programs['baseline'] = [str(baseline), '--benchmark', str(root)]
        order = list(programs)
        for iteration in range(repeat):
            first = iteration % len(order)
            results = {name: measured(programs[name]) for name in order[first:] + order[:first]}
            with export.open() as file:
                file.readline()
                if file.read(1) != '[':
                    raise ValueError('Missing GDU root record.')
                original, _ = json.JSONDecoder().raw_decode(file.read(8192))
            expected_items = 1 + count + (count + 999) // 1000
            if original['items'] != expected_items:
                raise ValueError(f'Expected {expected_items} fixture entries, found {original["items"]}.')
            report = {'files': count, 'round': iteration + 1, 'export_bytes': export.stat().st_size}
            for name, (output, timing) in results.items():
                report[name] = timing
                if name == 'official':
                    continue
                metrics, = csv.DictReader(output.splitlines())
                if int(metrics['read_errors']) or int(metrics['uncertain_entries']):
                    raise ValueError(f'{name} returned incomplete scan results: {metrics}')
                for column, field in [('items', 'items'), ('allocated_bytes', 'dsize'), ('apparent_bytes', 'asize')]:
                    if int(metrics[column]) != original[field]:
                        raise ValueError(f'{name} {column}: {metrics[column]} differs from GDU {original[field]}.')
                report['metrics' if name == 'open_gdu' else 'baseline_metrics'] = metrics
            print(json.dumps(report), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, help='optional prior build for rotated, paired trials')
    parser.add_argument('--fixtures', type=Path, help='reuse existing synthetic fixtures from this directory')
    parser.add_argument('--repeat', type=int, default=3)
    parser.add_argument('--files', type=int, nargs='+', default=[5000, 125000, 2000000])
    args = parser.parse_args()
    for count in args.files:
        check(args.workspace.resolve(strict=True), args.binary.resolve(strict=True), args.engine.resolve(strict=True),
              count, args.repeat, args.baseline and args.baseline.resolve(strict=True),
              args.fixtures and args.fixtures.resolve(strict=True))
