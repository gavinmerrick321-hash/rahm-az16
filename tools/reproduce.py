"""Run unmodified AZ16 in a new directory; never regenerate baseline evidence."""
import datetime
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from check_integrity import ROOT, check


def hashes(directory):
    return {p.relative_to(directory).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(directory.rglob('*')) if p.is_file()}


def main():
    integrity = check()
    if not integrity['ok']:
        print(json.dumps(integrity, indent=2))
        return 1
    baseline = ROOT / 'baseline/2026-10-19'
    before = hashes(baseline)
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    runs = ROOT / 'runs'
    runs.mkdir(exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix=started[:10] + '-', dir=runs))
    shutil.copytree(ROOT / 'source', run / 'source', ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copytree(baseline / 'baseline_rerun', run / 'baseline_rerun')
    metadata = {
        'started_utc': started, 'baseline_date': '2026-10-19',
        'historical_summary_date_is_fixture_label': True,
        'az09_data_is_copied_historical_evidence_not_a_new_rerun': True,
        'python': sys.version, 'platform': platform.platform(),
        'sqlite': sqlite3.sqlite_version,
        'dependencies': {n: importlib.metadata.version(n) for n in ('cryptography', 'cffi', 'pycparser')},
        'source_sha256': hashes(run / 'source'), 'commands': [],
        'status': 'running', 'deployment': 'HOLD',
    }
    manifest = run / 'RUN_METADATA.json'
    def save():
        manifest.write_text(json.dumps(metadata, indent=2) + '\n')
    save()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONHASHSEED='0')
    clock = time.monotonic()
    try:
        for script in ('run_az16.py', 'verify_az16.py'):
            command = [sys.executable, '-B', 'source/' + script]
            with (run / (script + '.log')).open('w') as log:
                result = subprocess.run(command, cwd=run, env=env, stdout=log, stderr=subprocess.STDOUT)
            metadata['commands'].append({'argv': command, 'returncode': result.returncode})
            save()
            if result.returncode:
                metadata['status'] = 'failed'
                return result.returncode
        comparisons = {}
        for p in sorted((baseline / 'outputs').glob('*')):
            if p.name == 'VERIFY.json':
                continue  # inventory entry count describes the distinct run layout
            new = run / 'outputs' / p.name
            if p.suffix == '.jsonl':
                old_value = [json.loads(s) for s in p.read_text().splitlines()]
                new_value = [json.loads(s) for s in new.read_text().splitlines()]
            else:
                old_value = json.loads(p.read_text())
                new_value = json.loads(new.read_text())
            comparisons[p.name] = {'semantic_equal': old_value == new_value,
                                   'byte_equal': p.read_bytes() == new.read_bytes()}
        (run / 'COMPARISON.json').write_text(json.dumps(comparisons, indent=2) + '\n')
        metadata['status'] = 'matched' if all(v['semantic_equal'] for v in comparisons.values()) else 'differs'
        return 0 if metadata['status'] == 'matched' else 2
    finally:
        metadata['elapsed_seconds'] = round(time.monotonic() - clock, 3)
        metadata['finished_utc'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        metadata['baseline_unchanged'] = before == hashes(baseline)
        metadata['output_sha256'] = hashes(run / 'outputs') if (run / 'outputs').exists() else {}
        save()
        print(json.dumps({'run_directory': str(run), 'status': metadata['status'],
                          'baseline_unchanged': metadata['baseline_unchanged']}, indent=2))
        if not metadata['baseline_unchanged']:
            raise RuntimeError('Baseline changed during reproduction')

if __name__ == '__main__':
    raise SystemExit(main())
