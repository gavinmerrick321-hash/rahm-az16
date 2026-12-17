"""Read-only comparison with the original ZIP and original checksum inventory."""
import hashlib
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]

def check(root=ROOT):
    provenance = json.loads((root / 'provenance/package.json').read_text())
    archive = root / provenance['archive_path']
    errors = []
    if hashlib.sha256(archive.read_bytes()).hexdigest() != provenance['archive_sha256']:
        errors.append('Original ZIP digest mismatch')
    baseline = root / 'baseline/2026-10-19'
    with zipfile.ZipFile(archive) as z:
        members = {n[len('artifact/'):]: z.read(n) for n in z.namelist() if not n.endswith('/')}
    actual = {p.relative_to(baseline).as_posix() for p in baseline.rglob('*') if p.is_file()}
    if actual != set(members):
        errors.append('Baseline file set differs from ZIP')
    for name, data in members.items():
        p = baseline / name
        if not p.is_file() or p.read_bytes() != data:
            errors.append('Baseline changed: ' + name)
    for line in (baseline / 'SHA256SUMS.txt').read_text().splitlines():
        expected, name = line.split('  ', 1)
        p = baseline / name
        if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest() != expected:
            errors.append('Original inventory mismatch: ' + name)
    for p in (baseline / 'source').glob('*.py'):
        working = root / 'source' / p.name
        if not working.is_file() or working.read_bytes() != p.read_bytes():
            errors.append('Working source differs: ' + p.name)
    return {'ok': not errors, 'archive_files': len(members), 'errors': errors}

if __name__ == '__main__':
    result = check()
    print(json.dumps(result, indent=2))
    raise SystemExit(not result['ok'])
