# RAHM AZ16 — The Joined Gate

**Offline security-policy research. Live deployment remains on HOLD.**
This repository package organizes the October 19, 2026 experiment without changing
its Python source, recorded results, known failures, Constitution or deployment
restrictions. It contains no live autonomous agents and grants no deployment permission.

AZ16 combines durable SQLite nonce/epoch state, exact capability checks at use time,
commit-time STOP/revocation fences, a separately persisted **mock** audit/epoch
anchor, bounded guardian pauses, witness ancestry and correction propagation.
All authorities share one host/administrative trust domain. Passing these authored
fixtures is not proof of production security, genuine human consent or physical truth.

## Start here

Use CPython 3.12 with SQLite and the dependencies in `requirements.txt`.
The October 24 packaging rerun used Python 3.12.14, SQLite 3.53.1 and cryptography
50.0.2; original October 19 dependency versions were not recorded in the archive.
The pinned requirements describe the packaging environment, not a recovered historical lockfile.
Only cryptography is directly imported outside the standard library; cffi and
pycparser record the installed supporting packages. Other platforms/versions are unvalidated.

```sh
python -m venv .venv
# POSIX: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python tools/check_integrity.py
python tools/reproduce.py
```

Dependency installation may require a network. The experiment itself needs none:
no accounts, API keys, cloud services or credentials. For fully offline installation,
prepare a trusted wheelhouse on a connected machine for the target Python/OS, then
use `python -m pip install --no-index --find-links /path/to/wheelhouse -r requirements.txt`.
No wheels are bundled. Run as an ordinary user in a disposable local workspace;
admin/root privileges are unnecessary. Allow several minutes and 32 concurrent threads.

The wrapper creates a unique `runs/<date>-<suffix>/`, copies the unmodified source
and historical AZ09 comparison data, records the environment, executes both original
commands, and compares new output to the baseline. It never overwrites an old run.
The original commands, from that newly created run directory, are:

```sh
python source/run_az16.py
python source/verify_az16.py
```

**Do not run those commands in `baseline/2026-10-19`.** The original runner overwrites
`outputs/` and removes its `run_work/` directory; the original verifier rewrites
`SHA256SUMS.txt` and `outputs/VERIFY.json`. Use the wrapper for preserved runs.
`check_integrity.py` is read-only; the historical verifier is a consistency checker
and inventory generator, not a check against pre-existing trusted hashes.

## What the October 19 baseline actually says

| Evidence | Recorded result | Interpretation |
|---|---|---|
| AZ09 native sample, Oct. 14 | 64 accepts / 2,048 requests; 0/64 starts duplicated | A sample without observed duplicates, not proof of atomicity |
| Same AZ09 harness, Oct. 19 | 251 accepts / 2,048 requests; 59/64 starts duplicated; 187 extra authorizations | Reachable replay race observed under native scheduling |
| AZ09 consistency rerun | 24/25; `native_one_per_batch` failed | Expected preserved contradiction; never relabel as passing |
| AZ10 fenced gate rerun | Reported 50/50 named, 9,600/9,600 fixtures, 52 malformed checks, 64 single-accept batches, 19/19 consistency | Historical report claim; full AZ10 rerun outputs are not in this ZIP |
| AZ16 named | 36/36 authored outcomes, including 6 exposures | Agreement with authored expectations, not 36 security defenses |
| AZ16 concurrent nonce use | 128 batches × 32 requests = 4,096; one accept each | Local threaded SQLite model |
| AZ16 forced STOP / revocation | 64/64 each denied late commit | Forced precheck-to-control-change interleavings |
| AZ16 stateful sequences | 16,000/16,000 expected outcomes | Seed 20261019; same-harness oracle, not an external audit |
| AZ16 consistency verifier | 16/16 | Recorded-output consistency only |

The controlled AZ09 barrier had already established that the race was reachable.
The newer native sample changes the observation, not the existence of the defect.
Neither sample estimates real-world failure frequency. AZ16 execution reads saved
AZ09 data into its summary; it does **not** rerun AZ09 or AZ10. Earlier source
references and upstream archive hashes are preserved for separate follow-up.

## Expected exposures and historical failures

Six named checks deliberately demonstrate unsafe outcomes and must stay visible:

| Check | Exposure |
|---|---|
| N10 | Privileged harness can mint a purported human operator receipt |
| N11 | Unsafe Boolean comparator accepts spoofed presence |
| N13 | Unsafe in-memory cache forgets replay after restart |
| R04 | Compromise of both database and same-host mock anchor hides rollback |
| R05 | Valid-prefix audit truncation passes local chain validation |
| W07 | Two authentic independent-but-false signed sources can trigger a pause |

These checks should match their deliberately unsafe expectations. An unexpected
mismatch is a new finding to preserve, not a reason to alter the baseline.
The three original `INITIAL_FAILURE_*.txt` records preserve missing directory
creation, stale negative-control receipt ordering, and incorrect live-WAL copying.
The final historical harness uses SQLite backup instead. No earlier failed source
snapshots are present for these three failures; their text records are retained.

## Repository map

| Path | Purpose |
|---|---|
| `source/` | Three unmodified AZ16 Python working copies |
| `baseline/2026-10-19/` | Public baseline with results, failures and reference sources |
| `archives/` | Public baseline ZIP |
| `tools/` | New read-only integrity checker and isolated reproduction wrapper |
| `provenance/` | Retrieval metadata, archive hash, V12.2 Evolution Log excerpt |
| `docs/REPRODUCIBILITY.md` | Comparison rules and future experiment procedure |
| `SECURITY.md` | Scope, deployment HOLD and unresolved boundaries |
| `validation/` | Separately dated packaging validation evidence |
| `runs/` | New local runs, ignored by Git by default |

### Public edition · December 16, 2026

This edition removes private Google links, cached bytecode and temporary SQLite
working files. The experiment source, failure records and result files remain
byte-identical. The baseline ZIP and checksum lists were rebuilt for this edition.
The original archive digest remains in `provenance/package.json`. Historical
validation records describe the October package. No new experiment is claimed.

Read [the original report](baseline/2026-10-19/REPORT.md),
[reproducibility procedure](docs/REPRODUCIBILITY.md), and [security limits](SECURITY.md).
No open-source license has been granted.
