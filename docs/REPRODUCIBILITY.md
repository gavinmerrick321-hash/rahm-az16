# Reproducing and comparing AZ16

1. Keep the original ZIP and `baseline/2026-10-19` unchanged. Run
   `python tools/check_integrity.py` before executing anything. It checks the ZIP
   against `provenance/package.json`, all 29 extracted files against ZIP bytes,
   the 24 entries in the historical checksum list, and the three working sources.
   This covers original bytecode and VERIFY.json even though the original list
   excludes them. It does not authenticate the historical author or date.
2. Prepare Python/dependencies as described in README. Preserve exact versions,
   OS, Python build, SQLite version and source hashes. The Python 3.12 bytecode
   name in the archive is only a version clue, not a full original environment.
3. Run `python tools/reproduce.py`. Each invocation creates a new run directory;
   no existing evidence is replaced. Read `RUN_METADATA.json`, both command logs,
   `outputs/`, and `COMPARISON.json`. A failed command stops the wrapper and retains
   its logs. The historical runner itself deletes transient DB work in its finally
   block and may fail before writing final JSON; the wrapper cannot recover that
   transient state. Do not claim a failed attempt completed all checks.
4. Expected final outcomes: 36 named matches with exactly six exposure accepts;
   128 duplicate batches with one acceptance each; 64 STOP and 64 revocation
   denials; 16,000 stateful matches; 16/16 original consistency checks.
5. Compare parsed JSON/JSONL and retain byte hashes as separate information. The
   wrapper reports exact semantic comparison for each of six evidence files;
   it never rewrites or normalizes history. Random synthetic Ed25519 keys and
   scheduler/platform differences may change some values. Investigate differences
   individually, retaining both versions. A different output is not automatically
   a security regression or a harmless change.
6. `outputs/VERIFY.json` is deliberately excluded from exact comparison because
   inventory entry count depends on run layout. Its 16 checks must still pass.
   Run hashes are saved separately. Historical `SUMMARY.json` hardcodes the date
   `2026-10-19`; it remains unchanged source behavior, not a new execution timestamp.
   `RUN_METADATA.json` supplies actual start/end UTC times. Its copied AZ09 section
   is historical evidence, not a newly measured native race.
7. Recheck `python tools/check_integrity.py` afterward. Wrapper also hashes baseline
   before and after. Exit 0 means outputs matched; 2 means completed with semantic
   differences; a nonzero original command status means failure. Interrupted runs
   may retain `status: running`; keep and annotate them instead of treating them
   as complete. No automatic retry hides a failure.

## Earlier experiments

`baseline/.../baseline_rerun/` holds October 14 and 19 AZ09 native observations and
verifier records. `BASELINE_COMPARISON.json` preserves their contradiction. AZ08,
AZ09 and AZ10 source reference files are included, but the full AZ09/AZ10 experiment
packages and full AZ10 rerun output collection are not. Do not represent this repo
as a self-contained reproduction of their full suites. For a separately authorized
follow-up, retrieve the exact upstream archives named in `SOURCE_PROVENANCE.json`,
check their listed SHA-256 values, inspect dependencies and run in new directories.
The October 19 provenance also links AZ11–AZ15 and GB22–GB30; those complete bundles
are not embedded. The Evolution Log excerpt corroborates the historical narrative;
it is a new text retrieval, not a signed native document export.

## Future changes and Git preparation

Keep historical material append-only by convention. These files are not protected
against a malicious user with write access. For a new experiment, copy working
source into a separately named version and record its parent baseline hash plus a
reviewable diff. The current integrity check intentionally flags working-source
changes; do not update historical hashes to make a modified experiment look old.
Preserve expected failures and each new contradiction before offering explanations.

The package can become a Git repository with `git init`, followed by reviewing
`git status`, staged content and the publication/licensing decision. `.gitattributes`
preserves baseline bytes across checkouts; `.gitignore` excludes new runtime state
but explicitly retains historical bytecode. No remote or public repository has
been configured, no credentials are included and no workflow auto-runs on upload.
