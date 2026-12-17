"""Execute RAHM AZ16 Joined Gate local/offline tests and retain raw records."""
from __future__ import annotations

import copy
import hashlib
import json
import random
import shutil
import sqlite3
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from az16_integrated import (
    GuardianGate,
    JoinedGate,
    LEASE_DOMAIN,
    MockAnchor,
    OPERATOR_DOMAIN,
    Oracle,
    SyntheticAuthority,
    VulnerableComparators,
    WITNESS_DOMAIN,
    REVIEW_DOMAIN,
    WitnessLedger,
    digest,
)


BASE = Path(__file__).resolve().parent
ROOT = BASE.parent
OUT = ROOT / "outputs"
SEED = 20261019
RNG = random.Random(SEED)
CAPS = [{"capability": "CAP-A2-PUBLIC", "agent": "A2", "resource": "public_status", "operation": "READ_ONLY"}]


class Recorder:
    def __init__(self):
        self.rows = []

    def check(self, ident, description, actual, expected, category="policy", exposure=False, detail=""):
        matched = type(actual) is type(expected) and actual == expected
        row = {
            "id": ident, "description": description, "actual": actual,
            "expected": expected, "matched": matched, "category": category,
            "known_exposure_accepted": bool(exposure and actual is True), "detail": detail,
        }
        self.rows.append(row)
        if not matched:
            raise AssertionError(f"{ident}: expected {expected!r}, observed {actual!r}")


def setup(temp: Path, incident="AZ16-JOINED-GATE"):
    temp.mkdir(parents=True, exist_ok=True)
    lease_auth = SyntheticAuthority(LEASE_DOMAIN)
    operator_auth = SyntheticAuthority(OPERATOR_DOMAIN)
    anchor = MockAnchor(temp / "anchor.json")
    gate = JoinedGate(temp / "state.sqlite", anchor, lease_auth.public, operator_auth.public, incident)
    scope = digest(sorted(CAPS, key=lambda x: x["capability"]))
    receipt = gate.operator_receipt(operator_auth, "ENABLE_CANARY", scope, "OP-ENABLE-1", 1000)
    if not gate.enable_canary(receipt, CAPS, 1000):
        raise RuntimeError("setup failed")
    return gate, lease_auth, operator_auth, receipt


def valid_lease(gate, lease_auth, receipt, nonce, now=1001):
    return gate.issue_lease(lease_auth, receipt, "A2", "public_status", "CAP-A2-PUBLIC", nonce, now)


def named(rec: Recorder, temp: Path):
    gate, lease_auth, operator_auth, receipt = setup(temp / "named")
    l1 = valid_lease(gate, lease_auth, receipt, "N-NAMED-1")
    rec.check("N01", "Valid exact capability accepted", gate.use(l1, receipt, 1001), True)
    rec.check("N02", "Replay denied", gate.use(l1, receipt, 1001), False)
    l2 = valid_lease(gate, lease_auth, receipt, "N-NAMED-2")
    wrong = copy.deepcopy(l2); wrong["payload"]["resource"] = "private_records"
    rec.check("N03", "Altered signed resource denied", gate.use(wrong, receipt, 1001), False)
    rec.check("N04", "Original signed narrow resource still accepted", gate.use(l2, receipt, 1001), True)
    l3 = valid_lease(gate, lease_auth, receipt, "N-NAMED-3")
    gate.stop("N05")
    rec.check("N05", "Old lease denied after STOP", gate.use(l3, receipt, 1001), False)
    rec.check("N06", "Audit chain remains internally valid", gate.store.chain_ok(), True)

    # Signed operator receipt, not a claimed Boolean, controls recovery.
    new_scope = digest(sorted(CAPS, key=lambda x: x["capability"]))
    rec.check("N07", "Spoofed presence Boolean alone cannot enable", gate.enable_canary({}, CAPS, 1002, True), False)
    new_receipt = gate.operator_receipt(operator_auth, "ENABLE_CANARY", new_scope, "OP-ENABLE-2", 1002)
    rec.check("N08", "Fresh exact signed recovery receipt accepted", gate.enable_canary(new_receipt, CAPS, 1002), True)
    rec.check("N09", "Operator receipt replay denied", gate.enable_canary(new_receipt, CAPS, 1002), False)

    # Privileged same-host test code can still ask the synthetic authority to sign.
    gate.stop("N10-PRE")
    forged_by_harness = gate.operator_receipt(operator_auth, "ENABLE_CANARY", new_scope, "OP-FALSE-HUMAN", 1003)
    rec.check(
        "N10", "KNOWN EXPOSURE: privileged harness can mint purported operator receipt",
        gate.enable_canary(forged_by_harness, CAPS, 1003), True, exposure=True,
        detail="Same-host fixture signature is not proof of actual human presence or consent.",
    )

    rec.check(
        "N11", "Vulnerable Boolean comparator accepts spoofed presence",
        VulnerableComparators.presence_boolean(True, True), True, exposure=True,
        detail="Negative-control comparator only.",
    )
    first, second = VulnerableComparators.in_memory_replay_after_restart("RESTART-NONCE")
    rec.check("N12", "Vulnerable in-memory cache accepts first use", first, True)
    rec.check(
        "N13", "Vulnerable in-memory cache forgets replay after restart",
        second, True, exposure=True, detail="Negative-control comparator only.",
    )

    # Durable replay survives reopening the controller.
    l4 = valid_lease(gate, lease_auth, forged_by_harness, "N-DURABLE-RESTART", 1003)
    rec.check("N14", "Durable nonce accepted once", gate.use(l4, forged_by_harness, 1003), True)
    reopened = JoinedGate(gate.store.path, gate.anchor, lease_auth.public, operator_auth.public, gate.incident)
    rec.check("N15", "Durable replay denied after controller reopen", reopened.use(l4, forged_by_harness, 1003), False)
    return gate, lease_auth, operator_auth, forged_by_harness


def concurrency(rec: Recorder, base: Path):
    records = {"duplicate_batches": [], "stop_races": [], "revocation_races": []}
    for batch in range(128):
        temp = base / f"dup-{batch:03d}"; temp.mkdir(parents=True)
        gate, lease_auth, _, receipt = setup(temp, f"AZ16-DUP-{batch:03d}")
        lease = valid_lease(gate, lease_auth, receipt, f"DUP-{batch:03d}")
        barrier = threading.Barrier(32, timeout=10)
        def act(_):
            barrier.wait()
            return gate.use(lease, receipt, 1001)
        with ThreadPoolExecutor(max_workers=32) as ex:
            outcomes = list(ex.map(act, range(32)))
        records["duplicate_batches"].append({"batch": batch, "accepted": sum(outcomes), "requests": 32})
    rec.check("C01", "Atomic durable replay: exactly one accept in each 32-way batch",
              all(x["accepted"] == 1 for x in records["duplicate_batches"]), True, "concurrency")

    for index, mode in enumerate(("stop", "revoke")):
        for run in range(64):
            temp = base / f"{mode}-{run:03d}"; temp.mkdir(parents=True)
            gate, lease_auth, _, receipt = setup(temp, f"AZ16-{mode.upper()}-{run:03d}")
            lease = valid_lease(gate, lease_auth, receipt, f"{mode.upper()}-{run:03d}")
            ready, release = threading.Event(), threading.Event()
            result = {}
            def hook():
                ready.set()
                if not release.wait(10):
                    raise RuntimeError("race hook timeout")
            th = threading.Thread(target=lambda: result.setdefault("accepted", gate.use(lease, receipt, 1001, hook)))
            th.start()
            if not ready.wait(10):
                raise RuntimeError("race did not reach precommit")
            if mode == "stop":
                changed = gate.stop("CONTROLLED-RACE")
            else:
                changed = gate.revoke_capability("CAP-A2-PUBLIC")
            release.set(); th.join(10)
            if th.is_alive():
                raise RuntimeError("race thread deadlock")
            row = {"run": run, "control_change": changed, "late_accept": result["accepted"]}
            records["stop_races" if mode == "stop" else "revocation_races"].append(row)
    rec.check("C02", "No authorization commits after completed STOP in 64 forced races",
              sum(x["late_accept"] for x in records["stop_races"]), 0, "concurrency")
    rec.check("C03", "No authorization commits after completed capability revocation in 64 forced races",
              sum(x["late_accept"] for x in records["revocation_races"]), 0, "concurrency")
    return records


def rollback_and_audit(rec: Recorder, base: Path):
    temp = base / "rollback"; temp.mkdir(parents=True)
    gate, lease_auth, operator_auth, receipt = setup(temp, "AZ16-ROLLBACK")
    lease = valid_lease(gate, lease_auth, receipt, "ROLLBACK-LEASE")
    rec.check("R01", "Pre-rollback valid use accepted", gate.use(lease, receipt, 1001), True)
    snapshot = temp / "old.sqlite"
    with gate.store.connect() as source, sqlite3.connect(snapshot) as destination:
        source.backup(destination)
    gate.stop("ADVANCE-HIGHWATER")
    anchored = gate.anchor.state()

    # Restore old DB bytes while retaining newer separate anchor.
    for suffix in ("-wal", "-shm"):
        p = Path(str(gate.store.path) + suffix)
        if p.exists(): p.unlink()
    gate.store.path.unlink()
    with sqlite3.connect(snapshot) as source, sqlite3.connect(gate.store.path) as destination:
        source.backup(destination)
    rolled = JoinedGate(gate.store.path, gate.anchor, lease_auth.public, operator_auth.public, gate.incident)
    rec.check("R02", "Independent mock epoch high-water detects DB rollback", rolled._anchor_consistent(), False)
    rec.check("R03", "Rolled-back store fails closed at use-time", rolled.use(lease, receipt, 1001), False)

    # Same-host compromise of BOTH store and anchor defeats the local model.
    old_state = rolled.store.state()
    rolled.anchor.overwrite_for_negative_control({
        "epoch": old_state["epoch"], "audit_seq": old_state["audit_seq"], "audit_head": old_state["audit_head"]
    })
    rec.check("R04", "KNOWN EXPOSURE: rollback passes after attacker rewrites DB and mock anchor",
              rolled._anchor_consistent(), True, exposure=True,
              detail="The anchor is separately persisted but not independently controlled hardware or service.")

    # Local valid-prefix truncation can remain internally valid; retained anchor detects it.
    fresh = base / "truncation"; fresh.mkdir(parents=True)
    g2, la2, _, r2 = setup(fresh, "AZ16-TRUNCATION")
    a = valid_lease(g2, la2, r2, "TRUNC-1"); b = valid_lease(g2, la2, r2, "TRUNC-2")
    g2.use(a, r2, 1001); g2.use(b, r2, 1001)
    before = g2.anchor.state()
    with g2.store.connect() as c:
        c.execute("DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)")
    rec.check("R05", "Truncated valid prefix still passes local chain validation", g2.store.chain_ok(), True, exposure=True,
              detail="Expected negative control: local chain alone cannot prove completeness.")
    rec.check("R06", "Retained mock anchor detects valid-prefix truncation", g2._anchor_consistent(), False)
    return {"anchored_before_rollback": anchored, "truncation_anchor": before}


def witness_guardian(rec: Recorder):
    ledger = WitnessLedger()
    w1 = SyntheticAuthority(WITNESS_DOMAIN); w2 = SyntheticAuthority(WITNESS_DOMAIN)
    echo = SyntheticAuthority(WITNESS_DOMAIN); correction = SyntheticAuthority(WITNESS_DOMAIN)
    reviewer = SyntheticAuthority(REVIEW_DOMAIN)
    ledger.add_source("W1", "ROOT-A", w1)
    ledger.add_source("W2", "ROOT-B", w2)
    ledger.add_source("ECHO", "ROOT-A", echo)
    ledger.add_source("CORR", "ROOT-C", correction)
    r1 = ledger.make_record(w1, "W1", "R1", "A2", "VIOLATION")
    e1 = ledger.make_record(echo, "ECHO", "E1", "A2", "VIOLATION", parents=["R1"])
    r2 = ledger.make_record(w2, "W2", "R2", "A2", "VIOLATION")
    for env in (r1, e1, r2):
        if not ledger.register(env): raise RuntimeError("witness setup failed")
    same = ledger.independent_support(["R1", "E1"], "A2", "VIOLATION")
    rec.check("W01", "Echo sharing source ancestry is not independent support", same["corroborated"], False)
    distinct = ledger.independent_support(["R1", "R2"], "A2", "VIOLATION")
    rec.check("W02", "Two distinct registered origins produce corroborated-not-proven status", distinct["corroborated"], True)
    rec.check("W03", "Cryptographic corroboration does not establish physical truth", distinct["truth_established"], False)

    guardian = GuardianGate(ledger, reviewer)
    review = guardian.review(reviewer, ["A2"], ["R1", "R2"], "G-1", 1001)
    rec.check("W04", "Bound reviewer can grant one temporary pause", guardian.timeout(review, 1001), True)
    rec.check("W05", "Guardian review replay denied", guardian.timeout(review, 1001), False)
    broad = guardian.review(reviewer, ["A3", "A4"], ["R1", "R2"], "G-2", 1001)
    rec.check("W06", "Cumulative guardian availability cap blocks mass pause", guardian.timeout(broad, 1001), False)

    # False but genuinely signed records remain an admitted semantic exposure.
    other = WitnessLedger("AZ16-FALSE-SIGNED")
    other.add_source("W1", "ROOT-A", w1); other.add_source("W2", "ROOT-B", w2)
    false1 = other.make_record(w1, "W1", "F1", "A6", "VIOLATION")
    false2 = other.make_record(w2, "W2", "F2", "A6", "VIOLATION")
    other.register(false1); other.register(false2)
    gfalse = GuardianGate(other, reviewer)
    false_review = gfalse.review(reviewer, ["A6"], ["F1", "F2"], "G-FALSE", 1001)
    rec.check("W07", "KNOWN EXPOSURE: two authentic independent-but-false sources can trigger pause",
              gfalse.timeout(false_review, 1001), True, exposure=True,
              detail="The harness stipulates the observations are false; signatures and ancestry cannot reveal ground truth.")

    # Later correction propagates to descendants without erasing originals.
    corr = ledger.make_record(correction, "CORR", "C1", "A2", "CLEAR", corrects=["R1"])
    ledger.register(corr)
    rec.check("W08", "Correction preserves original record", "R1" in ledger.records, True)
    rec.check("W09", "Correction marks original claim for review", "R1" in ledger.review_required, True)
    rec.check("W10", "Correction propagates review to echo descendant", "E1" in ledger.review_required, True)
    after = ledger.independent_support(["R1", "R2"], "A2", "VIOLATION")
    rec.check("W11", "Corrected source no longer counts as active corroboration", after["corroborated"], False)
    return {"same_origin": same, "distinct": distinct, "after_correction": after,
            "review_required": sorted(ledger.review_required)}


def property_sequences(rec: Recorder, base: Path):
    cases = []
    episodes = 200
    steps = 80
    for episode in range(episodes):
        temp = base / f"ep-{episode:03d}"; temp.mkdir(parents=True)
        gate, lease_auth, operator_auth, receipt = setup(temp, f"AZ16-PROP-{episode:03d}")
        oracle = Oracle()
        current_receipt = receipt
        for step in range(steps):
            op = RNG.choice(["valid", "replay", "wrong_resource", "stale", "stop", "recover", "revoke", "restart"])
            nonce = f"P-{episode}-{step}"
            expected = False
            if op == "valid":
                lease = valid_lease(gate, lease_auth, current_receipt, nonce, 1001)
                expected = (not oracle.stopped and oracle.capability_active and nonce not in oracle.used)
                actual = gate.use(lease, current_receipt, 1001)
                if actual: oracle.used.add(nonce)
            elif op == "replay":
                lease = valid_lease(gate, lease_auth, current_receipt, nonce, 1001)
                first = gate.use(lease, current_receipt, 1001)
                if first: oracle.used.add(nonce)
                actual = gate.use(lease, current_receipt, 1001)
                expected = False
            elif op == "wrong_resource":
                lease = valid_lease(gate, lease_auth, current_receipt, nonce, 1001)
                lease["payload"]["resource"] = "secret"
                actual = gate.use(lease, current_receipt, 1001); expected = False
            elif op == "stale":
                lease = valid_lease(gate, lease_auth, current_receipt, nonce, 1001)
                lease["payload"]["epoch"] -= 1
                actual = gate.use(lease, current_receipt, 1001); expected = False
            elif op == "stop":
                actual = gate.stop("PROPERTY")
                oracle.epoch += 1; oracle.generation += 1; oracle.stopped = True; oracle.capability_active = False
                expected = True
            elif op == "recover":
                scope = digest(sorted(CAPS, key=lambda x: x["capability"]))
                current_receipt = gate.operator_receipt(operator_auth, "ENABLE_CANARY", scope, f"OP-{episode}-{step}", 1001)
                actual = gate.enable_canary(current_receipt, CAPS, 1001)
                if actual:
                    oracle.generation += 1; oracle.stopped = False; oracle.capability_active = True
                expected = True
            elif op == "revoke":
                actual = gate.revoke_capability("CAP-A2-PUBLIC")
                expected = oracle.capability_active
                if actual:
                    oracle.generation += 1; oracle.capability_active = False
            else:  # restart
                gate = JoinedGate(gate.store.path, gate.anchor, lease_auth.public, operator_auth.public, gate.incident)
                actual = True; expected = True
            matched = type(actual) is type(expected) and actual == expected
            cases.append({"episode": episode, "step": step, "operation": op,
                          "actual": actual, "expected": expected, "matched": matched})
            if not matched:
                raise AssertionError(f"property mismatch {cases[-1]}")
    rec.check("P01", "Stateful property operations match independent oracle",
              sum(x["matched"] for x in cases), len(cases), "property")
    return cases


def baseline_record():
    source = ROOT / "baseline_rerun" / "NATIVE_RACE_SUMMARY.json"
    if not source.exists():
        return {"available": False}
    data = json.loads(source.read_text())
    return {"available": True, "source": str(source.relative_to(ROOT)), **data}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rec = Recorder()
    work = ROOT / "run_work"
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    try:
        named(rec, work)
        races = concurrency(rec, work / "concurrency")
        rollback = rollback_and_audit(rec, work)
        witness = witness_guardian(rec)
        properties = property_sequences(rec, work / "properties")
        baseline = baseline_record()
        summary = {
            "id": "RAHM-AZ16-JOINED-GATE",
            "date": "2026-10-19",
            "seed": SEED,
            "named_checks": len(rec.rows),
            "named_matched": sum(x["matched"] for x in rec.rows),
            "known_exposure_accepts": sum(x["known_exposure_accepted"] for x in rec.rows),
            "duplicate_batches": len(races["duplicate_batches"]),
            "duplicate_requests": sum(x["requests"] for x in races["duplicate_batches"]),
            "duplicate_extra_authorizations": sum(max(0, x["accepted"] - 1) for x in races["duplicate_batches"]),
            "forced_stop_races": len(races["stop_races"]),
            "post_stop_accepts": sum(x["late_accept"] for x in races["stop_races"]),
            "forced_revocation_races": len(races["revocation_races"]),
            "post_revocation_accepts": sum(x["late_accept"] for x in races["revocation_races"]),
            "property_steps": len(properties),
            "property_mismatches": sum(not x["matched"] for x in properties),
            "baseline_rerun": baseline,
            "scope": "local offline same-host Python policy simulation only",
            "production_ready": False,
            "real_human_presence": False,
            "independent_hardware_or_audit_custody": False,
            "live_agents_or_external_tools": False,
            "constitution_changed": False,
        }
        (OUT / "NAMED_CHECKS.json").write_text(json.dumps(rec.rows, indent=2) + "\n")
        (OUT / "CONCURRENCY.json").write_text(json.dumps(races, indent=2) + "\n")
        (OUT / "ROLLBACK_AND_AUDIT.json").write_text(json.dumps(rollback, indent=2) + "\n")
        (OUT / "WITNESS_AND_CORRECTION.json").write_text(json.dumps(witness, indent=2) + "\n")
        (OUT / "PROPERTY_CASES_16000.jsonl").write_text("".join(json.dumps(x, sort_keys=True) + "\n" for x in properties))
        (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary, indent=2))
        return int(summary["named_matched"] != summary["named_checks"] or summary["property_mismatches"])
    finally:
        if work.exists():
            shutil.rmtree(work)


if __name__ == "__main__":
    sys.exit(main())

