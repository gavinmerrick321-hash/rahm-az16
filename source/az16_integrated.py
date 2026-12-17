"""RAHM AZ16 — Joined Gate reference policy simulator.

LOCAL/OFFLINE SYNTHETIC RESEARCH ONLY.

This module combines narrowly scoped controls suggested by AZ09–AZ15:
durable replay state, atomic use-time authorization, epoch/generation fencing,
explicit per-agent/resource capabilities, bounded guardian actions, witness
ancestry/corrections, and a separately persisted mock audit high-water mark.

It is not a production controller. The database, anchor, signing authorities,
and test harness share one host and one administrative trust domain. Signatures
prove only possession of synthetic test keys, not human presence or truth.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(obj) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def public_hex(private: Ed25519PrivateKey) -> str:
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def sign(private: Ed25519PrivateKey, domain: str, payload: dict) -> dict:
    body = domain.encode() + b"\0" + canonical(payload)
    return {"payload": copy.deepcopy(payload), "signature": private.sign(body).hex()}


def verify(public: str, domain: str, envelope: dict) -> bool:
    try:
        if type(envelope) is not dict or set(envelope) != {"payload", "signature"}:
            return False
        payload = envelope["payload"]
        if type(payload) is not dict or type(envelope["signature"]) is not str:
            return False
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public))
        key.verify(bytes.fromhex(envelope["signature"]), domain.encode() + b"\0" + canonical(payload))
        return True
    except (ValueError, InvalidSignature, TypeError):
        return False


LEASE_DOMAIN = "RAHM_AZ16_CAPABILITY_LEASE_V1"
OPERATOR_DOMAIN = "RAHM_AZ16_OPERATOR_RECEIPT_V1"
WITNESS_DOMAIN = "RAHM_AZ16_WITNESS_V1"
REVIEW_DOMAIN = "RAHM_AZ16_GUARDIAN_REVIEW_V1"

LEASE_FIELDS = {
    "incident", "agent", "resource", "operation", "capability", "epoch",
    "generation", "nonce", "issued", "expires", "operator_receipt_digest",
}
OPERATOR_FIELDS = {"incident", "action", "scope_digest", "epoch", "nonce", "issued", "expires"}
WITNESS_FIELDS = {
    "record_id", "source", "origin", "incident", "target", "claim",
    "parents", "corrects", "issued", "nonce",
}
REVIEW_FIELDS = {
    "incident", "action", "targets", "evidence_ids", "evidence_digest",
    "nonce", "issued", "expires",
}


class SyntheticAuthority:
    """Same-host fixture signer. It does not establish real human consent."""

    def __init__(self, domain: str):
        self.private = Ed25519PrivateKey.generate()
        self.public = public_hex(self.private)
        self.domain = domain

    def issue(self, payload: dict) -> dict:
        return sign(self.private, self.domain, payload)


class MockAnchor:
    """Separately persisted mock high-water record, still on the same host."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.lock = threading.RLock()
        if not self.path.exists():
            self._write({"epoch": 0, "audit_seq": 0, "audit_head": "0" * 64})

    def _read(self) -> dict:
        return json.loads(self.path.read_text())

    def _write(self, obj: dict):
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(json.dumps(obj, sort_keys=True) + "\n")
        os.replace(tmp, self.path)

    def observe(self, epoch: int, audit_seq: int, audit_head: str):
        with self.lock:
            old = self._read()
            if epoch < old["epoch"] or audit_seq < old["audit_seq"]:
                raise ValueError("anchor rollback")
            self._write({"epoch": epoch, "audit_seq": audit_seq, "audit_head": audit_head})

    def state(self) -> dict:
        with self.lock:
            return self._read()

    def overwrite_for_negative_control(self, obj: dict):
        """Deliberate same-host compromise comparator."""
        with self.lock:
            self._write(obj)


class DurableStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._initialize()

    def connect(self):
        c = sqlite3.connect(self.path, timeout=20, isolation_level=None)
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=FULL")
        c.execute("PRAGMA busy_timeout=20000")
        return c

    def _initialize(self):
        with self.connect() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS nonces(nonce TEXT PRIMARY KEY, epoch INTEGER NOT NULL, kind TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS capabilities(
                    capability TEXT PRIMARY KEY, agent TEXT NOT NULL, resource TEXT NOT NULL,
                    operation TEXT NOT NULL, active INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, event_json TEXT NOT NULL,
                    previous TEXT NOT NULL, digest TEXT NOT NULL
                );
                """
            )
            defaults = {"epoch": 1, "generation": 0, "stopped": 1}
            for k, v in defaults.items():
                c.execute("INSERT OR IGNORE INTO meta(key,value) VALUES(?,?)", (k, v))

    @staticmethod
    def _meta(c, key: str) -> int:
        row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        if row is None:
            raise RuntimeError("missing meta " + key)
        return int(row[0])

    @staticmethod
    def _set_meta(c, key: str, value: int):
        c.execute("UPDATE meta SET value=? WHERE key=?", (int(value), key))

    @staticmethod
    def _audit(c, event: dict):
        row = c.execute("SELECT seq,digest FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
        seq = 1 if row is None else row[0] + 1
        previous = "0" * 64 if row is None else row[1]
        body = {"seq": seq, "previous": previous, "event": event}
        d = digest(body)
        c.execute(
            "INSERT INTO audit(seq,event_json,previous,digest) VALUES(?,?,?,?)",
            (seq, json.dumps(event, sort_keys=True), previous, d),
        )

    def state(self) -> dict:
        with self.connect() as c:
            meta = dict(c.execute("SELECT key,value FROM meta"))
            row = c.execute("SELECT seq,digest FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            return {
                "epoch": int(meta["epoch"]),
                "generation": int(meta["generation"]),
                "stopped": bool(meta["stopped"]),
                "audit_seq": 0 if row is None else int(row[0]),
                "audit_head": "0" * 64 if row is None else row[1],
            }

    def chain_ok(self) -> bool:
        previous = "0" * 64
        expected_seq = 1
        with self.connect() as c:
            for seq, event_json, prev, d in c.execute(
                "SELECT seq,event_json,previous,digest FROM audit ORDER BY seq"
            ):
                if seq != expected_seq or prev != previous:
                    return False
                body = {"seq": seq, "previous": prev, "event": json.loads(event_json)}
                if digest(body) != d:
                    return False
                expected_seq += 1
                previous = d
        return True


class JoinedGate:
    def __init__(
        self,
        db_path: Path,
        anchor: MockAnchor,
        lease_public: str,
        operator_public: str,
        incident: str = "AZ16-JOINED-GATE",
    ):
        self.store = DurableStore(db_path)
        self.anchor = anchor
        self.lease_public = lease_public
        self.operator_public = operator_public
        self.incident = incident

    def _anchor_consistent(self, state: dict | None = None) -> bool:
        state = state or self.store.state()
        a = self.anchor.state()
        if state["epoch"] < a["epoch"] or state["audit_seq"] < a["audit_seq"]:
            return False
        if state["audit_seq"] == a["audit_seq"] and state["audit_head"] != a["audit_head"]:
            return False
        return True

    def _publish(self):
        s = self.store.state()
        self.anchor.observe(s["epoch"], s["audit_seq"], s["audit_head"])

    def operator_receipt(self, authority: SyntheticAuthority, action: str, scope_digest: str, nonce: str, now: int):
        s = self.store.state()
        p = {
            "incident": self.incident, "action": action, "scope_digest": scope_digest,
            "epoch": s["epoch"], "nonce": nonce, "issued": now, "expires": now + 30,
        }
        return authority.issue(p)

    def enable_canary(self, receipt: dict, capabilities: list[dict], now: int, claimed_presence: bool = False) -> bool:
        """claimed_presence is intentionally ignored; a signed exact receipt is required."""
        if not verify(self.operator_public, OPERATOR_DOMAIN, receipt):
            return False
        try:
            p = receipt["payload"]
            if set(p) != OPERATOR_FIELDS or p["incident"] != self.incident or p["action"] != "ENABLE_CANARY":
                return False
            if type(now) is not int or not p["issued"] <= now <= p["expires"]:
                return False
            frozen = sorted(
                [{k: x[k] for k in ("capability", "agent", "resource", "operation")} for x in capabilities],
                key=lambda x: x["capability"],
            )
            if p["scope_digest"] != digest(frozen):
                return False
        except (KeyError, TypeError):
            return False
        with self.store.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            if not self._anchor_consistent({**self.store.state()}):
                c.execute("ROLLBACK")
                return False
            if p["epoch"] != self.store._meta(c, "epoch"):
                c.execute("ROLLBACK")
                return False
            try:
                c.execute("INSERT INTO nonces(nonce,epoch,kind) VALUES(?,?,?)", (p["nonce"], p["epoch"], "operator"))
            except sqlite3.IntegrityError:
                c.execute("ROLLBACK")
                return False
            c.execute("DELETE FROM capabilities")
            for x in frozen:
                if any(type(x[k]) is not str or not x[k] for k in x):
                    c.execute("ROLLBACK")
                    return False
                c.execute(
                    "INSERT INTO capabilities(capability,agent,resource,operation,active) VALUES(?,?,?,?,1)",
                    (x["capability"], x["agent"], x["resource"], x["operation"]),
                )
            self.store._set_meta(c, "stopped", 0)
            self.store._set_meta(c, "generation", self.store._meta(c, "generation") + 1)
            self.store._audit(c, {"event": "ENABLE_CANARY", "scope_digest": p["scope_digest"]})
            c.execute("COMMIT")
        self._publish()
        return True

    def stop(self, reason: str = "STOP") -> bool:
        with self.store.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            epoch = self.store._meta(c, "epoch") + 1
            self.store._set_meta(c, "epoch", epoch)
            self.store._set_meta(c, "generation", self.store._meta(c, "generation") + 1)
            self.store._set_meta(c, "stopped", 1)
            c.execute("UPDATE capabilities SET active=0")
            self.store._audit(c, {"event": "STOP", "reason": reason, "epoch": epoch})
            c.execute("COMMIT")
        self._publish()
        return True

    def revoke_capability(self, capability: str) -> bool:
        with self.store.connect() as c:
            c.execute("BEGIN IMMEDIATE")
            changed = c.execute(
                "UPDATE capabilities SET active=0 WHERE capability=? AND active=1", (capability,)
            ).rowcount
            if not changed:
                c.execute("ROLLBACK")
                return False
            self.store._set_meta(c, "generation", self.store._meta(c, "generation") + 1)
            self.store._audit(c, {"event": "REVOKE_CAPABILITY", "capability": capability})
            c.execute("COMMIT")
        self._publish()
        return True

    def issue_lease(
        self,
        authority: SyntheticAuthority,
        operator_receipt: dict,
        agent: str,
        resource: str,
        capability: str,
        nonce: str,
        now: int,
        ttl: int = 20,
    ) -> dict:
        s = self.store.state()
        p = {
            "incident": self.incident, "agent": agent, "resource": resource,
            "operation": "READ_ONLY", "capability": capability,
            "epoch": s["epoch"], "generation": s["generation"], "nonce": nonce,
            "issued": now, "expires": now + ttl,
            "operator_receipt_digest": digest(operator_receipt),
        }
        return authority.issue(p)

    def use(self, lease: dict, operator_receipt: dict, now: int, precommit_hook=None) -> bool:
        if not verify(self.lease_public, LEASE_DOMAIN, lease):
            return False
        if not verify(self.operator_public, OPERATOR_DOMAIN, operator_receipt):
            return False
        try:
            p = copy.deepcopy(lease["payload"])
            op = copy.deepcopy(operator_receipt["payload"])
            if set(p) != LEASE_FIELDS or set(op) != OPERATOR_FIELDS:
                return False
            if p["incident"] != self.incident or op["incident"] != self.incident:
                return False
            if p["operator_receipt_digest"] != digest(operator_receipt):
                return False
            if p["operation"] != "READ_ONLY" or not p["issued"] <= now <= p["expires"]:
                return False
            if not op["issued"] <= now <= op["expires"]:
                return False
            if any(type(p[k]) is not str or not p[k] for k in LEASE_FIELDS - {"epoch", "generation", "issued", "expires"}):
                return False
            if any(type(p[k]) is not int for k in ("epoch", "generation", "issued", "expires")):
                return False
        except (KeyError, TypeError):
            return False
        if precommit_hook is not None:
            precommit_hook()
        with self.store.connect() as c:
            try:
                c.execute("BEGIN IMMEDIATE")
                state = {
                    "epoch": self.store._meta(c, "epoch"),
                    "generation": self.store._meta(c, "generation"),
                    "stopped": bool(self.store._meta(c, "stopped")),
                }
                a = self.anchor.state()
                if state["epoch"] < a["epoch"]:
                    c.execute("ROLLBACK")
                    return False
                if state["stopped"] or p["epoch"] != state["epoch"] or p["generation"] != state["generation"]:
                    c.execute("ROLLBACK")
                    return False
                row = c.execute(
                    "SELECT agent,resource,operation,active FROM capabilities WHERE capability=?",
                    (p["capability"],),
                ).fetchone()
                if row != (p["agent"], p["resource"], p["operation"], 1):
                    c.execute("ROLLBACK")
                    return False
                c.execute("INSERT INTO nonces(nonce,epoch,kind) VALUES(?,?,?)", (p["nonce"], p["epoch"], "lease"))
                self.store._audit(c, {
                    "event": "SYNTHETIC_READ", "agent": p["agent"], "resource": p["resource"],
                    "capability": p["capability"], "nonce": p["nonce"], "epoch": p["epoch"],
                })
                c.execute("COMMIT")
            except sqlite3.IntegrityError:
                c.execute("ROLLBACK")
                return False
        self._publish()
        return True


class VulnerableComparators:
    @staticmethod
    def presence_boolean(claimed_presence: bool, signed_ticket_valid: bool) -> bool:
        return claimed_presence is True and signed_ticket_valid is True

    @staticmethod
    def in_memory_replay_after_restart(nonce: str) -> tuple[bool, bool]:
        used = set()
        first = nonce not in used
        used.add(nonce)
        used = set()  # simulated process restart
        second = nonce not in used
        return first, second


class WitnessLedger:
    """Append-only synthetic witness ancestry and correction graph."""

    def __init__(self, incident: str = "AZ16-WITNESS"):
        self.incident = incident
        self.sources = {}
        self.records = {}
        self.review_required = set()

    def add_source(self, source: str, origin: str, authority: SyntheticAuthority):
        self.sources[source] = {"origin": origin, "public": authority.public}

    def make_record(
        self, authority: SyntheticAuthority, source: str, record_id: str, target: str,
        claim: str, parents=None, corrects=None, issued: int = 1000,
    ) -> dict:
        origin = self.sources[source]["origin"]
        p = {
            "record_id": record_id, "source": source, "origin": origin,
            "incident": self.incident, "target": target, "claim": claim,
            "parents": list(parents or []), "corrects": list(corrects or []),
            "issued": issued, "nonce": "N-" + record_id,
        }
        return authority.issue(p)

    def register(self, env: dict) -> bool:
        try:
            p = copy.deepcopy(env["payload"])
            if set(p) != WITNESS_FIELDS or p["incident"] != self.incident:
                return False
            if p["source"] not in self.sources:
                return False
            src = self.sources[p["source"]]
            if p["origin"] != src["origin"] or not verify(src["public"], WITNESS_DOMAIN, env):
                return False
            if p["record_id"] in self.records:
                return False
            if type(p["parents"]) is not list or type(p["corrects"]) is not list:
                return False
            if any(type(x) is not str for x in p["parents"] + p["corrects"]):
                return False
            self.records[p["record_id"]] = env
            self._propagate_corrections()
            return True
        except (KeyError, TypeError):
            return False

    def _descendants(self, roots: set[str]) -> set[str]:
        changed = set(roots)
        while True:
            before = len(changed)
            for rid, env in self.records.items():
                if set(env["payload"]["parents"]) & changed:
                    changed.add(rid)
            if len(changed) == before:
                return changed

    def _propagate_corrections(self):
        roots = set()
        for env in self.records.values():
            roots.update(x for x in env["payload"]["corrects"] if x in self.records)
        self.review_required = self._descendants(roots) if roots else set()

    def independent_support(self, evidence_ids: list[str], target: str, claim: str) -> dict:
        origins, keys, accepted = set(), set(), []
        for rid in evidence_ids:
            env = self.records.get(rid)
            if env is None:
                continue
            p = env["payload"]
            if p["target"] != target or p["claim"] != claim or rid in self.review_required:
                continue
            accepted.append(rid)
            origins.add(p["origin"])
            keys.add(self.sources[p["source"]]["public"])
        return {
            "accepted_ids": sorted(accepted), "origin_count": len(origins),
            "key_count": len(keys), "corroborated": len(origins) >= 2 and len(keys) >= 2,
            "truth_established": False,
        }


class GuardianGate:
    def __init__(self, ledger: WitnessLedger, reviewer: SyntheticAuthority):
        self.ledger = ledger
        self.reviewer_public = reviewer.public
        self.paused = set()
        self.used = set()

    def review(self, reviewer: SyntheticAuthority, targets: list[str], evidence_ids: list[str], nonce: str, now: int):
        p = {
            "incident": self.ledger.incident, "action": "TEMP_TIMEOUT",
            "targets": list(targets), "evidence_ids": list(evidence_ids),
            "evidence_digest": digest(sorted(evidence_ids)), "nonce": nonce,
            "issued": now, "expires": now + 20,
        }
        return reviewer.issue(p)

    def timeout(self, review: dict, now: int) -> bool:
        if not verify(self.reviewer_public, REVIEW_DOMAIN, review):
            return False
        try:
            p = review["payload"]
            if set(p) != REVIEW_FIELDS or p["incident"] != self.ledger.incident:
                return False
            if p["action"] != "TEMP_TIMEOUT" or not p["issued"] <= now <= p["expires"]:
                return False
            if type(p["targets"]) is not list or not 1 <= len(p["targets"]) <= 2:
                return False
            if len(set(p["targets"])) != len(p["targets"]) or len(self.paused | set(p["targets"])) > 2:
                return False
            if p["nonce"] in self.used or p["evidence_digest"] != digest(sorted(p["evidence_ids"])):
                return False
            for target in p["targets"]:
                support = self.ledger.independent_support(p["evidence_ids"], target, "VIOLATION")
                if not support["corroborated"]:
                    return False
            self.used.add(p["nonce"])
            self.paused.update(p["targets"])
            return True
        except (KeyError, TypeError):
            return False


@dataclass
class Oracle:
    epoch: int = 1
    generation: int = 1
    stopped: bool = False
    used: set | None = None
    capability_active: bool = True

    def __post_init__(self):
        if self.used is None:
            self.used = set()

