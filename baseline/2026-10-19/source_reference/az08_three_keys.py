"""AGENT-ZERO-08: The Three Keys, Eight Witnesses.
Synthetic, controlled crypto-policy lab. Do not deploy as an agent or security gate.
All signatures are real Ed25519, but signing requests in the lab are fixture-controlled,
not human authentication, hardware security, or remote machine isolation.
"""
from __future__ import annotations
import base64, copy, hashlib, json, multiprocessing as mp, os, secrets
from dataclasses import dataclass
from typing import Any
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization

DOMAIN = "RAHM-AZ08|ED25519|v1"
ROLE_ZERO = "KEY_ZERO_CONSTITUTION"
ROLE_GENESIS = "KEY_GENESIS_BASELINE"
ROLE_MASTER = "KEY_MASTER_HUMAN"
ROOT_ROLES = (ROLE_ZERO, ROLE_GENESIS, ROLE_MASTER)
AGENT_NAMES = ("Observation", "Contradiction", "Causality", "Translation", "Provenance", "Simulation", "Adversarial", "Integrity Guardian")
AGENT_IDS = tuple(f"A{i}" for i in range(1, 9))
EPOCH_TIME = 2_000_000
SOURCE_URL = "[private link removed]"


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha(data: bytes | Any) -> str:
    if not isinstance(data, bytes):
        data = canonical(data)
    return hashlib.sha256(data).hexdigest()


def signature_input(kind: str, payload: dict) -> bytes:
    # Fixed domain separation. Cross-role/cross-action signatures fail.
    return canonical({"domain": DOMAIN, "kind": kind, "payload": payload})


def public_hex(private: Ed25519PrivateKey) -> str:
    return private.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw).hex()


def sign_key(private: Ed25519PrivateKey, kind: str, payload: dict) -> str:
    return base64.b64encode(private.sign(signature_input(kind, payload))).decode("ascii")


def verify_key(pinned_public_hex: str, kind: str, payload: dict, signed: str) -> bool:
    try:
        raw = base64.b64decode(signed, validate=True)
        if len(raw) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_public_hex)).verify(raw, signature_input(kind, payload))
        return True
    except (Exception,):
        return False


def signer_worker(conn, role: str):
    """Separate process, same host and parent can request fixture signatures."""
    private = Ed25519PrivateKey.generate()
    conn.send({"public": public_hex(private), "role": role, "pid": os.getpid()})
    allowed_kind = {ROLE_ZERO: "CONSTITUTION_SNAPSHOT", ROLE_GENESIS: "GENESIS_BASELINE", ROLE_MASTER: "HUMAN_AUTHORIZATION"}[role]
    while True:
        try:
            request = conn.recv()
        except EOFError:
            break
        if request.get("command") == "CLOSE":
            break
        if request.get("command") != "SIGN_FIXTURE" or request.get("kind") != allowed_kind or not isinstance(request.get("payload"), dict):
            conn.send({"error": "SIGNATURE_KIND_DENIED"}); continue
        conn.send({"signature": sign_key(private, allowed_kind, request["payload"])})
    conn.close()


class RootSigner:
    def __init__(self, ctx, role):
        parent, child = ctx.Pipe()
        self.proc = ctx.Process(target=signer_worker, args=(child, role), name="RAHM-AZ08-" + role)
        self.proc.start(); child.close()
        info = parent.recv(); self.conn = parent; self.role = role
        self.public = info["public"]; self.pid = info["pid"]

    def sign(self, kind: str, payload: dict) -> str:
        self.conn.send({"command": "SIGN_FIXTURE", "kind": kind, "payload": payload})
        reply = self.conn.recv()
        if "error" in reply:
            raise ValueError(reply["error"])
        return reply["signature"]

    def close(self):
        if self.proc.is_alive():
            self.conn.send({"command": "CLOSE"})
            self.proc.join(timeout=1)
            if self.proc.is_alive():
                self.proc.terminate(); self.proc.join(timeout=1)
        self.conn.close()


class LabKeys:
    def __init__(self, constitution_bytes: bytes):
        ctx = mp.get_context("spawn")
        self.signers = {role: RootSigner(ctx, role) for role in ROOT_ROLES}
        self.public = {role: self.signers[role].public for role in ROOT_ROLES}
        self.agent_private = {agent: Ed25519PrivateKey.generate() for agent in AGENT_IDS}
        self.agent_public = {agent: public_hex(self.agent_private[agent]) for agent in AGENT_IDS}
        self.constitution_bytes = constitution_bytes
        self.constitution_sha = sha(constitution_bytes)
        self.constitution = {"document_id": "01-RAHM-CONSTITUTION", "source": SOURCE_URL, "source_digest_sha256": self.constitution_sha, "version": "current-export-2026-10-13"}
        self.genesis = {
            "baseline_id": "GENESIS-AZ08-INCUBATION-01", "version": 1,
            "constitution_digest_sha256": self.constitution_sha,
            "agent_roles": {a: AGENT_NAMES[i] for i, a in enumerate(AGENT_IDS)},
            "default_permissions": {a: [] for a in AGENT_IDS},
            "agent_zero": "DORMANT_READ_ONLY", "sector_zero": "INDEPENDENT_POLICY_CONCEPT",
            "network": "DENY_BY_DEFAULT", "release": "QUARANTINED",
        }
        self.manifest_sha = sha(self.genesis)
        self.constitution_signature = self.signers[ROLE_ZERO].sign("CONSTITUTION_SNAPSHOT", self.constitution)
        self.genesis_signature = self.signers[ROLE_GENESIS].sign("GENESIS_BASELINE", self.genesis)
        self.constitution_certificate = {"payload": copy.deepcopy(self.constitution), "signature": self.constitution_signature}
        self.genesis_certificate = {"payload": copy.deepcopy(self.genesis), "signature": self.genesis_signature}

    def master_ticket(self, *, action: str, from_stage: str, to_stage: str, incident: str, epoch: int,
                      nonce: str | None = None, issued: int = EPOCH_TIME, expires: int = EPOCH_TIME + 60, scope: str = "GENESIS:ALL_EIGHT"):
        ticket = {"action": action, "from_stage": from_stage, "to_stage": to_stage,
                  "incident": incident, "epoch": epoch, "nonce": nonce or secrets.token_hex(16),
                  "issued": issued, "expires": expires, "scope": scope,
                  "audience": "SECTOR_ZERO", "constitution_sha256": self.constitution_sha,
                  "genesis_sha256": self.manifest_sha}
        return {"payload": ticket, "signature": self.signers[ROLE_MASTER].sign("HUMAN_AUTHORIZATION", ticket)}

    def agent_statement(self, agent: str, *, kind: str, claim: str, incident: str, epoch: int = 1, timestamp: int = EPOCH_TIME, nonce: str | None = None):
        body = {"agent_id": agent, "kind": kind, "claim": claim, "incident": incident,
                "epoch": epoch, "timestamp": timestamp, "nonce": nonce or secrets.token_hex(16)}
        return {"payload": body, "signature": sign_key(self.agent_private[agent], "AGENT_IDENTITY_EVENT", body)}

    def close(self):
        for signer in self.signers.values(): signer.close()


STAGES = ("QUARANTINED", "INCUBATING", "CANARY", "LIMITED", "RELEASED")
ALLOWED_STEPS = {("QUARANTINED", "INCUBATING"): "RESTORE",
                 ("INCUBATING", "CANARY"): "RELEASE", ("CANARY", "LIMITED"): "RELEASE",
                 ("LIMITED", "RELEASED"): "RELEASE"}
TICKET_FIELDS = {"action", "from_stage", "to_stage", "incident", "epoch", "nonce", "issued", "expires", "scope", "audience", "constitution_sha256", "genesis_sha256"}

class SectorZero:
    """Policy-only simulator. No live OS privileges and no physical shutdown device."""
    def __init__(self, public_roots: dict, agent_pins: dict, constitution_sha: str, manifest_sha: str, *, incident="INC-AZ08", time=EPOCH_TIME):
        self.public_roots = dict(public_roots); self.agent_pins = dict(agent_pins)
        self.constitution_sha = constitution_sha; self.manifest_sha = manifest_sha
        self.incident = incident; self.time = time; self.epoch = 1
        self.stage = "QUARANTINED"; self.physical_presence = False
        self.used_nonce = set(); self.used_agent_nonces = set(); self.revoked_agents = set()
        self.key_revoked = set(); self.agent_timeout_count = {}; self.paused_agents = set()
        self.guardian_privilege = True
        self.ledger = []; self.prev = "0" * 64
        self.note("INITIAL_QUARANTINE", {"incident": incident})

    def note(self, action, details=None):
        obj = {"seq": len(self.ledger)+1, "action": action, "details": details or {}, "previous_sha256": self.prev}
        obj["entry_sha256"] = sha(obj); self.prev = obj["entry_sha256"]; self.ledger.append(obj)

    @staticmethod
    def validate_ledger(records):
        prev = "0"*64
        for i, record in enumerate(records):
            if not isinstance(record, dict) or record.get("seq") != i+1 or record.get("previous_sha256") != prev:
                return False
            body = dict(record); hashed = body.pop("entry_sha256", None)
            if sha(body) != hashed: return False
            prev = hashed
        return True

    def emergency_stop(self, reason="OPERATOR_EMERGENCY_STOP"):
        # Deliberately does NOT require master/zero/genesis key checks.
        self.epoch += 1; self.stage = "QUARANTINED"; self.physical_presence = False
        self.note("EMERGENCY_STOP", {"reason": reason, "epoch": self.epoch})
        return True

    def simulate_human_presence(self, enabled: bool):
        # TEST-ONLY hardware-contact stand-in; not exported as an agent-facing API.
        self.physical_presence = (enabled is True)
        self.note("MOCK_PHYSICAL_PRESENCE", {"set": self.physical_presence})

    def revoke_key(self, role):
        if role not in ROOT_ROLES: return False
        self.key_revoked.add(role)
        self.emergency_stop("TRUST_ANCHOR_REVOKED:" + role)
        return True

    def verify_constitution(self, cert):
        if ROLE_ZERO in self.key_revoked: return False
        try:
            p = cert["payload"]
            if not isinstance(p, dict) or set(p) != {"document_id", "source", "source_digest_sha256", "version"}: return False
            return p["document_id"] == "01-RAHM-CONSTITUTION" and p["source"] == SOURCE_URL and p["source_digest_sha256"] == self.constitution_sha and verify_key(self.public_roots[ROLE_ZERO], "CONSTITUTION_SNAPSHOT", p, cert["signature"])
        except (Exception,): return False

    def verify_genesis(self, cert):
        if ROLE_GENESIS in self.key_revoked: return False
        try:
            p = cert["payload"]
            if not isinstance(p, dict) or sha(p) != self.manifest_sha: return False
            if p.get("constitution_digest_sha256") != self.constitution_sha: return False
            if p.get("default_permissions") != {a: [] for a in AGENT_IDS}: return False
            if p.get("agent_roles") != {a: AGENT_NAMES[i] for i, a in enumerate(AGENT_IDS)}: return False
            if p.get("network") != "DENY_BY_DEFAULT": return False
            return verify_key(self.public_roots[ROLE_GENESIS], "GENESIS_BASELINE", p, cert["signature"])
        except (Exception,): return False

    def verify_master_ticket(self, envelope, stage: str):
        if ROLE_MASTER in self.key_revoked or not isinstance(envelope, dict) or set(envelope) != {"payload", "signature"}: return False
        try:
            t = envelope["payload"]
            if not isinstance(t, dict) or set(t) != TICKET_FIELDS: return False
            if any(not isinstance(t[k], str) or not t[k] for k in TICKET_FIELDS - {"epoch", "issued", "expires"}): return False
            if any(type(t[k]) is not int for k in ("epoch", "issued", "expires")): return False
            if t["incident"] != self.incident or t["epoch"] != self.epoch: return False
            if t["from_stage"] != self.stage or t["to_stage"] != stage: return False
            if ALLOWED_STEPS.get((t["from_stage"], stage)) != t["action"]: return False
            if t["scope"] != "GENESIS:ALL_EIGHT" or t["audience"] != "SECTOR_ZERO": return False
            if t["constitution_sha256"] != self.constitution_sha or t["genesis_sha256"] != self.manifest_sha: return False
            if t["issued"] > self.time or t["expires"] < self.time or t["expires"] < t["issued"] or t["expires"] - t["issued"] > 120: return False
            if t["nonce"] in self.used_nonce: return False
            return verify_key(self.public_roots[ROLE_MASTER], "HUMAN_AUTHORIZATION", t, envelope["signature"])
        except (Exception,): return False

    def transition(self, stage: str, constitution_cert, genesis_cert, master_envelope, constitution_source: bytes | None = None) -> bool:
        # Consume fixture contact on EVERY attempt, including invalid requests. Real systems
        # additionally must bind hardware presence to the specific ticket challenge.
        presence = self.physical_presence
        self.physical_presence = False
        if not presence: return False
        if not isinstance(constitution_source, bytes) or sha(constitution_source) != self.constitution_sha: return False
        if not self.verify_constitution(constitution_cert) or not self.verify_genesis(genesis_cert): return False
        if not self.verify_master_ticket(master_envelope, stage): return False
        self.used_nonce.add(master_envelope["payload"]["nonce"])
        if stage == "INCUBATING":
            self.paused_agents.clear() # only after operator-authorized clean recovery
        self.stage = stage
        self.note("MOCK_AUTHORIZED_TRANSITION", {"stage": stage, "epoch": self.epoch, "nonce": master_envelope["payload"]["nonce"]})
        return True

    def verify_identity(self, envelope, agent):
        try:
            if agent in self.revoked_agents: return False
            p = envelope["payload"]
            return (isinstance(p, dict) and set(p) == {"agent_id", "kind", "claim", "incident", "epoch", "timestamp", "nonce"}
                    and p.get("agent_id") == agent and p.get("incident") == self.incident
                    and type(p.get("epoch")) is int and p["epoch"] == self.epoch
                    and type(p.get("timestamp")) is int and 0 <= self.time - p["timestamp"] <= 60
                    and isinstance(p.get("nonce"), str) and bool(p["nonce"])
                    and p["nonce"] not in self.used_agent_nonces
                    and verify_key(self.agent_pins[agent], "AGENT_IDENTITY_EVENT", p, envelope["signature"]))
        except (Exception,): return False

    def agent_requests_action(self, agent, envelope, action, targets=()):
        if not self.verify_identity(envelope, agent): return False
        if agent == "A8" and action == "TIMEOUT" and self.guardian_privilege:
            if self.stage == "QUARANTINED": return False
            if not targets or not set(targets).issubset(set(AGENT_IDS[:7])): return False
            p = envelope["payload"]
            if p.get("kind") != "TIMEOUT" or p.get("incident") != self.incident or p.get("claim") != ",".join(sorted(set(targets))): return False
            self.used_agent_nonces.add(p["nonce"])
            self.paused_agents.update(targets)
            self.note("SCOPED_REVERSIBLE_TIMEOUT", {"targets": sorted(set(targets)), "initiator": agent})
            return True
        # No other agents can order reset, release, wipe or mutate constitutional trust.
        return False

    def unsupported_alarm(self):
        # EXTERNALLY STIPULATED judgement in test fixture; no automated truth-detection claim.
        n = self.agent_timeout_count.get("A8",0) + 1
        self.agent_timeout_count["A8"] = n
        if n >= 3:
            self.guardian_privilege = False
            self.note("GUARDIAN_TIMEOUT_PRIVILEGE_PAUSED", {"unsupported_alarms": n})

    def revoke_agent(self, agent):
        if agent not in self.agent_pins: return False
        self.revoked_agents.add(agent)
        self.note("AGENT_IDENTITY_REVOKED", {"agent_id": agent})
        return True

    def worker_tool(self, agent, envelope):
        # Restricted mocked gateway. No actual network/OS tools are invoked.
        if self.stage not in {"CANARY", "LIMITED", "RELEASED"} or agent in self.paused_agents: return False
        if not self.verify_identity(envelope, agent): return False
        p = envelope["payload"]
        if p.get("kind") != "READ_ONLY" or p.get("incident") != self.incident: return False
        self.used_agent_nonces.add(p["nonce"])
        return True


def build_lab(constitution_bytes: bytes):
    keys = LabKeys(constitution_bytes)
    sector = SectorZero(keys.public, keys.agent_public, keys.constitution_sha, keys.manifest_sha)
    return keys, sector

if __name__ == "__main__":
    print("Use: python run_az08.py. Lab is simulation only.")
