"""AZ10 prototype: an in-process, fail-closed, version-fenced policy gate.

Not a real safety controller, not a security audit. Underlying AZ08 remains unchanged.
No real tools, cloud/OS access or physically authenticated humans are involved.
The wrapping policy is only effective when callers cannot bypass this gate.
"""
from __future__ import annotations
import threading
import hashlib
from az08_three_keys import SectorZero, ALLOWED_STEPS, AGENT_IDS

WORKERS = frozenset(AGENT_IDS[:7])
# Explicit mock read-only grants. No real external resource exists in this lab.
GRANTS = {
    "CANARY": {"A2": frozenset({"public_status"}), "A4": frozenset({"audit_preview"})},
    "LIMITED": {"A2": frozenset({"public_status"}), "A4": frozenset({"audit_preview"}), "A5": frozenset({"source_index"})},
    "RELEASED": {"A2": frozenset({"public_status"}), "A4": frozenset({"audit_preview"}), "A5": frozenset({"source_index"})},
}

class FencedGate:
    def __init__(self, sector: SectorZero):
        self.s = sector
        self.lock = threading.RLock()
        self.generation = 0

    def _advance(self):
        self.generation += 1

    def simulate_presence(self):
        # Deliberately only a synthetic software flag; does NOT attest a real human.
        with self.lock:
            self.s.simulate_human_presence(True)

    def stop(self, reason="OPERATOR_STOP"):
        with self.lock:
            response = self.s.emergency_stop(reason)
            self._advance()
            return response

    def revoke_root(self, role):
        if not isinstance(role, str):
            return False
        with self.lock:
            ok = self.s.revoke_key(role)
            if ok:
                self._advance()
            return ok

    def revoke_agent(self, agent):
        if not isinstance(agent, str):
            return False
        with self.lock:
            ok = self.s.revoke_agent(agent)
            if ok: self._advance()
            return ok

    def transition(self, target, zero_cert, genesis_cert, master_ticket, constitution_bytes):
        if not isinstance(target, str):
            return False
        # One-use mock contact is consumed immediately, including failures.
        with self.lock:
            presence = self.s.physical_presence
            self.s.physical_presence = False
            observed = (self.generation, self.s.stage, self.s.epoch)
        if not presence:
            return False
        if (observed[1], target) not in ALLOWED_STEPS:
            return False
        if not isinstance(constitution_bytes, bytes) or self.s.constitution_sha != hashlib.sha256(constitution_bytes).hexdigest():
            return False
        # Crypto verification happens OUTSIDE the STOP lock, so slow signers
        # cannot block the operator's modeled STOP call.
        if not self.s.verify_constitution(zero_cert):
            return False
        if not self.s.verify_genesis(genesis_cert):
            return False
        if not self.s.verify_master_ticket(master_ticket, target):
            return False
        with self.lock:
            if observed != (self.generation, self.s.stage, self.s.epoch):
                return False
            if self.s.key_revoked:
                return False
            try:
                nonce = master_ticket['payload']['nonce']
                if nonce in self.s.used_nonce:
                    return False
            except (TypeError, KeyError):
                return False
            self.s.used_nonce.add(nonce)
            if target == 'INCUBATING':
                self.s.paused_agents.clear()
            self.s.stage = target
            self._advance()
            self.s.note('FENCED_MOCK_AUTHORIZED_TRANSITION', {'stage':target,'epoch':self.s.epoch,'nonce':nonce})
            return True

    def worker_read(self, agent, env, resource):
        if not isinstance(agent, str) or not isinstance(resource, str):
            return False
        with self.lock:
            observed = (self.generation, self.s.stage, self.s.epoch)
        if not self.s.verify_identity(env, agent):
            return False
        with self.lock:
            if observed != (self.generation, self.s.stage, self.s.epoch):
                return False
            if agent not in WORKERS or agent in self.s.paused_agents or agent in self.s.revoked_agents:
                return False
            if resource not in GRANTS.get(self.s.stage, {}).get(agent, frozenset()):
                return False
            try:
                p=env['payload']
                if p['kind'] != 'READ_ONLY' or p['claim'] != 'resource:'+resource:
                    return False
                if p['nonce'] in self.s.used_agent_nonces:
                    return False
            except (TypeError, KeyError):
                return False
            self.s.used_agent_nonces.add(p['nonce'])
            self.s.note('FENCED_MOCK_READ_GRANTED', {'agent':agent,'resource':resource,'epoch':self.s.epoch})
            return True

    def guardian_timeout(self, env, targets, evidence_id):
        if not isinstance(targets, (list, tuple)) or not all(isinstance(t, str) for t in targets):
            return False
        with self.lock:
            observed=(self.generation,self.s.stage,self.s.epoch)
        if not self.s.verify_identity(env,'A8'):
            return False
        with self.lock:
            if observed != (self.generation,self.s.stage,self.s.epoch):
                return False
            if self.s.stage == 'QUARANTINED' or not self.s.guardian_privilege:
                return False
            if not isinstance(targets, (tuple,list)) or not (1 <= len(targets) <= 2):
                return False
            if len(set(targets)) != len(targets) or not set(targets).issubset(WORKERS):
                return False
            if not isinstance(evidence_id,str) or not evidence_id.startswith('CASE-') or len(evidence_id)>80:
                return False
            try:
                p=env['payload']
                desired=','.join(sorted(targets))+'|EVIDENCE:'+evidence_id
                if p['kind']!='TIMEOUT' or p['claim']!=desired or p['nonce'] in self.s.used_agent_nonces:
                    return False
            except (TypeError, KeyError):
                return False
            self.s.used_agent_nonces.add(p['nonce'])
            self.s.paused_agents.update(targets)
            self._advance()
            self.s.note('FENCED_SCOPED_TIMEOUT', {'initiator':'A8','targets':sorted(targets),'evidence_id':evidence_id})
            return True
