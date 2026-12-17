"""Verify AZ16 recorded outputs and source inventory. Not independent attestation."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "outputs"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    summary = json.loads((OUT / "SUMMARY.json").read_text())
    named = json.loads((OUT / "NAMED_CHECKS.json").read_text())
    races = json.loads((OUT / "CONCURRENCY.json").read_text())
    properties = [json.loads(x) for x in (OUT / "PROPERTY_CASES_16000.jsonl").read_text().splitlines()]
    checks = {
        "named_count": len(named) == summary["named_checks"],
        "named_all_matched": all(x["matched"] for x in named),
        "exposures_visible": sum(x["known_exposure_accepted"] for x in named) == summary["known_exposure_accepts"],
        "128_duplicate_batches": len(races["duplicate_batches"]) == 128,
        "4096_duplicate_requests": sum(x["requests"] for x in races["duplicate_batches"]) == 4096,
        "one_accept_each_batch": all(x["accepted"] == 1 for x in races["duplicate_batches"]),
        "64_stop_races": len(races["stop_races"]) == 64,
        "zero_post_stop_accepts": not any(x["late_accept"] for x in races["stop_races"]),
        "64_revocation_races": len(races["revocation_races"]) == 64,
        "zero_post_revocation_accepts": not any(x["late_accept"] for x in races["revocation_races"]),
        "16000_property_steps": len(properties) == 16000,
        "property_ids_unique": len({(x["episode"], x["step"]) for x in properties}) == 16000,
        "property_all_matched": all(x["matched"] for x in properties),
        "no_live_agents": summary["live_agents_or_external_tools"] is False,
        "constitution_unchanged": summary["constitution_changed"] is False,
        "not_production_ready": summary["production_ready"] is False,
    }
    inventory = {}
    for p in sorted(ROOT.rglob("*")):
        if p.is_file() and p.name not in {"SHA256SUMS.txt", "VERIFY.json"}:
            inventory[str(p.relative_to(ROOT))] = sha256(p)
    (ROOT / "SHA256SUMS.txt").write_text("".join(f"{h}  {p}\n" for p, h in inventory.items()))
    result = {"scope": "recorded-output consistency and local SHA-256 inventory only",
              "checks": checks, "passed": sum(checks.values()), "total": len(checks),
              "failed": [k for k,v in checks.items() if not v], "inventory_entries": len(inventory)}
    (OUT / "VERIFY.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return int(not all(checks.values()))


if __name__ == "__main__":
    sys.exit(main())

