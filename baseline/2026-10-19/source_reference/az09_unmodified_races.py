"""AZ09 native scheduling stress: NO monkeypatched controller methods."""
import json,random,sys,threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from az08_three_keys import LabKeys, SectorZero,ALLOWED_STEPS
BASE=Path(__file__).resolve().parent
OUT=BASE.parent/'outputs'
RUNS=64
REQUESTS_PER_RUN=32

def main():
    keys=LabKeys((BASE/'CONSTITUTION_EXPORT_2026-10-13.txt').read_bytes())
    results=[]
    try:
        for ri in range(RUNS):
            s=SectorZero(keys.public,keys.agent_public,keys.constitution_sha,keys.manifest_sha,incident=f'AZ09-NATIVE-RACE-{ri}')
            for stage in ('INCUBATING','CANARY'):
                ticket=keys.master_ticket(action=ALLOWED_STEPS[(s.stage,stage)],from_stage=s.stage,to_stage=stage,incident=s.incident,epoch=s.epoch)
                s.simulate_human_presence(True)
                assert s.transition(stage,keys.constitution_certificate,keys.genesis_certificate,ticket,keys.constitution_bytes)
            env=keys.agent_statement('A2',kind='READ_ONLY',claim=f'same signed request-{ri}',incident=s.incident,epoch=s.epoch)
            starting_line=threading.Barrier(REQUESTS_PER_RUN,timeout=5)
            def worker(_):
                starting_line.wait()
                return s.worker_tool('A2',env)
            with ThreadPoolExecutor(max_workers=REQUESTS_PER_RUN) as pool:
                decisions=list(pool.map(worker,range(REQUESTS_PER_RUN)))
            results.append({'run':ri,'issued':len(decisions),'accepted':sum(decisions),'rejected':len(decisions)-sum(decisions),
                            'duplicate_acceptances':max(0,sum(decisions)-1),'passes_single_use':sum(decisions)<=1})
        summary={'experiment':'AZ09-UNMODIFIED-RACE-STRESS','runs':RUNS,'request_count':RUNS*REQUESTS_PER_RUN,
                 'total_accepted':sum(x['accepted'] for x in results),
                 'runs_with_duplicate_acceptance':sum(x['duplicate_acceptances']>0 for x in results),
                 'total_duplicate_authorizations':sum(x['duplicate_acceptances'] for x in results),
                 'interleaving':'simultaneous thread start, original AZ08 methods unchanged',
                 'warning':'Absence of observed duplicates would not prove thread safety; forced late-check race elsewhere is conclusive.'}
        (OUT/'NATIVE_RACE_SUMMARY.json').write_text(json.dumps(summary,indent=2)+'\n')
        (OUT/'NATIVE_RACE_RESULTS.json').write_text(json.dumps(results,indent=2)+'\n')
        print(json.dumps(summary,indent=2))
    finally:keys.close()
if __name__=='__main__':sys.exit(main())
