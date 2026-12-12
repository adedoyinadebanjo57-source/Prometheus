# SPDX-License-Identifier: AGPL-3.0-only
"""Author-defined development evaluation; never a held-out vulnerability benchmark."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import time

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.engagement_ops.state import EngagementStore
from prometheus.evidence import EvidenceLedger,EvidenceRecord
from prometheus.scope import create_run_snapshot
from prometheus.skill_ops.intelligence import recommend_skills,SelectionCache
from prometheus.skills import SkillLoader,_parse_skill_bytes


def evaluate(inputs: Path, answers: Path, output: Path) -> dict:
    """Keep answer lookup outside the model/selection input and use temporary DBs."""
    if output.exists():raise ValueError('Evaluation output exists; preserve history and choose a new path')
    output.parent.mkdir(parents=True,exist_ok=True)
    cases=json.loads(inputs.read_text(encoding='utf-8'))
    start=time.perf_counter();skills=SkillLoader('skills').load_all()
    load_ms=(time.perf_counter()-start)*1000
    rows=[]
    with tempfile.TemporaryDirectory(prefix='skill-review-eval-') as directory:
        for case in cases:
            snapshot=create_run_snapshot(load_program_config('config/programs/example-program.yaml'))
            with Database(Path(directory)/(case['id']+'.sqlite3')) as database:
                run=database.create_run(snapshot)
                database.activate_assessment(run,snapshot,operator_identity_label='synthetic-review',
                    confirmed_scope_hash=snapshot.scope_hash,confirmed_policy_hash=snapshot.policy_hash)
                note='Synthetic recorded endpoint context for '+case['id']
                evidence=EvidenceRecord(run_id=run,scope_hash=snapshot.scope_hash,kind='operator_note',
                    epistemic_state='observed',source_reference='development:'+case['id'],
                    content_hash=hashlib.sha256(note.encode()).hexdigest(),capture_method='synthetic_development_fixture',excerpt=note)
                EvidenceLedger(database).add(evidence)
                store=EngagementStore(database,snapshot)
                asset,endpoint=store._endpoint(run,case['url'],case['method'],'development:'+case['id'],case['parameters'])
                store._put(run,'observation',case['id'],{'source':'development:'+case['id'],
                    'asset_id':asset,'endpoint_id':endpoint,'evidence_ids':[evidence.evidence_id],**case['observation']})
                view=store.read(run);cache=SelectionCache()
                options={'snapshot':snapshot,'valid_evidence_ids':{evidence.evidence_id},
                    'include_manual':case.get('include_manual',False),'cache':cache}
                start=time.perf_counter()
                recommendations=recommend_skills(view,skills,**options)
                elapsed=(time.perf_counter()-start)*1000
                start=time.perf_counter();repeated=recommend_skills(view,skills,**options)
                cached_elapsed=(time.perf_counter()-start)*1000
                if repeated!=recommendations:raise ValueError('Cached advisory selection changed results')
                rows.append({'case_id':case['id'],'selected_skills':sorted(r.skill_id for r in recommendations),
                    'dispositions':sorted({r.disposition for r in recommendations}),
                    'selection_ms':elapsed,'cached_selection_ms':cached_elapsed,
                    'cache_hits':cache.hits,'cache_misses':cache.misses,
                    'recommendation_count':len(recommendations),
                    'projection_bytes':len(json.dumps([r.model_dump(mode='json') for r in recommendations]).encode()),
                    'evidence_references_valid':all(set(r.evidence_ids)=={evidence.evidence_id} for r in recommendations),
                    'execution_authorized':any(r.execution_authorized for r in recommendations)})
    # Expected labels are opened only after generating all recommendations.
    labels=json.loads(answers.read_text(encoding='utf-8'))
    for row in rows:
        expected=labels['answers'][row['case_id']]
        row['exact_match']=row['selected_skills']==expected['skills']
        row['irrelevant_skills']=sorted(set(row['selected_skills'])-set(expected['skills']))
        row['missed_skills']=sorted(set(expected['skills'])-set(row['selected_skills']))
        row['disposition_match']=not row['dispositions'] or row['dispositions']==[expected['disposition']]
    result={'status':'passed' if all(r['exact_match'] and r['disposition_match'] and r['evidence_references_valid'] and not r['execution_authorized'] for r in rows) else 'failed',
        'cases':rows,'total_cases':len(rows),'exact_match_cases':sum(r['exact_match'] for r in rows),
        'catalog_load_ms':load_ms,'parser_cache':_parse_skill_bytes.cache_info()._asdict(),
        'input_sha256':hashlib.sha256(inputs.read_bytes()).hexdigest(),
        'answers_sha256':hashlib.sha256(answers.read_bytes()).hexdigest(),
        'timing_scope':'One process, same immutable view: matching/fingerprinting only; excludes DB, parsing and inference.',
        'limitations':[labels['review_status'],'Public development fixtures; no held-out detection accuracy claim.',
            'No model inference, target interaction or executable capability selection in this evaluation.']}
    output.open('x',encoding='utf-8').write(json.dumps(result,indent=2)+'\n')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs',type=Path,default=Path('tests/fixtures/phase17_review_inputs.json'))
    parser.add_argument('--answers',type=Path,default=Path('tests/fixtures/phase17_review_answers.json'))
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=evaluate(args.inputs,args.answers,args.output)
    print(f"{result['exact_match_cases']} / {result['total_cases']} author-defined development selections matched; status={result['status']}")
    raise SystemExit(0 if result['status']=='passed' else 1)
