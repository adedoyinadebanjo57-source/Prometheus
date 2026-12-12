# SPDX-License-Identifier: AGPL-3.0-only
"""Real local model evaluation through the public CLI; never dispatch target tools.

Uses the documented process-local local-only Ollama recipe from Phase 17.1/17.2.
No model weights are installed, foreign service stopped, or host setting changed.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import time

import yaml

from prometheus.benchmark_v2.adapters import ROOT
from prometheus.benchmark_v2.corpus import load_dataset
from prometheus.benchmark_v2.experiments import atomic_json
from prometheus.benchmark_v2.runner import code_identity,inventory
from prometheus.config import load_app_config
from prometheus.ollama import OllamaClient


def replay_saved_owned_result(destination: Path) -> dict:
    """Reconcile a temporary clone of retained owned evidence, never its source."""
    receipt=json.loads((ROOT/'docs/evaluation/phase17_2-real-operator-2026-12-09.json').read_text())['actual_acceptance']
    source=(ROOT/receipt['fixture_directory']/'review.sqlite3').resolve()
    if not source.is_relative_to((ROOT/'tmp').resolve()):raise ValueError('Owned replay source escaped retained QA artifacts')
    before=hashlib.sha256(source.read_bytes()).hexdigest()
    with sqlite3.connect('file:'+source.as_posix()+'?mode=ro',uri=True) as incoming:
        with sqlite3.connect(destination) as outgoing:incoming.backup(outgoing)
    from prometheus.database import Database
    from prometheus.engagement_ops.cli import select_run
    from prometheus.investigation_flow.reconcile import reconcile_results
    from prometheus.investigation import investigation_view
    with Database(destination) as db:
        run,snapshot=select_run(db)
        with db.transaction() as c:
            requests=c.execute('SELECT COUNT(*) FROM requests').fetchone()[0]
        result=reconcile_results(db,snapshot,run,skills_directory=ROOT/'skills')
        projection=investigation_view(db,snapshot,run,skills_directory=ROOT/'skills',include_manual=True)
        with db.transaction() as c:
            assert c.execute('SELECT COUNT(*) FROM requests').fetchone()[0]==requests
        assert result['new_reconciliations']==0
        assert any(h.investigation_status=='completed_observation' and h.repeat_suppressed for h in projection.hypotheses)
    assert before==hashlib.sha256(source.read_bytes()).hexdigest()
    return {'status':'passed','source_unchanged':True,'new_target_requests':0,'new_reconciliations':0,
        'source':'retained operator-owned Phase 17.2 acceptance','hypothesis_history_available':True}


def run(output: Path,*,smoke_only: bool=False,resume: bool=False) -> dict:
    """Sequential bounded stages, durable stage receipts and explicit failures."""
    output=Path(output).resolve()
    if not output.is_relative_to((ROOT/'tmp').resolve()):raise ValueError('QA artifacts must stay below repository tmp')
    if resume:
        if not (output/'protocol.json').is_file():raise ValueError('No retained QA protocol to resume')
    else:output.mkdir(parents=True,exist_ok=False)
    dataset=load_dataset(ROOT/'evaluation/benchmark_v2');groups=defaultdict(list)
    for key,meta in dataset.metadata.items():groups[meta['family']].append(key)
    families=[ids for ids in groups.values() if len(ids)==3 and dataset.metadata[ids[0]]['split']=='development'
        and dataset.metadata[ids[0]]['category'] in {'xss','idor'}]
    smoke=sorted(families[0])+sorted(families[1])
    ordered=smoke+[c.case_id for split in ('development','validation','holdout')
        for c in dataset.select(split) if c.case_id not in smoke]
    protocol={'dataset':dataset.manifest_hash,'runtime_code_hash':code_identity(),'smoke_cases':smoke,
        'all_ordered_cases':ordered,'holdout_policy':'Frozen before inference; never revise prompts/labels using holdout outputs.'}
    if resume:
        if json.loads((output/'protocol.json').read_text())!=protocol:raise ValueError('QA protocol changed; allocate a new run')
        report=json.loads((output/'acceptance.json').read_text())
    else:
        (output/'protocol.json').write_text(json.dumps(protocol,indent=2)+'\n',encoding='utf-8')
        report={'status':'incomplete','stages':[],'target_operations_executed':0,'independent_reviews_completed':0}
    executable=Path(sys.executable).with_name('prometheus.exe' if os.name=='nt' else 'prometheus')
    cfg=load_app_config();ollama=shutil.which('ollama')
    if not ollama:raise RuntimeError('Existing Ollama executable missing; no installation attempted')
    with OllamaClient(cfg.ollama,timeout_seconds=3) as current:
        if current.health().available and current._request_json('GET','/api/ps').get('models'):
            raise RuntimeError('Another service has resident models; no eviction attempted')
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    cfg=cfg.model_copy(update={'ollama':cfg.ollama.model_copy(update={'base_url':f'http://127.0.0.1:{port}'})})
    attempt=1+len(list(output.glob('ollama-*.log')))
    home=output/f'local-config-{attempt}';(home/'config').mkdir(parents=True)
    (home/'config/app.yaml').write_text(yaml.safe_dump(cfg.model_dump(mode='json')),encoding='utf-8')
    environment=dict(os.environ,PROMETHEUS_HOME=str(home),PYTHONIOENCODING='utf-8',PYTHONUNBUFFERED='1')
    child_env=dict(os.environ,OLLAMA_HOST=f'127.0.0.1:{port}',OLLAMA_NO_CLOUD='1',OLLAMA_NOPRUNE='1')
    log_path=output/f'ollama-{attempt}.log';started=time.perf_counter()
    def checkpoint():atomic_json(output/'acceptance.json',report)
    def invoke(stage,args,*,case_budget=1,allow_recorded_errors=False):
        if any(s['stage']==stage and s.get('recorded') for s in report['stages']):return
        number=1+sum(s['stage']==stage for s in report['stages']);path=output/f'{stage}-{number}.log'
        before=time.perf_counter()
        with path.open('x',encoding='utf-8') as log:
            result=subprocess.run([str(executable),*args],cwd=ROOT,env=environment,stdout=log,
                stderr=subprocess.STDOUT,timeout=max(240,case_budget*cfg.ollama.timeout_seconds+300),check=False)
        record={'stage':stage,'exit_code':result.returncode,'seconds':time.perf_counter()-before,'recorded':False}
        if result.returncode not in ({0,2} if allow_recorded_errors else {0}):
            report['stages'].append(record);checkpoint();raise ValueError(f'{stage} failed outside the benchmark result contract')
        record['recorded']=True;report['stages'].append(record);checkpoint()
    common=['--dataset',str(dataset.root)]
    def model_run(name,*,role='primary',cases=smoke,mode='integrated',rag=False,limit=None,resume_run=False):
        directory=output/name
        args=['benchmark-v2','run',*common,'--output',str(directory),'--role',role,
            '--split','all','--mode',mode]
        for key in cases:args+=['--case',key]
        if rag:args+=['--rag']
        if limit:args+=['--maximum-cases',str(limit)]
        if resume_run or (directory/'identity.json').exists():args+=['--resume']
        stage=name+('-smoke' if limit else '-resume' if resume_run else '')
        invoke(stage,args,case_budget=limit or len(cases),allow_recorded_errors=True)
        state_path=directory/'state.json'
        if not state_path.exists():raise ValueError(f'{name} produced no durable experiment state; inspect stage log')
        state=json.loads(state_path.read_text());reports=sorted(directory.glob('report-*/report.json'))
        if not reports:raise ValueError(f'{name} produced no scored report')
        result=json.loads(reports[-1].read_text())
        report.setdefault('experiments',{})[stage]={'attempted':result['attempted'],'valid':result['completed_valid'],
            'schema_invalid':result['schema_invalid'],'timeouts':result['timeouts'],'model_errors':result['model_errors'],
            'not_executed':result['not_executed'],'state':state['status'],'report':reports[-1].relative_to(ROOT).as_posix()}
        checkpoint()
        if state['status']=='failed' or result['attempted']<(limit or len(cases)):
            raise ValueError(f'{name} ended before its declared bounded case set completed')
    checkpoint()
    with log_path.open('x',encoding='utf-8') as log:
        process=subprocess.Popen([ollama,'serve'],env=child_env,stdout=log,stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
        report['owned_server_pid']=process.pid
        try:
            deadline=time.perf_counter()+30;ready=False
            with OllamaClient(cfg.ollama,timeout_seconds=1) as client:
                while time.perf_counter()<deadline:
                    if process.poll() is not None:raise RuntimeError('Owned Ollama exited before readiness')
                    if client.health().available:ready=True;break
                    time.sleep(.25)
            if not ready:raise RuntimeError('Owned local model service did not become ready')
            startup=log_path.read_text(encoding='utf-8')
            if f'Listening on 127.0.0.1:{port}' not in startup or 'Ollama cloud disabled: true' not in startup:
                raise RuntimeError('Owned local-only configuration could not be attributed')
            with OllamaClient(cfg.ollama) as client:installed=inventory(client,cfg)
            report.update(installed_models=installed,owned_local_only_configuration_confirmed=True,
                new_models_downloaded=False,persistent_settings_changed=False,existing_service_stopped=False)
            invoke('audit',['benchmark-v2','audit',*common])
            model_run('primary-full',cases=ordered,limit=6)
            if not smoke_only:
                model_run('primary-full',cases=ordered,resume_run=True)
                for role in ('fallback','comparison'):
                    if getattr(cfg.models.chat,role) not in installed['models']:
                        report.setdefault('unavailable_roles',[]).append(role);continue
                    model_run(role,role=role)
                model_run('primary-raw',mode='raw')
                if cfg.models.embeddings.model in installed['models']:model_run('primary-rag',rag=True)
                else:report['rag_status']='embedding model unavailable; not downloaded'
                model_run('primary-repeat',cases=smoke[:3])
                runs=[output/'primary-full']+[output/role for role in ('fallback','comparison') if (output/role/'identity.json').exists()]
                comparison=['benchmark-v2','compare',*common,'--output',str(output/'matched-comparison')]
                for path in runs:comparison+=['--run',str(path)]
                for key in smoke:comparison+=['--case',key]
                if len(runs)>1:invoke('matched-comparison',comparison)
                ablation=['benchmark-v2','compare',*common,'--ablation','--output',str(output/'context-ablation')]
                for path in [output/'primary-full',output/'primary-raw']+([output/'primary-rag'] if (output/'primary-rag/identity.json').exists() else []):
                    ablation+=['--run',str(path)]
                for key in smoke:ablation+=['--case',key]
                invoke('context-ablation',ablation)
                try:report['saved_result_replay']=replay_saved_owned_result(output/f'owned-ledger-replay-{attempt}.sqlite3')
                except (ValueError,OSError,AssertionError) as exc:
                    report['saved_result_replay']={'status':'unverified','error_category':type(exc).__name__,
                        'limitation':'Retained frozen snapshot requires investigation; source not modified.'}
            with OllamaClient(cfg.ollama,timeout_seconds=10) as client:
                report['final_loaded_models']=client._request_json('GET','/api/ps').get('models')
            if report['final_loaded_models']!=[]:raise RuntimeError('Model cleanup was not confirmed')
            if process.poll() is not None:raise RuntimeError('Owned service exited during acceptance')
            report['status']='smoke_completed' if smoke_only else 'completed_provisional'
        except BaseException as exc:
            report.update(status='failed',error_category=type(exc).__name__,error=str(exc)[:300]);raise
        finally:
            if process.poll() is None:
                process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
            report['owned_service_exit_code_after_requested_termination']=process.returncode
            report['elapsed_seconds_this_invocation']=time.perf_counter()-started;checkpoint()
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--smoke-only',action='store_true');parser.add_argument('--resume',action='store_true')
    args=parser.parse_args();print(json.dumps(run(args.output,smoke_only=args.smoke_only,resume=args.resume),indent=2))
