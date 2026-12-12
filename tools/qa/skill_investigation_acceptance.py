# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-controlled header-observation branch of skill_review_e2e, not an executor."""
from __future__ import annotations

import json
import time
from urllib.parse import urlsplit

from prometheus.database import Database
from prometheus.engagement_ops.state import EngagementStore,digest
from prometheus.findings import FindingAsset,FindingClaim,FindingConfidence,FindingLedger,FindingRecord
from prometheus.investigation import investigation_view
from prometheus.investigation_flow.compatibility import recorded_arguments
from prometheus.skills import SkillLoader
from prometheus.validators import HeaderSecurityObservationValidator
from prometheus.workflow import ApprovalWorkflow,WorkflowError


def demonstrate(database_path,snapshot,run_id,root,repository,invoke,*,with_model,requests_before):
    """Use public review/link/reconcile/status CLI and existing manual workflow API."""
    common=['--database',str(database_path),'--skills-directory',str(repository/'skills')]
    review=json.loads(invoke('operator_skill_review',['assessment','skill-review',*common,
        '--save','--refresh-inventory','--include-manual','--json']))
    row=next(r for r in review['recommendations'] if r['skill_id']=='security-misconfiguration')
    question=digest((run_id,snapshot.scope_hash,row['endpoint_id'],row['skill_id']))
    command=['assessment','investigations',*common,'--include-manual',
        '--hypothesis',question,'--json']
    first=json.loads(invoke('operator_plan',command+(['--with-model'] if with_model else [])))
    assert len(first['hypotheses'])==1 and first['hypotheses'][0]['recommended']
    assert first['execution_authorized'] is False
    if with_model:
        assert first['model_review']['proposal']['decision']=='review'
        assert first['model_review']['proposal']['hypothesis_ids']==[question]
    with Database(database_path) as db:
        projection=investigation_view(db,snapshot,run_id,include_manual=True)
        h=next(h for h in projection.hypotheses if h.hypothesis_id==question)
        arguments=recorded_arguments(db,snapshot,h)
        assert arguments and snapshot.check_url(arguments['target_url'])
        target=urlsplit(arguments['target_url'])
        skill=SkillLoader(repository/'skills').load(h.skill_id)
        # Explicit QA operator decision: the recommendation itself never creates
        # a finding, preview, approval or request in production application code.
        finding=FindingRecord(run_id=run_id,program_id=snapshot.program.program_id,scope_hash=snapshot.scope_hash,
            title='Operator review of recorded response headers',vulnerability_type=skill.vulnerability_type,
            asset=FindingAsset(host=target.hostname,path=target.path),status='candidate',
            confidence=FindingConfidence(label='low',score=0.1,rationale='Metadata observation only.'),
            claims=(FindingClaim(claim_id='metadata-review',text='Response headers can be recorded for operator review.',
                evidence_ids=h.evidence_ids,epistemic_state='inferred'),),evidence_ids=h.evidence_ids,
            summary='No vulnerability is asserted; operator chooses the existing header observation.',
            impact_summary='No impact demonstrated.',skill_id=skill.skill_id,skill_version=skill.version,skill_hash=skill.sha256)
        FindingLedger(db).add(finding)
        flow=ApprovalWorkflow(db,validator=HeaderSecurityObservationValidator())
        preview=flow.propose(snapshot,finding_id=finding.finding_id,method=arguments['method'],
            target_url=arguments['target_url'],purpose='Observe owned response metadata.',
            expected_impact='Read-only HTTP request.',risk='Owned fixture, no state changes.',evidence_plan=('request','response'))
        with db.transaction() as c:
            assert c.execute('SELECT status FROM workflow_actions WHERE action_id=?',(preview.action_id,)).fetchone()[0]=='awaiting_approval'
            assert c.execute('SELECT COUNT(*) FROM requests').fetchone()[0]==requests_before
    link=['assessment','investigation-link',*common,'--hypothesis',question,
        '--action',preview.action_id,'--operator','owned-qa','--rationale','Explicitly review this exact header observation.','--json']
    if with_model:link+=['--cycle',first['model_review']['cycle_id']]
    linked=json.loads(invoke('operator_link',link))
    assert linked['action_hash']==preview.action_hash
    with Database(database_path) as db:
        flow=ApprovalWorkflow(db,validator=HeaderSecurityObservationValidator())
        with db.transaction() as c:
            assert c.execute('SELECT status FROM workflow_actions WHERE action_id=?',(preview.action_id,)).fetchone()[0]=='awaiting_approval'
        # This is the existing operator workflow, separate from all model calls
        # and the reconciler. Its exact approval/scope/budget checks remain intact.
        approval=flow.approve(preview.action_id,operator_identity_label='owned-qa',rationale='Approve owned benign header request.')
        before=time.perf_counter()
        result=flow.execute(preview.action_id,approval,snapshot=snapshot,operator_identity_label='owned-qa')
        validator_seconds=time.perf_counter()-before
        assert result.status=='test_attempted' and result.response_status==200 and len(result.evidence_ids)==2
        try:
            flow.execute(preview.action_id,approval,snapshot=snapshot)
        except WorkflowError:
            duplicate_prevented=True
        else:raise AssertionError('Completed workflow action executed again')
    reconciled=json.loads(invoke('operator_reconcile',['assessment','investigation-reconcile',*common,'--json']))
    assert reconciled['new_reconciliations']==1
    assert reconciled['outcomes'][0]['investigation_status']=='completed_observation'
    assert set(reconciled['outcomes'][0]['evidence_ids'])==set(result.evidence_ids)
    subsequent=json.loads(invoke('operator_replan',command+(['--with-model'] if with_model else [])))
    updated=subsequent['hypotheses'][0]
    assert updated['investigation_status']=='completed_observation' and updated['repeat_suppressed'] and not updated['recommended']
    if with_model:assert subsequent['model_review']['proposal']['decision']=='stop'
    duplicate=json.loads(invoke('operator_reconcile_restart',['assessment','investigation-reconcile',*common,'--json']))
    assert duplicate['new_reconciliations']==0
    summary=invoke('operator_summary',['assessment','investigations',*common,'--include-manual','--hypothesis',question])
    assert 'completed_observation' in summary and 'repeat suppressed: True' in summary
    invoke('operator_state',['assessment','state','--database',str(database_path)])
    with Database(database_path) as db:
        EngagementStore(db,snapshot).refresh(run_id)
        with db.transaction() as c:
            assert c.execute('SELECT COUNT(*) FROM requests').fetchone()[0]==requests_before+1
            assert c.execute("SELECT COUNT(*) FROM findings WHERE status='verified'").fetchone()[0]==0
            assert c.execute('SELECT COUNT(*) FROM planner_steps').fetchone()[0]==0
            assert not c.execute('PRAGMA foreign_key_check').fetchall()
            evidence=[json.loads(r[0]) for r in c.execute('SELECT record_json FROM evidence WHERE request_id=?',(result.request_id,))]
        assert {e['kind'] for e in evidence}=={'http_request','http_response'}
        db.transition_assessment(run_id,snapshot,transition='stop',operator_identity_label='owned-qa',rationale='Operator acceptance complete.')
    stopped=json.loads(invoke('operator_stopped_link',link,expected=2))
    assert stopped['status']=='failed'
    return {'status':'passed','scope':'owned loopback, operator-controlled response-header observation',
        'real_model':with_model,'model_reviews':[first['model_review'],subsequent['model_review']],
        'hypothesis_id':question,'selected_skill':h.skill_id,'skill_hash':h.skill_hash,'request_count':requests_before+1,
        'operator_initiated_tool_calls':1,'autonomous_tool_calls':0,'validator_seconds':validator_seconds,
        'capability':preview.validator_id,'action_id':preview.action_id,'request_id':result.request_id,
        'evidence_ids':list(result.evidence_ids),'response_hash':next(e['content_hash'] for e in evidence if e['kind']=='http_response'),
        'reconciliation':reconciled,'duplicate_reconciliation_new_records':duplicate['new_reconciliations'],
        'duplicate_action_prevented':duplicate_prevented,'restart_persistence':True,'findings_verified':0,
        'limitations':['Operator-controlled metadata observation; no autonomous vulnerability validation.',
            'Deterministic compatibility does not authorize execution. Independent review remains 0/12.',
            'Populated BGE retrieval is a retained Phase 17.1 result; this branch tests Qwen planning only.']}
