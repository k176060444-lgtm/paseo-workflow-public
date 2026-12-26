import fs from 'node:fs';
import {p0ReviewCycle,usesBundle} from './p0_bundle.mjs';
import path from 'node:path';
import {TEST_CHECKOUT_STATUS} from './git.mjs';
import { alignmentApprovalDigest, assert, assertP0Summary, GATE_B_LAYERS, LITE_PLAN_REVIEW_PHASES, providerOptions,
  FULL_ROLE_OUTPUT_SCHEMA_VERSION, PROCESS_AUDIT_VERSION, processAuditPhase, reworkEnabled,
  workerCommandPolicy, WORKER_COMMAND_POLICY_VERSION, workerReceiptDifferences, issueFields, parseFullRoleReceipt,
  recoveryEnabled, ROLE_PERMISSIONS, sha256, skipsP0 } from './policy.mjs';
import { bindConfirmation, samePath } from './v3-lite.mjs';

export const LITE_AUDIT_SOURCE = 'V3_DETERMINISTIC_AUDIT';
export const FULL_AUDIT_SOURCE = 'V3_FULL_DETERMINISTIC_AUDIT';
export class LiteAuditRejected extends Error {}

export function dispatchRequest(task, role, cwd, lite, {
  historical=false,legacyWorkerCommands=false,model=task.frozen.roles[role].model,phase=null,
}={}) {
  const {harness}=task.frozen.roles[role];
  const gateB=task.frozen.tests?.gateB??{};
  const commands=role==='tester_gate_b'?(lite?GATE_B_LAYERS.flatMap(layer=>gateB[layer]??[]):Object.values(gateB).flat()):
    task.frozen.tests?.commands??[];
  const full=task.frozen.mode==='V3_FULL'&&!historical;
  const worker=workerCommandPolicy(task,role,{legacy:legacyWorkerCommands||!full||!lite});
  const processAudit=full&&reworkEnabled(task)&&role==='pro_audit'&&processAuditPhase(phase);
  return {role,harness,model,cwd:path.resolve(cwd),soulSha256:task.frozen.souls[role].sha256,
    ...(full?{outputSchemaVersion:processAudit?PROCESS_AUDIT_VERSION:FULL_ROLE_OUTPUT_SCHEMA_VERSION}:{}),
    ...(reworkEnabled(task)?{reworkVersion:1}:{}),
    ...(worker?.windowsBash.length?{workerCommandPolicyVersion:WORKER_COMMAND_POLICY_VERSION}:{}),
    options:providerOptions(role,harness,commands,{lite,fullReadOnly:full,processAudit,workerBash:worker?.bash})};
}

export function recordedDispatchRequest(task, role, cwd, original, model) {
  const version = original.workerCommandPolicyVersion;
  const request = dispatchRequest(task,role,cwd,true,{model,
    historical:original.outputSchemaVersion===undefined,legacyWorkerCommands:version===undefined});
  assert(request.workerCommandPolicyVersion===version,'unknown or inapplicable Worker command policy in receipt');
  return request;
}

function stageAllows(task, role, phase) {
  switch(task.stage) {
    case 'PLANNER': return role==='planner'&&phase==='planner';
    case 'PLAN_DETAIL': return task.frozen.mode==='V3_FULL'
      ? (role==='planner'&&phase==='planner-detail')||(role==='spec_reviewer'&&phase==='workplan-scope-review')
      : LITE_PLAN_REVIEW_PHASES.some(round=>
      (role==='planner'&&phase===round.planner)||(role==='spec_reviewer'&&phase===round.review));
    case 'A_WORKER': return role==='worker'&&[task.aRound,task.aRound+1].some(n=>phase===`A${n}-worker`);
    case 'B_WORKER': return role==='worker_remediation'&&[task.bRound,task.bRound+1].some(n=>phase===`B${n}-worker`);
    case 'A_REVIEW': return ['spec_reviewer','quality_reviewer'].includes(role)&&phase===`A${task.aRound}-review-${role}`;
    case 'B_REVIEW': return ['spec_reviewer','quality_reviewer'].includes(role)&&phase===`B${task.bRound}-review-${role}`;
    case 'A_TEST':
    case 'B_TEST': {
      const gate=task.stage[0], round=task[gate.toLowerCase()+'Round'];
      const test=phase.replace(/-S[a-f0-9]{12}(?=-with-cases$|$)/u,'');
      const base=`${gate}${round}-test`;
      return role===`tester_gate_${gate.toLowerCase()}`&&test===base||
        role==='test_executor'&&[base,base+'-with-cases'].includes(test);
    }
    case 'ARBITRATOR': return role==='arbitrator'&&phase===`B${task.bRound}-arbitrator`;
    case 'P0_INITIAL': return role==='P0'&&phase===p0ReviewCycle(task,`initial-A${task.aRound}`);
    case 'P0_FINAL': return role==='P0'&&phase===p0ReviewCycle(task,`final-B${task.bRound}`);
    default: return false;
  }
}

export function checkTestReceipts(task, store, original, binding, approvedTests) {
  const {tests,sha}=original;
  assert(sha===binding.targetCommit&&tests?.evidenceSource==='LOCAL_TEST_PROCESS'&&
    tests.executionPhase===binding.targetPhase&&Array.isArray(tests.receipts),'invalid local test evidence scope');
  const {checkout}=tests;
  if(checkout){
    const {checkoutPath,commitSha,treeSha,cleanWorktreeBefore,cleanWorktreeAfter,statusBefore,statusAfter}=checkout;
    const expected=path.join(path.dirname(task.worktree),`test-${binding.targetPhase.replace(/-with-cases$/u,'')}`);
    assert(path.isAbsolute(checkoutPath)&&samePath(checkoutPath,expected)&&commitSha===sha&&
      /^[a-f0-9]{40}$/u.test(treeSha),'test checkout receipt is not bound to its isolated path, commit and tree');
    assert([statusBefore,statusAfter].every(status=>status?.code===0&&sha256(status.argv)===sha256(TEST_CHECKOUT_STATUS)),
      'test checkout receipt lacks successful Git status commands');
    assert(cleanWorktreeBefore===true&&statusBefore.stdout===''&&typeof statusAfter.stdout==='string'&&
      cleanWorktreeAfter===(statusAfter.stdout===''),'test checkout receipt has inconsistent clean-worktree assertions');
    const cases=(tests.addedTests??[]).map(({path})=>`?? ${path}\0`).sort().join('');
    const statusEntries=statusAfter.stdout.match(/[^\0]+\0/gu)??[];
    assert(statusAfter.stdout===statusEntries.join('')&&statusEntries.sort().join('')===cases,
      'test checkout status contains changes outside its recorded exam cases');
  }
  const layered=!Array.isArray(approvedTests);
  const commands=layered?GATE_B_LAYERS.flatMap(layer=>approvedTests[layer].map(argv=>({layer,argv}))):
    approvedTests.map(argv=>({layer:undefined,argv}));
  assert(tests.receipts.length>0&&tests.receipts.length<=commands.length,'invalid local test receipt count');
  const logs=tests.receipts.map((receipt,i)=>{
    const {layer,argv}=commands[i];
    assert(receipt.layer===layer&&sha256(receipt.argv)===sha256(argv),'test argv or layer differs from approval');
    const record=store.readEvidenceByDigest(task.id,receipt.logSha256);
    const log=JSON.parse(record.content);
    assert(sha256(log.argv)===sha256(argv)&&log.code===receipt.code&&
      receipt.ok===(log.code===0&&!log.timedOut&&!log.truncated)&&
      (!checkout||log.checkoutPath===checkout.checkoutPath),'test receipt contradicts the original process log');
    assert(receipt.ok||i===tests.receipts.length-1,'unexpected commands after failed local test');
    return {layer:layer??null,code:receipt.code,logSha256:record.sha256};
  });
  const pass=tests.receipts.length===commands.length&&tests.receipts.every(receipt=>receipt.ok);
  assert(tests.pass===pass&&(pass||tests.receipts.at(-1).ok===false),'local test verdict differs from receipts');
  return {commit:sha,pass,logs,...(checkout?{checkoutSha256:sha256(checkout)}:{})};
}

// The Store verifies and hash-binds the local evidence. The daemon receipt records
// requested identity and terminal status; it makes no claim about upstream routing.
export function deterministicAudit({task,store,binding,cwd,observed,approvedTests}) {
  const {targetRole:role,targetPhase:phase,checkpoint,sessionId}=binding;
  assert(task.frozen.mode==='V3_LITE'||task.frozen.mode==='V3_FULL','audit target is not a bridge task');
  assert(stageAllows(task,role,phase),'audit target does not match the bridge checkpoint');
  const full=task.frozen.mode==='V3_FULL';
  const basis=full?store.fullAuditBasis(task):store.liteAuditBasis(task.id);
  const {digest,...frozen}=task.frozen;
  assert(digest===sha256(frozen)&&basis.frozenDigest===digest&&
    sha256(task.frozen.intent)===task.frozen.intentSha256,'frozen config or intent digest mismatch');
  if(!full)bindConfirmation(basis.request,task);
  assert((task.taskSpecSha??null)===basis.specSha256&&
    (task.alignmentSha??null)===basis.alignmentSha256&&
    (task.workPlanSha??null)===basis.workPlanSha256&&
    (task.taskSpec==null||sha256(task.taskSpec)===basis.specSha256)&&
    (task.userAlignment==null||(sha256(task.userAlignment)===basis.alignmentSha256&&
      task.alignmentApprovalSha===alignmentApprovalDigest(task)))&&
    (task.workPlan==null||sha256(task.workPlan)===basis.workPlanSha256),'frozen spec, alignment or work plan digest mismatch');
  assert(binding.targetCommit===(task.currentSha??null),'audit commit does not match frozen task');

  const frozenSeat=task.frozen.roles[role];
  const approved=frozenSeat&&recoveryEnabled(task)?{...frozenSeat,model:store.modelForDispatch(task,role,phase,
    binding.targetDispatchId??binding.plannedDispatchId??null)}:frozenSeat;
  const soul=task.frozen.souls[role];
  const testProcess=role==='test_executor';
  const p0=role==='P0';
  const permission=ROLE_PERMISSIONS[role]??(testProcess?'LOCAL_TEST_PROCESS':
    usesBundle(task)?'AUTHENTICATED_PASEO_P0':'SIGNED_P0');
  if(approved)assert(task.frozen.policy.permissions[role]===permission&&
    approved.harness===binding.approvedHarness&&approved.model===binding.approvedModel&&
    soul?.sha256===binding.approvedSoulSha256&&sha256(soul.text)===soul.sha256,
    'approved role, model, permission or Soul fingerprint mismatch');
  else assert((testProcess||(p0&&!skipsP0(task.frozen)))&&
    [binding.approvedHarness,binding.approvedModel,binding.approvedSoulSha256].every(value=>value===null),
    'unknown or unauthorized audit target');
  assert(binding.approvedTestsSha256===(approvedTests?sha256(approvedTests):null),
    'approved test matrix binding mismatch');

  const plan=['PLANNER','PLAN_DETAIL'].includes(task.stage);
  const expectedCwd=plan?task.frozen.project.repo:testProcess||permission==='TEST_ONLY'?
    path.join(store.dir(task.id),`test-${phase.replace(/-with-cases$/u,'')}`):task.worktree;
  assert(typeof cwd==='string'&&typeof expectedCwd==='string'&&samePath(cwd,expectedCwd)&&
    samePath(cwd,fs.realpathSync(cwd)),'audit workspace outside the approved role boundary');
  const request=approved?dispatchRequest(task,role,cwd,true,{model:approved.model}):null;
  const requestSha256=request?sha256(request):null;
  const bound={approvalSha256:basis.approvalSha256,frozenConfigSha256:digest,
    specSha256:basis.specSha256,workPlanSha256:basis.workPlanSha256,permission,requestSha256,
    ...(full?{gate02Sha256:basis.gate02Sha256,workspaceSha256:sha256(path.resolve(cwd)),
      ledger:store.verify(task.id)}:{})};
  if(checkpoint==='PRE') {
    assert([binding.targetDispatchId,binding.targetAgentId,binding.targetEvidenceSha256].every(value=>value===null),
      'unexpected terminal evidence on PRE');
    return bound;
  }

  const pre=task.history.filter(entry=>entry.role==='pro_audit'&&entry.auditSessionId===sessionId&&
    entry.auditBinding?.checkpoint==='PRE');
  const preBinding={...binding,checkpoint:'PRE',targetDispatchId:null,targetAgentId:null,targetEvidenceSha256:null};
  assert(pre.length===1&&pre[0].verdict==='PASS'&&sha256(pre[0].auditBinding)===sha256(preBinding),
    'Lite POST audit has no matching approved PRE checkpoint');
  const preReceipt=JSON.parse(store.readEvidenceByDigest(task.id,pre[0].evidenceSha256).content);
  assert(sha256(preReceipt.auditBinding)===sha256(preBinding)&&preReceipt.verdict==='PASS',
    'Lite POST audit PRE evidence binding mismatch');
  const legacy=!full&&preReceipt.evidenceSource!==LITE_AUDIT_SOURCE;
  if(full)assert(preReceipt.evidenceSource===FULL_AUDIT_SOURCE&&
    preReceipt.localEvidence.gate02Sha256===bound.gate02Sha256&&
    preReceipt.localEvidence.workspaceSha256===bound.workspaceSha256,'PRE approval or workspace differs from authenticated POST');
  if(!legacy)assert(preReceipt.localEvidence.requestSha256===requestSha256&&
    preReceipt.localEvidence.approvalSha256===basis.approvalSha256&&
    preReceipt.localEvidence.permission===permission,'Lite POST audit PRE permission or approval mismatch');

  const record=store.readEvidenceByDigest(task.id,binding.targetEvidenceSha256);
  const original=JSON.parse(record.content);
  let target;
  if(testProcess) target=checkTestReceipts(task,store,original,binding,approvedTests);
  else if(p0) {
    assert(original.cycle===phase&&original.commit===binding.targetCommit,'P0 audit result scope mismatch');
    assertP0Summary(original,{allowObservations:full});
    if(full)store.verifyFullP0Cycle(task,original);
    const rows=store.dispatches(task.id).filter(row=>row.phase.startsWith(`P0:${phase}:`));
    assert(rows.every(row=>row.state==='TERMINAL'),'P0 result has nonterminal dispatches');
    target={commit:original.commit,terminalDispatches:rows.length,
      ...(usesBundle(task)?{reportSetSha256:sha256(original.reports),bundleManifestSha256:original.bundleManifestSha256}:
        full?{signedReportSetSha256:sha256(original.reports)}:{})};
  } else {
    const dispatch=store.dispatches(task.id).find(row=>row.id===binding.targetDispatchId);
    assert(dispatch?.state==='TERMINAL'&&dispatch.phase===phase&&dispatch.agent_id===binding.targetAgentId&&
      original.dispatchId===dispatch.id&&original.agentId===dispatch.agent_id&&original.role===role&&
      original.phase===phase&&original.verdict===observed?.verdict&&original.evidenceSource==='PASEO_LOCAL_DAEMON',
      'Lite POST audit requires matching terminal local dispatch');
    assert(original.harness===approved.harness&&original.model===approved.model&&original.soulSha256===soul.sha256&&
      (legacy||original.requestSha256===requestSha256&&original.workerCommandPolicyVersion===request.workerCommandPolicyVersion),
      'requested model, Harness, Soul or role permission differs from approval');
    if(full&&original.verdict!=='INVALID_REPLY'){
      assert(original.status==='idle','local execution did not return a terminal result');
      const result=parseFullRoleReceipt(original,role,phase,task.p0Final??task.p0Initial,binding.targetCommit);
      if(reworkEnabled(task)&&result.verdict==='PASS'&&ROLE_PERMISSIONS[role]==='WORKSPACE_WRITE'){
        const commands=workerCommandPolicy(task,role,{legacy:request.workerCommandPolicyVersion===undefined});
        assert(workerReceiptDifferences(commands.argv,result.commandReceipts).length===0,
          'worker PASS lacks frozen prerequisite receipts');
      }
      assert(result.verdict===original.verdict&&result.summary===original.summary&&
        sha256(issueFields(result))===sha256(issueFields(original))&&
        sha256(result.taskSpec??null)===sha256(original.taskSpec??null)&&
        sha256(result.userAlignment??null)===sha256(original.userAlignment??null)&&
        sha256(result.processGap??null)===sha256(original.processGap??null)&&
        sha256(result.commandReceipts??null)===sha256(original.commandReceipts??null)&&
        sha256(result.disputeResolution??null)===sha256(original.disputeResolution??null),'role verdict or documents differ from the raw receipt');
    }
    target={dispatchId:dispatch.id,agentId:dispatch.agent_id,state:dispatch.state,verdict:original.verdict,
      candidateSpecSha256:original.taskSpec?sha256(original.taskSpec):null,
      ...(full?{rawReplySha256:sha256(original.raw)}:{})};
  }
  return {...bound,preEvidenceSha256:pre[0].evidenceSha256,targetEvidenceSha256:record.sha256,target};
}
