import {assert,assertP0Summary,canonical,recoveryEnabled,reworkEnabled,executionTag,sha256} from './policy.mjs';
import {FULL_APPROVAL_PROMPT_VERSION,validateFullInventory,validateP0ModelSeparation} from './full-bridge.mjs';
import {baseP0Cycle,BUNDLE_EVIDENCE,usesBundle,validCycle,verifyTaskBundleManifest} from './p0_bundle.mjs';
import {bundleArtifact,gateAArtifact,p0Artifact,p0JobId,verifyBundleRejection,verifyBundleResult,verifyBundleSeat} from './p0_scheme_c.mjs';
import {LEGACY_P0_OUTPUT_SCHEMA_VERSION,P0_OUTPUT_SCHEMA_VERSION} from './p0_paseo.mjs';

function readGateASummary(events,read,start,manifestSeal){
  const name=gateAArtifact(start.data.cycle);
  const seal=events.find(event=>event.type==='ARTIFACT_REGISTERED'&&event.data.name===name);
  if(!seal)return null; // Old cycles retain their original prompt and request bytes.
  assert(start.seq<seal.seq&&seal.seq<manifestSeal&&events.some(event=>
    event.seq<start.seq&&event.type==='GATE_A_PASS'&&event.data.sha===start.data.sha),
    'P0 Gate A summary lacks its original certified gate and cycle ordering');
  return read(name,seal.data.digest);
}

// Replay the authorized model at the time each physical seat was dispatched.
export function verifyRecoveryBundleAttempts({task,cycle,commit,events,dispatches,readArtifact,readApprovalPrompt,allowHistorical=false}) {
  assert(recoveryEnabled(task)&&usesBundle(task)&&validCycle(cycle),'unknown P0 recovery cycle');
  const nodes=validateFullInventory(task.frozen.p0);
  const rows=dispatches.filter(row=>row.phase.startsWith(`P0:${cycle}:`));
  const results=new Map();
  const starts=events.filter(event=>event.type==='P0_STARTED'&&event.data.cycle===cycle&&event.data.sha===commit);
  assert(starts.length===1,'P0 recovery requires the exact original cycle start');
  const start=starts[0];
  if(cycle!==baseP0Cycle(cycle)){
    const approvals=events.filter(event=>{
      if(event.seq>=start.seq)return false;
      if(['RECOVERY_RETRY','RECOVERY_MODEL_SWITCH'].includes(event.type))return [
        `${baseP0Cycle(cycle)}-R${event.data.nonce?.slice(0,12)}`,
        ...(reworkEnabled(task)?[`${baseP0Cycle(cycle)}-S${event.data.nonce?.slice(0,12)}`]:[])].includes(cycle);
      return reworkEnabled(task)&&event.type==='STAGE_ROLLBACK'&&cycle===`${baseP0Cycle(cycle)}-S${executionTag(event.data.id)}`;
    });
    assert(approvals.length===1,'P0 recovered cycle is not bound to a unique authenticated QQ receipt');
  }
  if(!rows.length)return results;
  const one=(type,match)=>{
    const matches=events.filter(event=>event.type===type&&match(event.data));
    assert(matches.length===1,`P0 recovered attempt lacks a unique ${type} receipt`);
    return matches[0];
  };
  const read=(name,expected)=>{
    const original=readArtifact(name,expected);
    return {...original,seal:one('ARTIFACT_REGISTERED',item=>item.name===name&&item.digest===original.hash).seq};
  };
  const manifestRecord=read(bundleArtifact(cycle));
  const manifest=verifyTaskBundleManifest(manifestRecord.value,task,cycle,commit);
  const gateA=readGateASummary(events,read,start,manifestRecord.seal);
  const approvalPrompt=readApprovalPrompt();
  const intents=rows.map(row=>({row,intent:one('DISPATCH_INTENT',item=>item.dispatchId===row.id&&item.phase===row.phase)}))
    .sort((a,b)=>a.intent.seq-b.intent.seq);
  const selected=nodes.map(node=>({...node,model:events.findLast(event=>event.seq<start.seq&&event.type==='RECOVERY_MODEL_SWITCH'&&
    event.data.seat===node.role)?.data.newModel??node.model}));
  validateP0ModelSeparation(selected);
  for(const {row,intent} of intents){
    const primary=selected.find(node=>row.phase===`P0:${cycle}:${node.id}`);
    assert(row.state==='TERMINAL'&&primary,'P0 attempt must bind a verified terminal dispatch on a primary node');
    const previous=[...results.values()].findLast(item=>item.node.id===primary.id);
    const order=events.find(event=>event.type==='PROCESS_AUDIT_RETRY'&&event.seq<intent.seq&&
      event.data.seat===primary.role&&event.data.phase===row.phase);
    const tags=['','backup',...(reworkEnabled(task)?['format-1','format-2',...(order?[`audit-${executionTag(order.data.id)}`]:[])]:[])];
    const attempt=tags.find(tag=>row.id===p0JobId(task,cycle,commit,primary,tag));
    assert(attempt!==undefined,'P0 original job identity drift');
    const backup=attempt==='backup', correction=attempt.startsWith('format-')||attempt.startsWith('audit-');
    const node=backup?{...primary,model:primary.fallbackModel}:correction?previous?.node:primary;
    assert(node,'P0 format retry requires a qualified previous attempt');
    const prefix=attempt?attempt+'-':'';
    const artifact=(suffix,expected)=>read(p0Artifact(cycle,node.id,prefix+suffix),expected);
    const request=artifact('request');
    const pre=artifact('preflight',request.value.binding?.preflightSha256);
    const placement=verifyBundleSeat({task,node,manifest,preflight:pre.value});
    const registered=artifact('allocation');
    assert(canonical(registered.value)===canonical({schema:BUNDLE_EVIDENCE,taskId:task.id,cycle,
      nodeId:node.id,physicalId:node.physicalId,serverId:node.serverId,allocation:placement.allocation,
      cwd:placement.cwd,manifestSha256:manifestRecord.hash}),'P0 attempt does not bind its qualified allocation');
    if(backup){
      const failover=one('DISPATCH_FAILOVER',event=>event.nextDispatchId===row.id);
      assert(previous?.errorCode&&failover.data.id===previous.id&&failover.data.failedDispatchId===previous.id&&
        failover.data.phase===row.phase&&failover.data.node===node.id&&failover.data.seat===node.role&&
        failover.data.oldModel===previous.node.model&&failover.data.newModel===node.model&&
        failover.data.errorCode===previous.errorCode&&failover.data.evidenceSha256===previous.hash&&
        previous.terminalSeq<failover.seq&&pre.seal<failover.seq&&failover.seq<request.seal&&node.model!==primary.model,
        'P0 backup requires the original verified upstream failure and one frozen alternate');
    }else if(correction){
      const format=one('SEAT_FORMAT_REJECTED',event=>event.evidenceSha256===previous?.hash);
      assert(previous?.differences&&format.data.failedDispatchId===previous.id&&format.data.phase===row.phase&&
        format.data.seat===node.role&&format.data.model===node.model&&previous.terminalSeq<format.seq&&format.seq<pre.seal&&
        canonical(format.data.differences)===canonical(previous.differences)&&
        canonical(pre.value.fieldDifferences)===canonical(previous.differences)&&
        (attempt.startsWith('format-')?format.data.nextDispatchId===row.id&&attempt===`format-${format.data.count}`:
          format.data.count===3&&order.data.model===node.model&&format.seq<order.seq&&order.seq<pre.seal),
        'P0 format retry must preserve the previous physical seat, model and certified field differences');
    }
    const rejected=events.some(event=>event.type==='ARTIFACT_REGISTERED'&&event.data.name===p0Artifact(cycle,node.id,prefix+'rejected'));
    const original=artifact(rejected?'rejected':'result');
    const {agentId,rawMessage,remoteStatus,snapshot,rawReplyArtifactSha256}=original.value;
    const input={task,node,manifest,preflight:pre.value,request:request.value,envelope:original.value,approvalPrompt,gateA,allowHistorical};
    const errorCode=rejected?verifyBundleRejection(input):null;
    if(!rejected)verifyBundleResult(input);
    const ack=one('DISPATCH_ACK',item=>item.dispatchId===row.id&&item.phase===row.phase&&item.agentId===row.agent_id);
    const terminal=one('DISPATCH_TERMINAL',item=>item.dispatchId===row.id&&item.phase===row.phase&&item.agentId===row.agent_id);
    const anchor=events.find(event=>event.digest===request.value.certification?.ledger?.head);
    assert(anchor&&request.value.certification.ledger.dispatchSha256===anchor.data._dispatch_sha256&&
      request.value.certification.ledger.artifactSha256===anchor.data._artifact_sha256&&
      start.seq<manifestRecord.seal&&manifestRecord.seal<registered.seal&&registered.seal<pre.seal&&
      pre.seal<=anchor.seq&&anchor.seq<request.seal&&request.seal<intent.seq&&intent.seq<ack.seq&&ack.seq<original.seal&&
      original.seal<terminal.seq&&row.agent_id===`${node.serverId}:${agentId}`&&request.value.jobId===row.id&&
      (pre.value.attempt??'')===attempt,
      'P0 attempt cannot waive original placement, ledger anchors or terminal ordering');
    if(remoteStatus==='idle'){
      const raw=artifact('raw-reply',rawReplyArtifactSha256);
      assert(ack.seq<raw.seal&&raw.seal<original.seal&&
        canonical(raw.value)===canonical({agentId,rawMessage,remoteStatus,snapshot}),'P0 attempt lacks its original raw reply');
    }
    assert(![...results.values()].some(item=>item.placement.allocation===placement.allocation||
      item.placement.workspaceId===placement.workspaceId||item.agentId===agentId),'P0 attempts must use distinct isolated placements');
    const differences=original.value.differences??null;
    results.set(row.id,{id:row.id,node,prefix,placement,agentId,errorCode,rejected,differences,hash:original.hash,
      terminalSeq:terminal.seq,qualification:pre.seal,intent:intent.seq});
  }
  const originals=[...results.values()].filter(attempt=>attempt.prefix==='');
  assert(originals.length===2&&Math.max(...originals.map(attempt=>attempt.qualification))<
    Math.min(...originals.map(attempt=>attempt.intent)), 'P0 must qualify both original physical seats before dispatch');
  return results;
}

// Store calls this inside its verified state transition as well as during
// historical dossier/final-Gate replay. The inputs are immutable Store data,
// never model-supplied claims about where they ran.
export function verifyBundleLedger({task,summary,events,dispatches,readArtifact,readApprovalPrompt,allowHistorical=false}) {
  const {id,currentSha:commit}=task;
  const cycle=summary?.cycle;
  assert(usesBundle(task)&&summary?.transport==='paseo'&&summary.evidenceMode===BUNDLE_EVIDENCE&&
    summary.commit===commit&&validCycle(cycle),'P0 requires Scheme C evidence for the exact cycle and commit');
  const baseCycle=baseP0Cycle(cycle);
  if (baseCycle.startsWith('initial-')) {
    const originalGateA=allowHistorical&&reworkEnabled(task)&&events.some(event=>event.type==='P0_STARTED'&&
      event.data.cycle===cycle&&event.data.sha===commit&&event.data.gateACommit===commit&&
      events.some(prior=>prior.seq<event.seq&&prior.type==='GATE_A_PASS'&&prior.data.sha===commit));
    assert(originalGateA||baseCycle===`initial-A${task.aRound}`&&task.lastA?.commit===commit,'P0_INITIAL does not bind Gate A commit');
  } else {
    assert(Number(baseCycle.slice('final-B'.length))<=task.bRound&&
      (allowHistorical||(baseCycle===`final-B${task.bRound}`&&task.lastB?.commit===commit)),
      'P0_FINAL does not bind the applicable Gate B round and commit');
  }
  const nodes=validateFullInventory(task.frozen.p0);
  assert(summary.reports?.length===2&&nodes.every(n=>summary.reports.filter(r=>r.nodeId===n.id).length===1)&&
    summary.execution?.state==='CLOSED'&&summary.quorum?.established===true&&
    summary.quorum.validReportCount===2&&
    canonical(summary.quorum.physicalIds)===canonical(summary.reports.map(r=>r.physicalId))&&
    Array.isArray(summary.cancelled)&&summary.cancelled.length===0&&canonical(summary.missing)===canonical(['reserve'])&&
    canonical(summary.skipped)===canonical([{nodeId:'reserve',status:'NOT_DISPATCHED',eligibility:'P0_INELIGIBLE'}]),
    'P0 requires both authenticated reviewA/reviewB reports; reserve cannot count');
  const outcome=assertP0Summary(summary,{allowObservations:true});
  assert(summary.requiresArbitrator===outcome.dispute,'P0 arbitration route disagrees with original verdicts');
  const rows=dispatches.filter(d=>d.phase.startsWith(`P0:${cycle}:`));
  const recovered=recoveryEnabled(task)?verifyRecoveryBundleAttempts({task,cycle,commit,events,dispatches,readArtifact,readApprovalPrompt,allowHistorical}):null;
  const backups=recovered?[...recovered.values()].filter(attempt=>attempt.prefix).length:0;
  assert(rows.length===2+backups&&rows.every(row=>row.state==='TERMINAL'),'P0 cycle has missing, extra or outstanding dispatches');

  const one=(type,match)=>{
    const found=events.filter(event=>event.type===type&&match(event.data));
    assert(found.length===1,'P0 ledger lacks a unique '+type+' event');
    return found[0];
  };
  const read=(name,expected)=>{
    const {value,hash}=readArtifact(name,expected);
    return {value,hash,seal:one('ARTIFACT_REGISTERED',e=>e.name===name&&e.digest===hash)};
  };
  const anchor=receipt=>{
    const event=events.find(e=>e.digest===receipt?.head);
    assert(event&&event.data._dispatch_sha256===receipt.dispatchSha256&&
      event.data._artifact_sha256===receipt.artifactSha256,'P0 certification ledger anchor mismatch');
    return event.seq;
  };
  const start=one('P0_STARTED',e=>e.cycle===cycle&&e.sha===commit);
  const version=start.data.approvalPromptVersion;
  assert(version===undefined||version===FULL_APPROVAL_PROMPT_VERSION,'unknown P0 approval prompt version');
  const outputSchemaVersion=start.data.outputSchemaVersion;
  const structured=outputSchemaVersion===P0_OUTPUT_SCHEMA_VERSION;
  assert(structured||(allowHistorical&&[undefined,LEGACY_P0_OUTPUT_SCHEMA_VERSION].includes(outputSchemaVersion)),
    'unknown or legacy P0 output schema version');
  // Only the sealed cycle start selects the prompt version, including legacy bytes.
  const approvalPrompt=version===FULL_APPROVAL_PROMPT_VERSION?readApprovalPrompt():'';
  const manifestRecord=read(bundleArtifact(cycle),summary.bundleManifestSha256);
  assert(summary.bundleManifestSha256===manifestRecord.hash,'P0 bundle manifest digest missing or mismatched');
  const manifest=verifyTaskBundleManifest(manifestRecord.value,task,cycle,commit);
  assert(start.seq<manifestRecord.seal.seq,'P0 bundle did not follow cycle start');
  const gateA=readGateASummary(events,read,start,manifestRecord.seal.seq);

  const distinct={allocations:new Set(),workspaces:new Set(),agents:new Set()};
  const qualifications=[],intents=[],postSeals=[],cleanupIntents=[],cleanupSeals=[];
  for(const primary of nodes){
    const report=summary.reports.find(r=>r.nodeId===primary.id);
    const attempt=recovered?.get(report.jobId);
    if(recovered)assert(attempt&&!attempt.rejected&&attempt.node.id===primary.id&&
      ![...recovered.values()].some(item=>item.node.id===primary.id&&item!==attempt&&!item.rejected),
      'P0 final report must use the verified outcome of its own physical seat');
    const node=attempt?.node??primary;
    const artifact=(suffix,expected)=>read(p0Artifact(cycle,node.id,(attempt?.prefix??'')+suffix),expected);
    const original=artifact('result',report.evidence?.sha256);
    assert(original.hash===report.evidence?.sha256,'P0 report lacks its original envelope digest');
    const request=artifact('request',original.value.requestSha256);
    const pre=artifact('preflight',request.value.binding?.preflightSha256);
    const placement=verifyBundleSeat({task,node,manifest,preflight:pre.value});
    const allocation=artifact('allocation');
    assert(canonical(allocation.value)===canonical({schema:BUNDLE_EVIDENCE,taskId:id,cycle,
      nodeId:node.id,physicalId:node.physicalId,serverId:node.serverId,allocation:placement.allocation,
      cwd:placement.cwd,manifestSha256:manifestRecord.hash}),'P0 original workspace allocation differs from authenticated readback');
    const verified=verifyBundleResult({task,node,manifest,preflight:pre.value,request:request.value,
      envelope:original.value,approvalPrompt,gateA,allowHistorical,outputSchemaVersion:outputSchemaVersion??null});
    assert(canonical(report)===canonical({...verified,evidence:{sha256:original.hash}}),
      'P0 summary contradicts original authenticated review');
    const raw=artifact('raw-reply',original.value.rawReplyArtifactSha256);
    const {agentId,rawMessage,remoteStatus,snapshot}=original.value;
    assert(raw.hash===original.value.rawReplyArtifactSha256&&
      canonical(raw.value)===canonical({agentId,rawMessage,remoteStatus,snapshot}),
      'P0 raw reply, terminal status or Agent identity differs from original');

    const {jobId}=verified,phase=`P0:${cycle}:${node.id}`, pinnedAgent=`${node.serverId}:${agentId}`;
    assert(rows.some(d=>d.id===jobId&&d.phase===phase&&d.agent_id===pinnedAgent),
      'P0 report not backed by exact terminal dispatch');
    const intent=one('DISPATCH_INTENT',e=>e.dispatchId===jobId&&e.phase===phase);
    const ack=one('DISPATCH_ACK',e=>e.dispatchId===jobId&&e.phase===phase&&e.agentId===pinnedAgent);
    const terminal=one('DISPATCH_TERMINAL',e=>e.dispatchId===jobId&&e.phase===phase&&e.agentId===pinnedAgent);
    const preAnchor=anchor(request.value.certification.ledger);
    const post=artifact('post-certification');
    const postAnchor=anchor(post.value.ledger);
    assert(canonical(post.value)===canonical({checkpoint:'POST',configSha256:task.frozen.digest,
      requestSha256:request.hash,reportSha256:original.hash,rawReplySha256:verified.stdoutSha256,ledger:post.value.ledger}),
      'P0 POST certification differs from original dispatch and reply');
    const cleanup=artifact('cleanup');
    const final=cleanup.value;
    assert(Number.isFinite(Date.parse(final.archivedAt))&&
      Object.keys(placement).every(key=>placement[key]===final[key]),'P0 workspace archive outcome is not bound');
    if(structured){
      const pending=artifact('cleanup-intent');
      const intentFields={...placement,agentId,resultSha256:original.hash};
      assert(canonical(pending.value)===canonical(intentFields)&&post.seal.seq<pending.seal.seq&&
        pending.seal.seq<cleanup.seal.seq,'P0 cleanup intent is not bound to the sealed result');
      assert(final.status==='CLEANUP_COMPLETE'&&final.agentId===agentId&&final.resultSha256===original.hash&&
        Number.isFinite(Date.parse(final.agentArchivedAt))&&Date.parse(final.agentArchivedAt)<=Date.parse(final.archivedAt)&&
        final.agentDeleteAck===true&&final.remainingAgents===0&&final.remainingTerminals===0&&
        final.directoryDeleteAck===true&&final.directory==='ENOENT','P0 normal cleanup evidence is incomplete');
      cleanupIntents.push(pending.seal.seq);
    }else assert(final.status==='ARCHIVE_ACK','P0 historical workspace archive outcome is not bound');
    postSeals.push(post.seal.seq);
    assert(manifestRecord.seal.seq<allocation.seal.seq&&allocation.seal.seq<pre.seal.seq&&pre.seal.seq<=preAnchor&&
      preAnchor<request.seal.seq&&request.seal.seq<intent.seq&&intent.seq<ack.seq&&ack.seq<raw.seal.seq&&
      raw.seal.seq<original.seal.seq&&original.seal.seq<terminal.seq&&terminal.seq<=postAnchor&&
      postAnchor<post.seal.seq&&post.seal.seq<cleanup.seal.seq,'P0 evidence/dispatch order mismatch');
    qualifications.push(pre.seal.seq);
    intents.push(intent.seq);
    cleanupSeals.push(cleanup.seal.seq);
    distinct.allocations.add(placement.allocation);
    distinct.workspaces.add(placement.workspaceId);
    distinct.agents.add(agentId);
  }
  assert(Object.values(distinct).every(set=>set.size===2)&&(recovered||Math.max(...qualifications)<Math.min(...intents)),
    'P0 requires two independent qualified placements before dispatch');
  if(structured)assert(Math.max(...postSeals)<Math.min(...cleanupIntents),
    'P0 both post-review certifications must be sealed before any cleanup');
  if(allowHistorical){
    const saved=read(`p0-${cycle}-summary.json`);
    const done=one('P0_COMPLETE',e=>e.cycle===cycle&&e.sha===commit&&e.evidenceSha256===saved.hash);
    assert(canonical(saved.value)===canonical(summary)&&Math.max(...cleanupSeals)<saved.seal.seq&&saved.seal.seq<done.seq&&
      task.history.some(h=>h.role==='P0'&&h.phase===cycle&&h.sha===commit&&h.evidenceSha256===saved.hash),
      'historical P0 cycle not bound to its original verified completion');
  }
  return outcome;
}
