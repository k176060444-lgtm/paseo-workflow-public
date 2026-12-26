import {randomUUID} from 'node:crypto';
import {terminalErrorDetails} from './agents.mjs';
import path from 'node:path';
import {PREFLIGHT_TIMEOUT_MS,PreflightProbeError,readOnlyPreflight} from './deadline.mjs';
import {PaseoP0Adapter,PaseoP0Error,P0_OUTPUT_SCHEMA_VERSION,buildPaseoP0Request} from './p0_paseo.mjs';
import {effectiveP0Nodes,fullApprovalPrompt,validateFullInventory,validateP0ModelSeparation} from './full-bridge.mjs';
import {assert,canonical,deriveP0Verdict,humanUpstreamRecovery,issueFields,parseAgentOutput,readLegacyFullAgentOutput,recoveryEnabled,reworkEnabled,roleFormatDifferences,openCodeReadOnlyPermissions,executionTag,MAX_SEAT_FORMAT_RETRIES,roleModel,sha256,upstreamCode} from './policy.mjs';
import {BUNDLE_EVIDENCE,createP0Bundle,digest,oid,transferReceipt,usesBundle,validCycle,validateBundleManifest,verifyTaskBundleManifest} from './p0_bundle.mjs';
import {P0OutboundBlocked,createCredentialScan} from './credential-guard.mjs';
import {checkBundleRemoteCapabilities,checkoutPath,cleanupPaseoBundle,inspectPaseoBundleCleanup,materializePaseoBundle,
  readbackPaseoBundle,verifyCheckoutBeforeReview,verifyCheckoutAfterReview,verifyGitReadback,verifyRecordedCheckout} from './p0_bundle_remote.mjs';

const validId=id=>typeof id==='string'&&/^[A-Za-z0-9_-]{1,128}$/u.test(id);
const physicalFields=({id,physicalId,serverId})=>({nodeId:id,physicalId,serverId});
export const p0Artifact=(cycle,nodeId,suffix)=>`p0-${cycle}-${nodeId}-${suffix}.json`;
export const bundleArtifact=cycle=>`p0-${cycle}-bundle.json`;
export const gateAArtifact=cycle=>`p0-${cycle}-gate-a.json`;
export function p0JobId(task,cycle,commit,node,attempt=''){
  const tag=attempt===true?'backup':attempt||'';
  return sha256(`${task.id}:${cycle}:${commit}:${node.id}${tag?':'+tag:''}`).slice(0,40);
}

export const bundleReviewPermissions=openCodeReadOnlyPermissions;

function historicalReviewPermissions(base) {
  // Reconstruct the original bytes only when verifying previously sealed evidence.
  const permission = { '*': 'deny', ...base };
  const allowed = new Set(['read', 'glob', 'grep', 'list']);
  assert(permission['*'] === 'deny' &&
    ['edit', 'bash', 'task', 'external_directory'].every(tool => permission[tool] === 'deny') &&
    Object.entries(permission).every(([tool, action]) => action === 'deny' || (action === 'allow' && allowed.has(tool))),
    'Historical P0 OpenCode permission must be default-deny with only read tools allowed');
  return permission;
}

export function verifyBundleSeat({task,node,manifest,preflight}){
  validateBundleManifest(manifest,{taskId:task.id});
  assert(preflight?.schema===BUNDLE_EVIDENCE&&preflight.taskId===task.id&&preflight.cycle===manifest.cycle&&
    preflight.nodeId===node.id&&preflight.physicalId===node.physicalId&&preflight.serverId===node.serverId&&
    preflight.harness==='opencode'&&preflight.model===node.model&&digest(preflight.helperSha256)&&
    preflight.manifestSha256===sha256(manifest),'P0 materialization scope or authenticated identity mismatch');
  const placement=preflight.placement;
  assert(validId(placement?.workspaceId)&&placement.cwd===checkoutPath(placement.allocation)&&
    placement.cwd!==node.cwd&&placement.workspaceId!==node.workspaceId,'P0 must use a fresh isolated workspace');
  const measured=verifyGitReadback(manifest,preflight.imported,'import');
  assert(validId(measured.terminalId),'P0 import terminal identity missing');
  return placement;
}

export function bundleSeatRequest(input) {
  verifyCheckoutBeforeReview(input.manifest,input.preflight.imported);
  return buildBundleSeatRequest(input,{outputSchemaVersion:P0_OUTPUT_SCHEMA_VERSION});
}

function buildBundleSeatRequest({task,node,manifest,preflight,preflightSha256,ledger,approvalPrompt,gateA=null},
  {outputSchemaVersion,legacyPermissions=false}) {
  const {workspaceId,cwd,allocation}=verifyBundleSeat({task,node,manifest,preflight});
  assert(preflightSha256===sha256(preflight),'P0 preflight digest mismatch');
  const {targetCommit:commit,cycle,tree}=manifest;
  const attempt=preflight.attempt??'';
  const correction=/^(?:format-[12]|audit-[a-f0-9]{12})$/u.test(attempt);
  assert(!attempt||attempt==='backup'&&recoveryEnabled(task)||correction&&reworkEnabled(task),
    'P0 alternate attempt requires its frozen recovery contract');
  const jobId=p0JobId(task,cycle,commit,node,attempt);
  const full=buildPaseoP0Request(task,{...node,workspaceId,cwd},commit,cycle,jobId,
    {allowObservations:true,approvalPrompt,outputSchemaVersion});
  // The workspace-scoped SDK call supplies cwd/placement. background belongs
  // to the workspace; passing it again to agent creation would be rejected.
  const {cwd:discardCwd,background:discardBackground,...native}=full;
  native.config.options.permission = legacyPermissions
    ? historicalReviewPermissions(native.config.options.permission)
    : bundleReviewPermissions();
  const permissionSha256=sha256(native.config.options.permission);
  const hasProtection=Object.hasOwn(preflight.imported,'protection');
  native.labels={...native.labels,'p0-tree':tree,'p0-workspace':workspaceId};
  if(manifest.transportMode==='snapshot_delta'){
    native.labels['p0-checkout']=manifest.snapshotFinalSha;
    native.prompt+='\nController checkout (data): '+canonical({originalBaselineSha:manifest.originalBaselineSha,
      originalFinalSha:commit,originalTreeSha:manifest.originalTreeSha,snapshotBaselineSha:manifest.snapshotBaselineSha,
      checkoutHead:manifest.snapshotFinalSha,checkoutTree:tree,excludePaths:manifest.excludePaths,
      excludedFileCount:manifest.excludedPaths.final.length})+
      '\nReview the checked-out files. The Controller binds this snapshot and its exclusions to the original commit.';
  }
  if(correction){
    assert(Array.isArray(preflight.fieldDifferences)&&preflight.fieldDifferences.length>0,'missing P0 format differences');
    native.prompt+='\nController field differences (data): '+canonical(preflight.fieldDifferences);
  }
  if(gateA){
    assert(gateA.value?.schema==='CONTROLLER_GATE_A_SUMMARY_V1'&&gateA.value.commit===commit&&
      gateA.hash===sha256(gateA.value),'P0 Gate A summary must bind the exact review commit and receipt digest');
    native.prompt+='\nController-certified Gate A (data): '+canonical(gateA.value)+
      '\nCheck this summary against the exact commit in the read-only checkout. The original receipts are held by the Controller.';
  }
  const binding={role:node.role,soulSha256:task.frozen.souls[node.role].sha256,promptSha256:sha256(native.prompt),
    intentSha256:task.frozen.intentSha256,taskSpecSha256:sha256(task.taskSpec),workspaceId,cwd,allocation,
    preflightSha256,bundleManifestSha256:sha256(manifest),tree};
  const request={schema:BUNDLE_EVIDENCE,taskId:task.id,cycle,commit,tree,jobId,...physicalFields(node),
    workspaceId,cwd,model:node.model,harness:node.harness,binding,
    certification:{checkpoint:'PRE',permission:'READ_ONLY',configSha256:task.frozen.digest,
      ...(hasProtection?{permissionSha256}:{}),...(gateA?{gateA:gateA.value,gateASha256:gateA.hash}:{}),
      nativeRequestSha256:sha256({workspaceId,cwd,native}),ledger}};
  return {native,request};
}

function snapshotFields(original){
  return {id:original?.id??null,provider:original?.provider??null,model:original?.model??null,
    workspaceId:original?.workspaceId??null,cwd:original?.cwd??null,status:original?.status??null,
    activeTurnId:original?.activeTurn?.turnId??null,labels:original?.labels??{},
    pendingPermissions:Array.isArray(original?.pendingPermissions)?original.pendingPermissions.length:null};
}

function verifyAgent(snapshot,request,native,agentId){
  assert(validId(agentId)&&snapshot?.id===agentId&&snapshot.workspaceId===request.workspaceId&&
    snapshot.cwd===request.cwd&&snapshot.provider===request.harness&&
    snapshot.model===request.model.slice(request.harness.length+1)&&
    Object.entries(native.labels).every(([k,v])=>snapshot.labels?.[k]===v),
    'P0 remote Agent identity, placement or frozen execution labels mismatch');
}

function verifyBundleTerminal({task,node,manifest,preflight,request,envelope,approvalPrompt,gateA,allowHistorical=false,
  outputSchemaVersion=P0_OUTPUT_SCHEMA_VERSION},allowError=false){
  assert(outputSchemaVersion===P0_OUTPUT_SCHEMA_VERSION||allowHistorical,'legacy P0 result requires sealed historical evidence');
  const input={task,node,manifest,preflight,preflightSha256:request?.binding?.preflightSha256,
    ledger:request?.certification?.ledger,approvalPrompt,gateA};
  const original=canonical(request);
  let expected=buildBundleSeatRequest(input,{outputSchemaVersion});
  if(allowHistorical&&outputSchemaVersion===null&&canonical(expected.request)!==original)
    expected=buildBundleSeatRequest(input,{outputSchemaVersion,legacyPermissions:true});
  assert(canonical(expected.request)===original,'P0 original dispatch does not bind the frozen review and bundle');
  const {native}=expected;
  const providerError=allowError&&envelope?.remoteStatus==='error';
  assert(envelope?.schema===BUNDLE_EVIDENCE&&envelope.requestSha256===sha256(request)&&
    (providerError?envelope.rawMessage===null:envelope.remoteStatus==='idle'&&typeof envelope.rawMessage==='string'&&
      Buffer.byteLength(envelope.rawMessage,'utf8')<=32768),
    'P0 authenticated terminal result missing or oversized');
  const {snapshot}=envelope;
  verifyAgent(snapshot,request,native,envelope.agentId);
  assert(snapshot.status===envelope.remoteStatus&&snapshot.activeTurnId===null&&snapshot.pendingPermissions===0,
    'P0 remote review not in a definite terminal state');
  const post=verifyGitReadback(manifest,envelope.checkout,'readback');
  assert(validId(post.terminalId)&&post.terminalId!==preflight.imported.terminalId&&
    post.nonce!==preflight.imported.nonce,'P0 independent checkout readback missing');
  if(!allowHistorical)verifyCheckoutAfterReview(manifest,preflight.imported,post);
  else if(Object.hasOwn(preflight.imported,'protection')){
    // Preserve the protection checks applied when this ledger evidence was sealed.
    const recorded=verifyRecordedCheckout(manifest,preflight.imported,post);
    assert(preflight.imported.writeAccessBlocked||recorded.effectiveUid===0||recorded.capDacOverride,
      'P0 historical checkout write-access guard did not pass');
  }else assert(!Object.hasOwn(post,'protection')&&preflight.imported.writeAccessBlocked===true&&post.writeAccessBlocked===true,
    'P0 historical checkout write-access guard did not pass');
  return post;
}

export function verifyBundleRejection(input){
  const {task,node,request,envelope}=input;
  assert(recoveryEnabled(task)&&envelope.dispatchId===request.jobId&&envelope.model===node.model,
    'P0 rejection does not bind the original frozen seat');
  verifyBundleTerminal(input,true);
  if(envelope.remoteStatus==='error'){
    const details=envelope.terminalError;
    assert(details?.verifiedTerminal===true&&details.originalErrorSha256!==undefined&&
      envelope.rawReplyArtifactSha256===null,'P0 upstream rejection lacks determinate terminal evidence');
    return upstreamCode(details);
  }
  assert(envelope.terminalError===null&&digest(envelope.rawReplyArtifactSha256),'P0 invalid output evidence is incomplete');
  const options={bridge:true,processGaps:reworkEnabled(task)};
  try{parseAgentOutput(envelope.rawMessage,node.role,options);}
  catch(error){
    if(reworkEnabled(task))assert(envelope.role===node.role&&envelope.phase===`P0:${request.cycle}:${node.id}`&&
      envelope.verdict==='INVALID_REPLY'&&canonical(envelope.differences)===
        canonical(roleFormatDifferences(envelope.rawMessage,node.role,options,error)),
      'P0 recorded format differences do not match the original reply');
    return null;
  }
  throw new Error('P0 rejection contains a valid business verdict');
}

export function verifyBundleResult(input){
  const {task,node,manifest,request,envelope,outputSchemaVersion=P0_OUTPUT_SCHEMA_VERSION}=input;
  verifyBundleTerminal(input);
  const parsed=outputSchemaVersion===P0_OUTPUT_SCHEMA_VERSION?
    parseAgentOutput(envelope.rawMessage,node.role,{bridge:true,processGaps:reworkEnabled(task)}):readLegacyFullAgentOutput(envelope.rawMessage,node.role);
  const {verdict,summary}=parsed;
  return {evidenceMode:BUNDLE_EVIDENCE,taskId:task.id,cycle:manifest.cycle,commit:manifest.targetCommit,
    tree:manifest.tree,bundleSha256:manifest.bundleSha256,...(manifest.transportMode?{transfer:transferReceipt(manifest)}:{}),
    ...physicalFields(node),jobId:request.jobId,
    agentId:envelope.agentId,workspaceId:request.workspaceId,model:node.model,harness:node.harness,verdict,summary,...issueFields(parsed),
    stdoutSha256:sha256(envelope.rawMessage)};
}

// Scheme C authenticates the live daemon connection and binds observed data in
// the Controller ledger. It never labels a hash as an independent signature.
export class PaseoBundleP0Adapter extends PaseoP0Adapter {
  constructor(nodes,options={}){
    super(nodes,options);
    this.pack=createP0Bundle;
    this.materialize=materializePaseoBundle;
    this.readback=readbackPaseoBundle;
  }
  validateInventory(){return validateFullInventory({transport:'paseo',nodes:this.inventory});}
  nodeOperations(node,phase){
    let sdkDiagnostic=null;
    const call=async (operation,run,options)=>{
      sdkDiagnostic=null;
      try{return await this.call(operation,run,options);}
      catch(error){throw new PaseoP0Error(error,{nodeId:node.id,phase,operation},sdkDiagnostic);}
      finally{sdkDiagnostic=null;}
    };
    return {phase,call,onDiagnostic:item=>{sdkDiagnostic=item;}};
  }
  async openBundleNode(node,{phase,call,onDiagnostic,timeoutMs}=this.nodeOperations(node,'preflight')){
    let remote;
    try {
      remote=await this.open(node,{call,onDiagnostic,timeoutMs});
      await call('p0-daemon-identity',async()=>{
        const directory=await remote.hosts.list();
        assert(directory?.self?.serverId===node.serverId,'P0 daemon identity mismatch');
      });
      await call('p0-provider-list',async()=>{
        const available=await remote.providers.listAvailable();
        if(available?.error)throw available.error;
        assert(available?.providers?.some(p=>p.provider==='opencode'&&p.available===true),'P0 OpenCode unavailable');
      });
      await call('p0-model-list',async()=>{
        const catalogue=await remote.providers.listModels('opencode');
        if(catalogue?.error)throw catalogue.error;
        for(const model of [node.model,node.fallbackModel].filter(Boolean))
          assert(catalogue?.models?.some(x=>x.id===model.slice('opencode/'.length)&&x.isSelectable!==false),
            'P0 approved OpenCode model unavailable');
      });
      await call('p0-transport-capabilities',()=>checkBundleRemoteCapabilities(remote));
      return remote;
    }catch(error){
      if(remote)await this.close(remote).catch(()=>{});
      if(error instanceof PreflightProbeError||error instanceof PaseoP0Error)throw error;
      throw new PaseoP0Error(error,{nodeId:node.id,phase,operation:'connect'});
    }
  }
  async preflight(task,{probe=(nodeId,label,operation)=>readOnlyPreflight(operation,{nodeId,label})}={}){
    assert(usesBundle(task),'not a Scheme C bundle task');
    const nodes=recoveryEnabled(task)?effectiveP0Nodes(task):this.validateInventory();
    for(const node of nodes){
      const context=this.nodeOperations(node,'preflight');
      const call=(label,operation)=>probe(node.id,label,operation);
      const remote=await this.openBundleNode(node,{...context,call,timeoutMs:PREFLIGHT_TIMEOUT_MS});
      try{await this.close(remote);}
      catch(error){throw new PaseoP0Error(error,{nodeId:node.id,phase:'preflight',operation:'close'});}
    }
    return nodes.map(node=>node.id);
  }
  async checkRecoveryModel(node){
    const call=(label,operation)=>readOnlyPreflight(operation,{nodeId:node.id,label});
    const remote=await this.openBundleNode(node,{...this.nodeOperations(node,'recovery'),call,timeoutMs:PREFLIGHT_TIMEOUT_MS});
    await this.close(remote);
  }
  async review({task,commit,taskSpec,store,cycle,onPreflightAttempt=()=>{},onFailover=()=>{},onFormatExhausted=null}){
    assert(usesBundle(task)&&validCycle(cycle)&&oid(commit)&&commit===task.currentSha&&taskSpec===task.taskSpec,
      'P0 Scheme C cycle, frozen specification or commit invalid');
    const approvalPrompt=fullApprovalPrompt(task,store.fullAuditBasis(task));
    const recovering=recoveryEnabled(task);
    const processRework=reworkEnabled(task);
    const nodes=recovering?effectiveP0Nodes(task):this.validateInventory();
    assert(!this.reviewing,'P0 already collecting a bundle cycle');
    this.reviewing=true;
    this.cutoff=this.clock()+this.deadlineMs;
    const seats=[],reports=[];
    const note=({node,attempt},suffix,data)=>store.artifact(task.id,p0Artifact(cycle,node.id,
      (attempt?attempt+'-':'')+suffix),data);
    let failure=null,bundle,nodeId=null,operation='p0-bundle-pack';
    const scopedError=error=>error instanceof PaseoP0Error||error instanceof PreflightProbeError||error instanceof P0OutboundBlocked?error:
      new PaseoP0Error(error,{nodeId,phase:cycle,operation});
    try{
      assert(!store.dispatches(task.id).some(row=>row.phase.startsWith(`P0:${cycle}:`)),
        'existing P0 dispatch requires reconciliation; no automatic recreate');
      const summary=task.lastA?.commit===commit?store.p0GateASummary(task,commit):null;
      const gateA=summary?{value:summary,hash:store.artifact(task.id,gateAArtifact(cycle),summary).sha256}:null;
      const taskRoot=path.resolve(store.dir(task.id));
      assert(path.relative(taskRoot,task.worktree)==='worktree','P0 bundle source must be the Controller-owned worktree');
      bundle=await this.pack({repo:task.worktree,stagingRoot:taskRoot,taskId:task.id,cycle,commit,baselineSha:task.baseSha,
        policy:task.frozen.repoProfile?.p0,promptFiles:{'TASK_SPEC.md':taskSpec,'USER_INTENT.md':task.frozen.intent,
          'CONTROLLER_APPROVAL.json':approvalPrompt,...Object.fromEntries(nodes.map(node=>[
            `souls/${node.role}.md`,task.frozen.souls[node.role].text]))}});
      const {manifest}=bundle;
      verifyTaskBundleManifest(manifest,task,cycle,commit);
      store.artifact(task.id,bundleArtifact(cycle),manifest);
      const runId=randomUUID();
      const record=attempt=>{
        const evidence={runId,stage:task.stage,...attempt};
        store.recordPreflightAttempt(task.id,evidence);
        onPreflightAttempt(evidence);
      };
      for(const node of nodes){
        const context=this.nodeOperations(node,cycle);
        const call=(label,operation)=>readOnlyPreflight(operation,{nodeId:node.id,label,record,
          sleep:this.sleep,remaining:()=>this.cutoff-this.clock()});
        const remote=await this.openBundleNode(node,{...context,call,timeoutMs:PREFLIGHT_TIMEOUT_MS});
        seats.push({node,call:context.call,remote});
      }
      const materializeSeat=async seat=>{
        const {node,remote,call}=seat;
        nodeId=node.id;operation='p0-bundle-import';
        const allocation='paseo-p0-'+randomUUID().replaceAll('-','');
        note(seat,'allocation',{schema:BUNDLE_EVIDENCE,taskId:task.id,cycle,...physicalFields(node),allocation,cwd:checkoutPath(allocation),
          manifestSha256:sha256(manifest)});
        seat.allocation=allocation;
        seat.session=await this.materialize({remote,node,call,bundle,allocation,onWorkspace:session=>{seat.session=session;}});
        const preflight={schema:BUNDLE_EVIDENCE,taskId:task.id,cycle,...physicalFields(node),harness:node.harness,model:node.model,
          manifestSha256:sha256(manifest),placement:seat.session.placement,imported:seat.session.imported,
          helperSha256:seat.session.helperSha256,...(seat.attempt?{attempt:seat.attempt}:{}),
           ...(seat.fieldDifferences?{fieldDifferences:seat.fieldDifferences}:{})};
        verifyBundleSeat({task,node,manifest,preflight});
        seat.preflight=preflight;
        seat.preflightSha256=note(seat,'preflight',preflight).sha256;
      };
      for(const seat of seats)await materializeSeat(seat);
      operation='p0-checkout-pre-review';
      for(const seat of seats){
        nodeId=seat.node.id;
        verifyCheckoutBeforeReview(manifest,seat.preflight.imported);
      }
      nodeId=null;
      assert(new Set(seats.map(seat=>seat.preflight.placement.allocation)).size===2&&
        new Set(seats.map(seat=>seat.preflight.placement.workspaceId)).size===2,'P0 isolated workspace identity collision');
      const dispatchSeat=async seat=>{
        const {node,call,preflight,preflightSha256}=seat;
        nodeId=node.id;operation='p0-review-request';
        const {request,native}=bundleSeatRequest({task,node,manifest,preflight,preflightSha256,ledger:store.verify(task.id),approvalPrompt,gateA});
        const promptScan=createCredentialScan();
        promptScan.text('P0_REVIEW_PROMPT.txt',native.prompt);
        promptScan.verify();
        const original=note(seat,'request',request),phase=`P0:${cycle}:${node.id}`;
        store.recordIntent(task.id,phase,request.jobId);
        seat.request=request;seat.native=native;
        operation='p0-review-create';
        const handle=await call(operation,()=>seat.session.workspace.agents.create(native));
        assert(validId(handle?.id),'P0 creation ACK lacks Agent ID');
        seat.agentId=handle.id;
        store.recordAck(request.jobId,`${node.serverId}:${handle.id}`);
        const observed=snapshotFields(handle.current?.());
        verifyAgent(observed,request,native,handle.id);
        seat.original=original;
      };
      for(const seat of seats)await dispatchSeat(seat);
      const collectSeat=async seat=>{
        const {node,remote,call,request,preflight,agentId,native}=seat;
        nodeId=node.id;operation='p0-review-status';
        const handle=remote.agents.ref(agentId);
        while(true){
          const found=await call('p0-review-status',()=>handle.refresh());
          const snapshot=snapshotFields(found?.agent??found);
          verifyAgent(snapshot,request,native,agentId);
          if((snapshot.status==='idle'||recovering&&snapshot.status==='error')&&snapshot.activeTurnId===null)break;
          assert(['initializing','running'].includes(snapshot.status)&&snapshot.pendingPermissions===0,
            'P0 original review not running or awaiting permission');
          await call('p0-review-poll',()=>this.sleep(this.pollMs),{timeoutMs:this.pollMs+1000});
        }
        operation='p0-review-terminal';
        const finish=await call(operation,()=>handle.waitForFinish(2000));
        const providerError=recovering&&finish.status==='error';
        assert(!providerError||finish.final?.activeTurn===null,'P0 upstream error still has an active turn');
        const raw=providerError?null:finish.lastMessage;
        assert(providerError||typeof raw==='string'&&Buffer.byteLength(raw,'utf8')<=32768,'P0 raw reply missing or oversized');
        const snapshot=snapshotFields(finish.final);
        // Provider errors can contain headers. Preserve only the classified fields and digest.
        const reply=providerError?null:note(seat,'raw-reply',{agentId,rawMessage:raw,remoteStatus:finish.status,snapshot});
        operation='p0-checkout-readback';
        const checkout=await this.readback({session:seat.session,call,manifest});
        operation='p0-result-verify';
        const envelope={schema:BUNDLE_EVIDENCE,requestSha256:seat.original.sha256,agentId,rawMessage:raw,
          remoteStatus:finish.status,snapshot,checkout,rawReplyArtifactSha256:reply?.sha256??null};
        if(recovering){
          const input={task,node,manifest,preflight,request,envelope,approvalPrompt,gateA};
          verifyBundleTerminal(input,true);
          const options={bridge:true,processGaps:processRework};
          let formatError=null;
          if(!providerError)try{parseAgentOutput(raw,node.role,options);}catch(error){formatError=error;}
          if(providerError||formatError){
            const terminalError=providerError?{...terminalErrorDetails(finish,agentId),verifiedTerminal:true}:null;
            const differences=processRework&&formatError?roleFormatDifferences(raw,node.role,options,formatError):null;
            const rejected={...envelope,dispatchId:request.jobId,model:node.model,terminalError,
              ...(differences?{role:node.role,phase:`P0:${cycle}:${node.id}`,verdict:'INVALID_REPLY',differences}:{})};
            const errorCode=verifyBundleRejection({...input,envelope:rejected});
            const evidence=note(seat,'rejected',rejected);
            store.recordTerminal(request.jobId);seat.terminal=true;
            return {errorCode,evidence,differences,blocked:terminalError?.blockedCategory===true};
          }
        }
        const original=note(seat,'result',envelope);
        const report=verifyBundleResult({task,node,manifest,preflight,request,envelope,approvalPrompt,gateA});
        store.recordTerminal(request.jobId);seat.terminal=true;
        note(seat,'post-certification',{checkpoint:'POST',configSha256:task.frozen.digest,requestSha256:seat.original.sha256,
          reportSha256:original.sha256,rawReplySha256:report.stdoutSha256,ledger:store.verify(task.id)});
        seat.checkout=checkout;
        seat.resultSha256=original.sha256;
        reports.push({...report,evidence:{sha256:original.sha256}});
        return null;
      };
      const accepted=[], rejected=[];
      const replacement=async(seat,node,attempt,differences=null)=>{
        const next={node,remote:seat.remote,call:seat.call,attempt,fieldDifferences:differences};
        seats.push(next);
        await materializeSeat(next);
        operation='p0-checkout-pre-review';
        verifyCheckoutBeforeReview(manifest,next.preflight.imported);
        assert(seats.filter(item=>item!==next).every(item=>item.preflight.placement.workspaceId!==next.preflight.placement.workspaceId&&
          item.allocation!==next.allocation),'P0 retry placement already in use');
        return next;
      };
      const formatEvent=(seat,rejection,series,count,nextDispatchId=null,auditRetry=false)=>{
        const node=seat.node;
        const event={stage:task.stage,seat:node.role,phase:`P0:${cycle}:${node.id}`,model:node.model,runId:series,
          count,retries:auditRetry?0:Math.min(count,MAX_SEAT_FORMAT_RETRIES),failedDispatchId:seat.request.jobId,
          nextDispatchId,evidenceSha256:rejection.evidence.sha256,differences:rejection.differences,
          ...(auditRetry?{auditRetry:true}:{})};
        store.save(task,'SEAT_FORMAT_REJECTED',event);
        return {type:'FORMAT_EXHAUSTED',seat:event.seat,phase:event.phase,model:event.model,cycle,
          evidenceSha256:event.evidenceSha256,differences:event.differences};
      };
      for(let seat of [...seats]){
        let rejection=await collectSeat(seat);
        const primary=seat.node;
        let switched=false,formatCount=0,trigger=null;
        while(rejection){
          if(rejection.errorCode&&!humanUpstreamRecovery(task.frozen)&&!switched&&primary.fallbackModel&&primary.model!==primary.fallbackModel){
            const node={...primary,model:primary.fallbackModel};
            validateP0ModelSeparation(nodes.map(item=>item.id===node.id?node:item));
            const backup=await replacement(seat,node,'backup');
            const change=store.recordDispatchFailover(task.id,{stage:task.stage,seat:node.role,
              phase:`P0:${cycle}:${node.id}`,node:node.id,errorCode:rejection.errorCode,oldModel:primary.model,newModel:node.model,
              failedDispatchId:seat.request.jobId,nextDispatchId:p0JobId(task,cycle,commit,node,true),evidenceSha256:rejection.evidence.sha256});
            onFailover(change);
            switched=true;
            seat=backup;
          }else if(rejection.differences){
            formatCount++;
            const attempt=`format-${formatCount}`;
            const retry=formatCount<=MAX_SEAT_FORMAT_RETRIES;
            trigger=formatEvent(seat,rejection,runId,formatCount,retry?p0JobId(task,cycle,commit,seat.node,attempt):null);
            if(!retry)break;
            seat=await replacement(seat,seat.node,attempt,rejection.differences);
          }else break;
          await dispatchSeat(seat);
          rejection=await collectSeat(seat);
        }
        if(rejection)rejected.push({seat,rejection,trigger:rejection.differences?trigger:null});
        else accepted.push(seat);
      }
      if(rejected.length&&rejected.every(item=>item.trigger)&&onFormatExhausted){
        const first=rejected[0];
        const auditStarted=this.clock();
        const choice=await onFormatExhausted({...first.trigger,unrepairablePeer:rejected.length>1});
        if(choice){
          // Both original attempts have ended. Continue with their remaining collection budget.
          this.cutoff+=this.clock()-auditStarted;
          const attempt=`audit-${executionTag(choice.id)}`;
          const next=await replacement(first.seat,first.seat.node,attempt,first.rejection.differences);
          await dispatchSeat(next);
          const result=await collectSeat(next);
          if(!result){accepted.push(next);rejected.shift();}
          else{
            if(result.differences)formatEvent(next,result,choice.id,1,null,true);
            first.rejection=result;
          }
        }
      }
      if(rejected.length){
        nodeId=rejected.at(-1).seat.node.id;
        operation=rejected.some(item=>item.rejection.blocked)?'p0-result-verify':'p0-terminal-rejected';
        throw new Error('P0 terminal reply failed; verified checkout and original attempt retained');
      }
      // Both independent POST certifications must be sealed before closing or
      // removing either Agent. An invalid peer preserves the whole cycle.
      const cleanupInputs=accepted.map(seat=>({remote:seat.remote,session:seat.session,call:seat.call,
        manifest,checkout:seat.checkout,agentId:seat.agentId,verify:(observed,status)=>{
          const snapshot=snapshotFields(observed);
          verifyAgent(snapshot,seat.request,seat.native,seat.agentId);
          assert(snapshot.status===status&&snapshot.activeTurnId===null&&snapshot.pendingPermissions===0,
            'P0 cleanup Agent is not in the expected terminal state');
        }}));
      for(const [i,seat] of accepted.entries()){
        nodeId=seat.node.id;operation='p0-cleanup-precheck';
        await inspectPaseoBundleCleanup(cleanupInputs[i]);
      }
      for(const [i,seat] of accepted.entries()){
        nodeId=seat.node.id;operation='p0-cleanup';
        const receipt={...seat.session.placement,agentId:seat.agentId,resultSha256:seat.resultSha256};
        note(seat,'cleanup-intent',receipt);
        receipt.status='CLEANUP_OUTCOME_UNKNOWN';
        try{await cleanupPaseoBundle({...cleanupInputs[i],receipt});}
        finally{note(seat,'cleanup',receipt);seat.cleanupRecorded=true;}
      }
    }catch(error){failure=scopedError(error);}
    finally{
      try{
        for(const seat of seats){
          const {call}=seat;
          nodeId=seat.node.id;operation='p0-cleanup';
          try{
            if(seat.request&&!seat.terminal){
              // A cancel ACK/idle snapshot is not OS or upstream termination.
              // Leave this paid dispatch unresolved and preserve the workspace.
              let status='NO_ACK_RETAINED',readback=null;
              if(seat.agentId){
                status='CANCEL_UNKNOWN';
                try{await call('p0-cancel',()=>seat.remote.cancelAgent(seat.agentId),{collection:false});status='CANCEL_ACK';}catch{}
                try{
                  const observed=await call('p0-cancel-readback',()=>seat.remote.agents.ref(seat.agentId).refresh(),{collection:false});
                  readback=snapshotFields(observed?.agent??observed);
                  verifyAgent(readback,seat.request,seat.native,seat.agentId);
                }catch{readback=null;}
              }
              note(seat,'reconciliation',{jobId:seat.request.jobId,agentId:seat.agentId??null,status,readback,allocation:seat.allocation});
            }else if(seat.session&&!seat.cleanupRecorded){
              note(seat,'cleanup',{status:'RETAINED_FOR_RECONCILIATION',...seat.session.placement});
            }else if(!seat.session&&seat.allocation){
              note(seat,'cleanup',{status:'ALLOCATION_OUTCOME_UNKNOWN',allocation:seat.allocation});
            }
          }catch(error){failure??=scopedError(error);}
        }
        for(const remote of new Set(seats.map(seat=>seat.remote)))await this.close(remote).catch(()=>{});
      }finally{this.cutoff=Infinity;this.reviewing=false;}
    }
    if(failure)throw failure;
    assert(reports.length===2,'P0 requires both authenticated review reports');
    const verdict=deriveP0Verdict(reports,{allowObservations:true});
    return {transport:'paseo',evidenceMode:BUNDLE_EVIDENCE,commit,cycle,bundleManifestSha256:sha256(bundle.manifest),reports,
      skipped:[{nodeId:'reserve',status:'NOT_DISPATCHED',eligibility:'P0_INELIGIBLE'}],cancelled:[],missing:['reserve'],
      quorum:{established:true,validReportCount:2,physicalIds:reports.map(r=>r.physicalId)},execution:{state:'CLOSED'},
      requiresArbitrator:verdict.dispute,...verdict};
  }
}
