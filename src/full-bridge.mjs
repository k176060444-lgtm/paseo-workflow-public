import { assertP0Outbound, selectRepository } from './repo-profile.mjs';
import { assert, checkedId, LOCAL_ROLES, recoveryEnabled, roleModel, sha256, validRoleModel } from './policy.mjs';
import { p0Eligibility, validatedEndpoint } from './p0_paseo.mjs';
import { requestIdPattern, validateModels } from './v3-lite.mjs';
import { redactCredentials } from './credential-guard.mjs';

export const GATE_STAGES = Object.freeze({ '0.1':'WAIT_GATE_01', '0.2':'WAIT_GATE_02', '5.9':'WAIT_GATE_59' });
export const PRIMARY_P0 = Object.freeze({ blind_a:'reviewA', blind_b:'reviewB' });
export const CONFIRMATION_TTL_MS = 60 * 60_000;
const modelPattern=/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+$/;
const affirmative=new Set(['确认','同意','批准','好','好的','行','可以','开始','执行','跑吧','没问题','ok','yes','confirm']);

export function sameKeys(value, keys) {
  return value && typeof value==='object' && !Array.isArray(value) &&
    Object.keys(value).length===keys.length && keys.every(key=>Object.hasOwn(value,key));
}

export function validateOwner(owner) {
  assert(sameKeys(owner,['userId','chatId','sessionKey']) &&
    Object.values(owner).every(v=>typeof v==='string'&&v.length>0&&v.length<=512) &&
    owner.userId===owner.chatId,'approved QQ DM route required');
}

export function validateFullInventory(p0,{template=false}={}) {
  const nodes=p0?.nodes;
  assert(p0?.transport==='paseo'&&Array.isArray(nodes)&&nodes.length===3&&
    new Set(nodes.map(node=>node?.id)).size===3,'full workflow requires both approved physical primary nodes and the ineligible optional entry');
  const rejected=nodes.find(node=>node.id==='reserve');
  assert(rejected?.optional===true&&rejected.role==='blind_c'&&rejected.eligibility?.status==='P0_INELIGIBLE',
    'reserve must remain P0_INELIGIBLE');
  const primaries=Object.entries(PRIMARY_P0).map(([role,id])=>{
    const node=nodes.find(entry=>entry.id===id);
    assert(node?.role===role&&node.optional!==true&&node.harness==='opencode'&&
      p0Eligibility(node).status==='PREFLIGHT_REQUIRED',
      'required native OpenCode P0 seat is missing or ineligible: '+role);
    validatedEndpoint(node);
    if(!template)assert(typeof node.model==='string'&&modelPattern.test(node.model)&&
      node.model.startsWith(node.harness+'/')&&!/antigravity|APPROVED/i.test(node.model),
      'approved P0 model required: '+role);
    return node;
  });
  for(const field of ['physicalId','serverId','paseoUrl','passwordEnv'])
    assert(primaries[0][field]!==primaries[1][field], 'shared P0 '+field);
  if(!template&&primaries.some(node=>node.fallbackModel!==undefined)){
    assert(primaries.every(node=>validRoleModel(node.model,node.harness)&&validRoleModel(node.fallbackModel,node.harness)&&
      node.model!==node.fallbackModel),'P0 requires one distinct backup for each primary');
    validateP0ModelSeparation(primaries);
  }
  return primaries;
}

export function validateP0ModelSeparation([a,b]){
  const modelName=id=>id.split('/').at(-1).toLowerCase();
  const choices=node=>[node.model,node.fallbackModel].filter(Boolean).map(modelName);
  assert(!choices(a).some(name=>choices(b).includes(name)),'P0 primary/backup combinations must be heterogeneous on both physical nodes');
}

export function effectiveP0Nodes(task){
  const nodes=validateFullInventory(task.frozen.p0);
  if(!recoveryEnabled(task))return nodes;
  assert(nodes.every(node=>validRoleModel(node.fallbackModel,node.harness)),'missing frozen P0 backups');
  const selected=nodes.map(node=>({...node,model:roleModel(task,node.role)}));
  validateP0ModelSeparation(selected);
  return selected;
}

export function validateRecoveryModel(task,role,model){
  const cfg=Object.hasOwn(task.frozen.roles,role)?task.frozen.roles[role]:
    task.frozen.p0.nodes?.find(node=>node.role===role&&node.enabled===true&&Object.hasOwn(PRIMARY_P0,role));
  assert(recoveryEnabled(task)&&cfg&&role!=='pro_audit'&&validRoleModel(model,cfg.harness)&&model!==roleModel(task,role),
    'invalid recovery seat, model, or Harness');
  if(Object.hasOwn(PRIMARY_P0,role))effectiveP0Nodes({...task,recoveryModels:{...task.recoveryModels,[role]:model}});
  return cfg;
}

export function checkRecoveryRequest(request,task){
  const {operation,control}=request??{};
  assert(recoveryEnabled(task)&&task.stage==='WAIT_RECOVERY'&&task.status==='PAUSED'&&
    ['retry','switch_model','abort'].includes(operation)&&request.schema===2&&request.requestId===task.id&&
    request.taskId===task.frozen.intake.taskId&&request.stage===task.stage&&
    request.stateSha256===sha256(task),'recovery request must bind the current paused checkpoint');
  validateOwner(control?.owner);
  assert(sha256(control.owner)===task.frozen.intake.ownerSha256&&control.platform==='qqbot'&&control.chatType==='dm'&&
    typeof control.messageId==='string'&&control.messageId.length>0&&control.messageId.length<=512&&
    typeof control.rawText==='string'&&control.rawText.length>0&&control.rawText.length<=512,'authorized QQ recovery event required');
  const text=control.rawText.trim().replace(/[。.!！]+$/u,'').trimEnd();
  const parsed=/^(重试|终止|换模型)(?:[ \t]+#([1-9][0-9]{0,15}))?(?:[ \t]+([a-z_]+)[ \t]+([^ \t]+))?(?:[ \t]+#([1-9][0-9]{0,15}))?$/u.exec(text);
  const verb={retry:'重试',abort:'终止',switch_model:'换模型'}[operation];
  assert(parsed?.[1]===verb&&!(parsed[2]&&parsed[5])&&(!parsed[5]||operation==='switch_model')&&
    (!(parsed[2]||parsed[5])||Number(parsed[2]??parsed[5])===task.frozen.intake.shortNo)&&
    (operation==='switch_model'?parsed[3]===request.role&&parsed[4]===request.model:
      !parsed[3]&&!Object.hasOwn(request,'role')&&!Object.hasOwn(request,'model')),'QQ recovery text differs from requested operation');
  const opened=Date.parse(request.openedAt),observed=Date.parse(control.observedAt),confirmed=Date.parse(control.confirmedAt);
  assert(Number.isFinite(opened)&&Number.isFinite(observed)&&Number.isFinite(confirmed)&&
    opened<=observed+1&&observed<=confirmed+1&&confirmed<=Date.now()+1000&&Date.now()-observed<CONFIRMATION_TTL_MS,
    'QQ recovery message expired or precedes the pause notice');
  return sha256([control.owner.sessionKey,control.owner.chatId,control.messageId]);
}

export function validateSubmission(request, bridge) {
  assert(request?.schema===2&&request.operation==='init'&&requestIdPattern.test(request.requestId??''),
    'full workflow input requires a new two-document proposal');
  validateOwner(request.owner);
  const { requirement,assignmentMatrix }=request;
  const repository=selectRepository(requirement,bridge);
  assertP0Outbound(repository.profile);
  checkedId(requirement.taskId);
  assert(request.taskId===requirement.taskId,'business task ID differs from the requirement document');
  assert(typeof requirement.intent==='string'&&requirement.intent.trim().length>10&&
    requirement.intent.length<=4_000,'requirement intent must be 11–4000 characters');
  assert(sameKeys(assignmentMatrix,['roles','p0'])&&sameKeys(assignmentMatrix.p0,Object.keys(PRIMARY_P0)),
    'assignment matrix must cover local roles and the two primary P0 seats');
  const entries=Object.entries(assignmentMatrix.roles??{});
  const recoveryVersion=request.recoveryVersion;
  assert(recoveryVersion===undefined||recoveryVersion===1,'invalid proposal recovery contract');
  const backups=recoveryVersion?validateModels(bridge.fallbackModels):null;
  if(backups)assert(Number.isSafeInteger(request.shortNo)&&request.shortNo>0,'recovery requires a stable QQ proposal number');
  assert(entries.every(([role,entry])=>sameKeys(entry,backups?['model','harness','fallbackModel']:['model','harness'])&&
    typeof entry.model==='string'&&entry.harness===entry.model.split('/')[0]&&
    (!backups||(entry.fallbackModel===backups[role]&&validRoleModel(entry.fallbackModel,entry.harness)&&
      entry.fallbackModel!==entry.model))),'local role/model/Harness mismatch');
  const models=validateModels(Object.fromEntries(entries.map(([role,entry])=>[role,entry.model])));
  const primaries=validateFullInventory(bridge.p0,{template:true});
  for(const node of primaries){
    const entry=assignmentMatrix.p0[node.role];
    assert(sameKeys(entry,backups?['nodeId','harness','model','fallbackModel']:['nodeId','harness','model'])&&
      entry.nodeId===node.id&&entry.harness===node.harness&&(!backups||entry.fallbackModel===node.fallbackModel),
      'P0 assignment differs from the registered physical seat: '+node.role);
  }
  const p0={...bridge.p0,nodes:bridge.p0.nodes.map(({fallbackModel,...node})=>node.id==='reserve'?node:
    {...node,model:assignmentMatrix.p0[node.role].model,...(backups?{fallbackModel}:{} )})};
  validateFullInventory(p0);
  return {requirement,models,p0,backups,recoveryVersion,repository};
}

// The approval digest always uses the original documents.
export function gate02Summary(alignment) {
  assert(typeof alignment==='string','Controller did not return the exact approval basis');
  const limit=500, note='（节选，全文见 USER_ALIGNMENT.md）';
  const text=redactCredentials(alignment.replace(/\r\n?/gu,'\n')
    .replace(/^[ \t]*(`{3,}|~{3,})[^\n]*\n[\s\S]*?^[ \t]*\1[ \t]*$/gmu,'')
    .replace(/^[ \t]*[\[{][ \t]*\n[\s\S]*?^[ \t]*[\]}][ \t]*$/gmu,'')
    .replace(/^[ \t]*(?:\{[^\n]*\}|\[[ \t]*[\[{"].*\])[ \t]*$/gmu,'')
    .replace(/^#{1,6}[ \t]+([^\n]+)$/gmu,(_,title)=>`【${title.replace(/[ \t]*#+[ \t]*$/u,'').trim()}】`)
    .replace(/#{2,}/gu,'').replace(/`+/gu,'')).trim();
  if(text.length<=limit)return text;
  const sections=text.split(/(?=^(?:【[^\n】]+】$|[一二三四五六七八九十]+、))/mu)
    .map(part=>part.trim()).filter(Boolean);
  const selected=sections.slice(0,5);
  const acceptance=sections.slice(4).find(section=>/验收|acceptance/i.test(section.split('\n',1)[0]));
  if(acceptance)selected[4]=acceptance;
  const segmenter=new Intl.Segmenter('zh',{granularity:'grapheme'});
  let remaining=limit-note.length-2*selected.length;
  const preview=selected.map((part,index)=>{
    const share=index===0&&selected.length>1?Math.floor(remaining*0.38):Math.floor(remaining/(selected.length-index));
    if(part.length<=share){remaining-=part.length;return part;}
    let edge=0;
    for(const {segment,index:offset} of segmenter.segment(part)){
      if(offset+segment.length>=share)break;
      edge=offset+segment.length;
    }
    let snippet=part.slice(0,edge).trimEnd();
    const end=Math.max(snippet.lastIndexOf('\n'),...Array.from(snippet.matchAll(/[。！？；.!?](?=\s|[^A-Za-z0-9]|$)/gu),m=>m.index+1));
    if(end>=share*0.6)snippet=snippet.slice(0,end).trimEnd();
    else if(/[A-Za-z0-9_.\/-]/u.test(part[edge]??''))snippet=snippet.replace(/[A-Za-z0-9_.\/-]+$/u,'').trimEnd();
    const excerpt=snippet+'…';
    remaining-=excerpt.length;
    return excerpt;
  });
  return [...preview,note].join('\n\n');
}

function reportText(value,limit){
  return Array.from(redactCredentials(String(value??'')).replace(/\s+/gu,' ').trim()).slice(0,limit).join('');
}

function testRuns(receipts,readLog){
  return {commands:receipts.length,passed:receipts.filter(row=>row.ok===true).length,
    compiled:receipts.filter(({ok,argv})=>ok===true&&(
      (/^python(?:3)?(?:\.exe)?$/u.test(argv[0])&&argv[1]==='-m'&&['py_compile','compileall'].includes(argv[2]))||
      (/^node(?:\.exe)?$/u.test(argv[0])&&['--check','-c'].includes(argv[1])))).length,
    unittest:receipts.flatMap(row=>{
      if(!row.ok||!row.argv?.includes('unittest'))return [];
      const log=JSON.parse(readLog(row.logSha256).content);
      assert(log.code===0&&!log.timedOut&&!log.truncated&&sha256(log.argv)===sha256(row.argv),
        'terminal report test log does not match its receipt');
      const output=`${log.stdout}\n${log.stderr}`;
      const run=[...output.matchAll(/^Ran ([0-9]+) tests? in [0-9.]+s\r?$/gmu)];
      const ok=[...output.matchAll(/^OK(?: \(skipped=([0-9]+)\))?\r?$/gmu)];
      if(run.length!==1||ok.length!==1)return [];
      return [{total:Number(run[0][1]),skipped:Number(ok[0][1]??0)}];
    })};
}

export function closedWorkReport(task,store,delivery,complianceSha256,changes){
  const read=digest=>store.readEvidenceByDigest(task.id,digest);
  const compliance=read(complianceSha256);
  const certified=JSON.parse(compliance.content);
  assert(compliance.name==='final-compliance.json'&&certified.pass===true&&
    certified.finalSha===delivery.finalSha&&certified.baseSha===delivery.baseSha&&
    certified.taskConfigSha===task.frozen.digest,'terminal report compliance binding mismatch');
  const alignment=read(task.alignmentSha);
  assert(alignment.name==='USER_ALIGNMENT.md','terminal report must use frozen user alignment');
  const goal=alignment.content.trim().split(/(?=^(?:#{1,6}\s|[一二三四五六七八九十]+、))/mu)
    .find(section=>section.trim())?.replace(/^(?:#{1,6}\s|[一二三四五六七八九十]+、)[^\n]*\n/u,'');
  const gateA=testRuns(task.lastA.tests.receipts,read);
  const gateB=Object.fromEntries(['smoke','canary','regression'].map(layer=>
    [layer,testRuns(task.lastB.tests.layers[layer].receipts,read)]));
  const reports=(task.p0Final??task.p0Initial)?.reports??[];
  const p0=certified.p0.map(node=>{
    const report=reports.find(row=>row.nodeId===node.nodeId&&row.commit===delivery.finalSha);
    assert(report&&report.verdict===node.verdict&&node.commit===delivery.finalSha,'terminal report P0 binding mismatch');
    return {node:node.nodeId,verdict:node.verdict,blocking:report.blockingIssues?.length??null};
  });
  return {schema:1,kind:'CLOSED',commit:delivery.finalSha,complianceSha256,baseBranch:task.frozen.repoProfile?.baseBranch??null,
    goal:reportText(goal||task.frozen.intent,520),
    changes:{...changes,files:changes.files.slice(0,60).map(file=>({...file,path:reportText(file.path,160)}))},
    tests:{gateA,gateB},p0,arbitration:certified.arbitrator.verdict};
}

export function stoppedWorkReport({stage,blockedStage,summary,reconcile}){
  return {schema:1,kind:'STOPPED',blockedStage:blockedStage??stage,
    reason:reportText(summary,540),reconcile:Boolean(reconcile)};
}

export function gateBasis(task,gate) {
  return gate==='0.1'?task.frozen.digest:gate==='0.2'?task.alignmentApprovalSha:task.currentSha;
}

export function checkGateApproval(request,task,{historical=false,cancel=false}={}) {
  const gate=request?.gate;
  if(!cancel&&gate==='0.1')assert(!task.frozen.repoProfile?.gate01Hold,'Gate 0.1 scope exceeds repository policy');
  assert(Object.hasOwn(GATE_STAGES,gate)&&request.schema===2&&request.operation===(cancel?'cancel':'approve')&&
    (!cancel||gate!=='5.9')&&request.requestId===task.id&&
    request.taskId===task.frozen.intake?.taskId&&request.stage===GATE_STAGES[gate]&&
    request.digest===gateBasis(task,gate)&&typeof request.digest==='string'&&
    (gate==='5.9'?/^[a-f0-9]{40}$/:/^[a-f0-9]{64}$/).test(request.digest)&&
    /^[a-f0-9]{64}$/.test(request.stateSha256??''),'QQ receipt must bind this exact task, gate and digest');
  if(!historical)assert(task.stage===GATE_STAGES[gate]&&task.status==='WAITING_HUMAN'&&request.stateSha256===sha256(task),
    'waiting Controller state no longer matches the confirmation');
  const event=request.approval;
  validateOwner(event?.owner);
  assert(sha256(event.owner)===task.frozen.intake.ownerSha256&&event.platform==='qqbot'&&event.chatType==='dm'&&
    typeof event.messageId==='string'&&event.messageId.length>0&&event.messageId.length<=512&&
    typeof event.rawText==='string'&&event.rawText.length>0&&event.rawText.length<=512&&
    event.text===`${cancel?'取消':'确认'} V3 ${task.id}`,'authorized QQ DM event receipt required');
  const text=event.rawText.trim().replace(/[。.!！]+$/u,'').trimEnd();
  assert(cancel?/^取消(?:[ \t]+#[1-9][0-9]{0,15})?$/u.test(text):
    affirmative.has(text.toLowerCase())||text===event.text||/^确认[ \t]+#?[1-9][0-9]{0,15}$/u.test(text),
    'QQ message does not express unconditional approval');
  if(cancel&&text.includes('#'))assert(Number(text.split('#')[1])===task.frozen.intake.shortNo,
    'QQ cancellation proposal number mismatch');
  const opened=Date.parse(request.openedAt), observed=Date.parse(event.observedAt), confirmed=Date.parse(event.confirmedAt);
  assert(Number.isFinite(opened)&&Number.isFinite(observed)&&Number.isFinite(confirmed)&&
    opened<=observed+1&&observed<=confirmed+1&&confirmed-opened<CONFIRMATION_TTL_MS&&
    (historical||(confirmed<=Date.now()+1000&&Date.now()-opened<CONFIRMATION_TTL_MS)),
    'QQ approval is expired or precedes the gate notice');
  return sha256([event.owner.sessionKey,event.owner.chatId,event.messageId]);
}

export const FULL_APPROVAL_PROMPT_VERSION = 'CONTROLLER_AUTHORITY_BLOCK_V1';

// Both callers build this from checked Gate receipts. Keep the projection stable
// for Scheme C to reconstruct the same prompt from historical evidence.
export function fullApprovalPrompt(task,{approvalSha256,gate02Sha256,specSha256,gate01Policy}) {
  const {frozen}=task;
  assert(frozen.mode==='V3_FULL'&&/^[a-f0-9]{64}$/.test(approvalSha256??'')&&
    /^[a-f0-9]{64}$/.test(gate02Sha256??'')&&/^[a-f0-9]{64}$/.test(specSha256??'')&&
    specSha256===task.taskSpecSha,
    'Controller prompt requires verified Gate 0.1 and Gate 0.2 receipts');
  const roles=Object.fromEntries(LOCAL_ROLES.map(role=>{
    const {harness,model,fallbackModel}=frozen.roles[role];
    return [role,{harness,model,...(fallbackModel?{fallbackModel}:{})}];
  }));
  const p0=frozen.p0.nodes.map(({id,role,harness,model,fallbackModel,enabled,optional,eligibility})=>({
    nodeId:id,role,harness,model,...(fallbackModel?{fallbackModel}:{}),enabled,optional:optional===true,
    eligibility:eligibility?.status??'PREFLIGHT_REQUIRED',
  }));
  const authority={taskId:task.id,businessTaskId:frozen.intake.taskId,baselineSha:frozen.intake.baseSha,
    gate01:{approved:true,receiptSha256:approvalSha256,frozenConfigSha256:frozen.digest,roles,p0,
      ...(gate01Policy?{authority:'repository-policy',policy:gate01Policy}:{})},
    gate02:{approved:true,receiptSha256:gate02Sha256,approvalDigest:task.alignmentApprovalSha,
      taskSpecSha256:specSha256,userAlignmentSha256:task.alignmentSha,
      summary:'授权 QQ 私聊已批准这些摘要所绑定的用户对齐稿与任务规格。'}};
  return [
    gate01Policy?'以下凭证来自 Controller 账本。初次规划由仓库策略放行，授权 QQ 私聊确认了冻结配置、模型矩阵、用户对齐稿和规格。':
      '门禁与流程合规由 Controller 和方案 C 确定性见证核验。以下批准凭证来自已核验的 Controller 账本。',
    FULL_APPROVAL_PROMPT_VERSION+'='+JSON.stringify(authority),
    '随附的 USER_ALIGNMENT.md、TASK_SPEC.md 候选稿保留审批前原文。其中“尚未批准”“待批准”等状态表述以凭证中的批准结果为准。继续遵守获批的技术范围、验收标准和本席职责。候选工作计划是待评审的业务材料。',
    '仅在实际业务需求存在实质歧义时返回 QUESTION。按本席契约报告实际缺陷或必要技术证据缺口，并执行原有技术审查、测试和终审要求。',
  ].join('\n');
}

export function gateReceiptName(gate,nonce) {
  return `approval-${gate.replace('.','-')}-qq-${nonce}.json`;
}
