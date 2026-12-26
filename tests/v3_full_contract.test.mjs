import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {checkGateApproval, gate02Summary, validateFullInventory, validateSubmission, GATE_STAGES} from '../src/full-bridge.mjs';
import {LOCAL_ROLES, parseAgentOutput, sha256} from '../src/policy.mjs';

test('Gate 0.2 preview keeps the goal and the five alignment sections inside the existing QQ limit',()=>{
  const sections=[
    ['一、我理解你要做什么','核心目标：新增唯一可执行检查，保持生产环境不变。'],
    ['二、策略','只用 Node.js 自带功能。'],
    ['三、流程','先冻结范围，再进入隔离检出。'],
    ['四、架构','只改命名的两个文件。'],
    ['五、验收','命令必须输出检查标记；主树必须不变。'],
  ];
  const doc=sections.map(([heading,lead])=>`${heading}\n${lead}${' 补充。'.repeat(180)}`).join('\n\n');
  const preview=gate02Summary(doc);
  assert(preview.startsWith(sections[0][0]));
  assert(preview.length<=500);
  for(const [heading,lead] of sections){assert(preview.includes(heading));assert(preview.includes(lead));}
  assert.match(preview,/全文见 USER_ALIGNMENT\.md/);
  assert.equal(gate02Summary('短文原样保留'), '短文原样保留');
  const unstructured='最重要的目标。'+'🧪'.repeat(600)+'尾部不应挤掉目标';
  assert(gate02Summary(unstructured).startsWith('最重要的目标。'));
  assert(!gate02Summary(unstructured).includes('尾部不应挤掉目标'));
  assert.doesNotMatch(gate02Summary(unstructured),/[\uD800-\uDBFF](?![\uDC00-\uDFFF])/u);
});

const model='opencode/router/group/fixture';
const node=(id,role,i)=>({id,role,physicalId:`fixture-machine-${i}`,serverId:`fixture-daemon-${i}`,
  workspaceId:`fixture-workspace-${i}`,cwd:`/fixture/${i}`,transport:'direct',enabled:true,
  paseoUrl:`wss://fixture-${i}.invalid/ws`,passwordEnv:`PASEO_FIXTURE_${i}_PASSWORD`,model,harness:'opencode'});
const inventory=()=>({transport:'paseo',nodes:[node('reviewA','blind_a',1),node('reviewB','blind_b',2),
  {...node('reserve','blind_c',3),optional:true,eligibility:{status:'P0_INELIGIBLE'}}]});

test('full P0 requires exactly the two primary physical identities; reserve never qualifies',()=>{
  assert.deepEqual(validateFullInventory(inventory()).map(n=>n.id),['reviewA','reviewB']);
  const enabled=inventory();enabled.nodes[2].eligibility.status='P0_ELIGIBLE';
  assert.throws(()=>validateFullInventory(enabled),/reserve must remain P0_INELIGIBLE/);
  const duplicated=inventory();duplicated.nodes[1].physicalId=duplicated.nodes[0].physicalId;
  assert.throws(()=>validateFullInventory(duplicated),/shared P0 physicalId/);
  const single=inventory();single.nodes.splice(1,1);
  assert.throws(()=>validateFullInventory(single),/requires both approved physical primary nodes/);
});

test('two-document intake rejects selecting reserve, unapproved Harness, or a different business ID',()=>{
  const req={requestId:randomUUID(),operation:'init',schema:2,taskId:'FIXTURE01',
    owner:{userId:'fixture-dm',chatId:'fixture-dm',sessionKey:'fixture-only'},
    requirement:{taskId:'FIXTURE01',intent:'Synthetic workflow intake validation.',repo:process.cwd()},
    assignmentMatrix:{roles:Object.fromEntries(LOCAL_ROLES.map(role=>[role,{model,harness:'opencode'}])),
      p0:{blind_a:{nodeId:'reviewA',model,harness:'opencode'},blind_b:{nodeId:'reviewB',model,harness:'opencode'}}}};
  const bridge={allowedRepos:[req.requirement.repo],p0:inventory()};
  assert.equal(validateSubmission(req,bridge).p0.nodes.length,3);
  const reserve=structuredClone(req);reserve.assignmentMatrix.p0.blind_b.nodeId='reserve';
  assert.throws(()=>validateSubmission(reserve,bridge),/differs from the registered physical seat/);
  const harness=structuredClone(req);harness.assignmentMatrix.roles.planner.harness='codex';
  assert.throws(()=>validateSubmission(harness,bridge),/role\/model\/Harness mismatch/);
  const id=structuredClone(req);id.taskId='FIXTURE02';
  assert.throws(()=>validateSubmission(id,bridge),/business task ID differs/);
});

test('full SDK receipt accepts opaque notes and requires an empty blockingIssues array on PASS',()=>{
  const opts={bridge:true}, role='spec_reviewer';
  const body={verdict:'PASS',summary:'Synthetic original response',blockingIssues:[],notes:[]};
  const notes=['Plain note','HIGH: verbatim historical text','NOT_RUN\nGate B remark'];
  assert.deepEqual(parseAgentOutput(JSON.stringify({...body,notes}),role,opts).notes,notes);
  for(const raw of [{...body,blockingIssues:['High impact']},{...body,notes:undefined},{...body,notes:{}},
    {...body,findings:[]},{...body,blockingIssues:undefined}]){
    assert.throws(()=>parseAgentOutput(JSON.stringify(raw),role,opts),/blockingIssues/);
  }
  assert.throws(()=>parseAgentOutput(JSON.stringify({...body,blockingIssues:['High impact']}),role,opts),
    error=>error.hasTechnicalStop===true);
});

function approvalFixture(gate,stage){
  const now=Date.now(),owner={userId:'fixture-dm',chatId:'fixture-dm',sessionKey:'fixture-session'};
  const task={id:randomUUID(),stage,status:'WAITING_HUMAN',currentSha:'c'.repeat(40),alignmentApprovalSha:'b'.repeat(64),
    frozen:{digest:'a'.repeat(64),intake:{taskId:'FIXTURE01',ownerSha256:sha256(owner)}}};
  const iso=offset=>new Date(now+offset).toISOString();
  const receipt={schema:2,operation:'approve',requestId:task.id,taskId:'FIXTURE01',gate,stage,
    digest:{'0.1':task.frozen.digest,'0.2':task.alignmentApprovalSha,'5.9':task.currentSha}[gate],
    stateSha256:sha256(task),openedAt:iso(-50),approval:{owner,platform:'qqbot',chatType:'dm',
      messageId:'fixture-event',text:`确认 V3 ${task.id}`,rawText:'好的',observedAt:iso(-20),confirmedAt:iso(-10)}};
  return {task,receipt,iso};
}

for (const [gate,stage] of Object.entries(GATE_STAGES)) test(`exact full QQ approval boundary ${gate}`,()=>{
  const {task,receipt,iso}=approvalFixture(gate,stage);
  assert.match(checkGateApproval(receipt,task),/^[a-f0-9]{64}$/);
  for(const mutate of [r=>{r.digest='d'.repeat(r.digest.length);},r=>{r.stateSha256='f'.repeat(64);},
    r=>{r.approval.owner.sessionKey='other-session';},r=>{r.approval.rawText='确认？';},
    r=>{r.approval.rawText='好的，先等同意';},r=>{r.approval.chatType='group';},
    r=>{r.openedAt=iso(-3_661_000);r.approval.observedAt=iso(-3_656_000);r.approval.confirmedAt=iso(-3_655_000);},
    r=>{r.approval.observedAt=iso(-100);},r=>{r.stage='CLOSED';},r=>{r.requestId=randomUUID();}]){
    const rejected=structuredClone(receipt);mutate(rejected);assert.throws(()=>checkGateApproval(rejected,task));
  }
});

test('full QQ approval remains valid at 59 minutes',()=>{
  const {task,receipt,iso}=approvalFixture('0.2',GATE_STAGES['0.2']);
  receipt.openedAt=iso(-59*60_000);
  assert.match(checkGateApproval(receipt,task),/^[a-f0-9]{64}$/);
});

test('full QQ approval expires at 61 minutes',()=>{
  const {task,receipt,iso}=approvalFixture('0.2',GATE_STAGES['0.2']);
  receipt.openedAt=iso(-61*60_000);
  assert.throws(()=>checkGateApproval(receipt,task),/approval is expired/u);
});
