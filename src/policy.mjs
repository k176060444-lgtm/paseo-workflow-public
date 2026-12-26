import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';
import { freezeRepository } from './repo-profile.mjs';

export const ROLE_PERMISSIONS = Object.freeze({
  planner: 'READ_ONLY', worker: 'WORKSPACE_WRITE',
  spec_reviewer: 'READ_ONLY', quality_reviewer: 'READ_ONLY',
  tester_gate_a: 'TEST_ONLY', worker_remediation: 'WORKSPACE_WRITE',
  tester_gate_b: 'TEST_ONLY', arbitrator: 'READ_ONLY', pro_audit: 'READ_ONLY',
  blind_a: 'READ_ONLY', blind_b: 'READ_ONLY', blind_c: 'READ_ONLY',
});
export const LOCAL_ROLES = Object.freeze(['planner', 'worker', 'spec_reviewer', 'quality_reviewer',
  'tester_gate_a', 'worker_remediation', 'tester_gate_b', 'arbitrator', 'pro_audit']);
export const MAX_A = 10;
export const MAX_B = 10;
export const TERMINAL = new Set(['WAIT_GATE_01', 'WAIT_GATE_02', 'WAIT_GATE_59', 'WAIT_HUMAN',
  'NEEDS_RECONCILIATION', 'BLOCKED', 'STOPPED_BUDGET', 'CLOSED', 'WAIT_RECOVERY', 'ABORTED']);

export const recoveryEnabled=task=>task?.frozen?.recoveryVersion===1;
export const reworkEnabled=task=>recoveryEnabled(task)&&task.frozen.reworkVersion===1;
export const MAX_SEAT_FORMAT_RETRIES=2;
export const MAX_STAGE_ROLLBACKS=2;
export const ROLLBACK_STAGES=Object.freeze(['A_WORKER','A_REVIEW','A_TEST','P0_INITIAL','B_ENTER',
  'B_WORKER','B_REVIEW','B_TEST','P0_FINAL','ARBITRATOR']);
export const PROCESS_AUDIT_VERSION='PASEO_PROCESS_AUDIT_OUTPUT_V1';
export const PROCESS_GAP_RULES = 'For PASS, omit processGap or set it to JSON null. Include a processGap object only with QUESTION or FAIL for a verified blocking upstream gap.';
export const ARBITRATOR_INLINE_REPORT = 'For this read-only dispatch, deliver the arbitration report inline in the reply. Do not create ARBITRATION_REPORT.md or report its absence as a processGap.';
export const processAuditPhase=phase=>typeof phase==='string'&&/^process-audit-[a-f0-9-]{36}$/u.test(phase);
export const executionTag=id=>id.replaceAll('-','').slice(0,12);
export const testPhase=(task,phase)=>task.executionEpoch?`${phase}-S${executionTag(task.executionEpoch)}`:phase;
export const activeHistory=task=>{
  const dropped=new Set(task.supersededEvidence??[]);
  return task.history.filter(entry=>!dropped.has(entry.evidenceSha256));
};

export const groupModelPattern=/^(?:opencode\/router|codex)\/group\/[A-Za-z0-9][A-Za-z0-9_.-]{0,96}$/u;
export function validRoleModel(model,harness){
  return typeof model==='string'&&groupModelPattern.test(model)&&model.startsWith(harness+'/')&&!/antigravity/iu.test(model);
}
export function roleModel(task,role){
  const planned=task.frozen.roles[role]??task.frozen.p0?.nodes?.find(node=>node.role===role&&node.enabled===true);
  assert(planned,'unknown workflow model seat');
  return recoveryEnabled(task)&&Object.hasOwn(task.recoveryModels??{},role)?task.recoveryModels[role]:planned.model;
}
export function upstreamCode(details){
  if(!details||details.blockedCategory)return null;
  const {statusCode,connectionCode}=details;
  if(statusCode===402||statusCode===429||Number.isInteger(statusCode)&&statusCode>=500&&statusCode<=599)
    return `HTTP_${statusCode}`;
  if(['UPSTREAM_TIMEOUT','API_CONNECTION_TIMEOUT','UND_ERR_CONNECT_TIMEOUT','ETIMEDOUT','ECONNRESET',
    'ECONNREFUSED','EAI_AGAIN'].includes(connectionCode))return connectionCode;
  return null;
}

export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`;
  return JSON.stringify(value);
}
export const sha256 = value => createHash('sha256').update(typeof value === 'string' ? value : canonical(value)).digest('hex');
export function assert(condition, message) { if (!condition) throw new Error(message); }
export const LOCAL_GATE_POLICY_VERSION='PASEO_LOCAL_GATES_V1';
const boundedRepository=frozen=>frozen?.mode==='V3_FULL'&&Boolean(frozen.repoProfile?.repoId)&&
  !frozen.repoProfile.gate01Hold&&frozen.repoProfile.scope?.allowProtectedFiles===false;
export const autoGate01=frozen=>boundedRepository(frozen)&&frozen.repoProfile.autoApproveGate01===true;
export const humanUpstreamRecovery=frozen=>autoGate01(frozen)||
  (boundedRepository(frozen)&&frozen.repoProfile.autoCloseLocalDelivery===true);

export function alignmentApprovalDigest(task){
  return sha256({alignmentSha:task.alignmentSha,taskSpecSha:task.taskSpecSha,
    ...(autoGate01(task.frozen)?{frozenConfigSha256:task.frozen.digest}:{})});
}

export function gate01PolicyReceipt(task){
  const {id,frozen}=task;
  assert(autoGate01(frozen),'Gate 0.1 is not authorized by repository policy');
  return {authority:'repository-policy',policy:LOCAL_GATE_POLICY_VERSION,gate:'0.1',taskId:id,
    repository:frozen.repoProfile.repoId,baseBranch:frozen.repoProfile.baseBranch,baseSha:frozen.intake.baseSha,
    frozenConfigSha256:frozen.digest,modelMatrixSha256:sha256({roles:frozen.roles,p0:frozen.p0})};
}

export function autoLocalClose(task){
  const {frozen,currentSha,finalArbitration}=task;
  const final=task.p0Final??task.p0Initial;
  return boundedRepository(frozen)&&frozen.repoProfile.autoCloseLocalDelivery===true&&
    frozen.repoProfile.delivery?.mode==='local'&&!task.inflight&&task.baseSha!==currentSha&&
    final?.passed===true&&final.commit===currentSha&&
    final.reports?.length===2&&new Set(final.reports.map(row=>row.physicalId)).size===2&&
    final.reports.every(row=>row.verdict==='PASS'&&row.commit===currentSha)&&
    !finalArbitration?.disputeResolution&&finalArbitration?.verdict==='PASS'&&finalArbitration.sha===currentSha;
}

export function localClosePolicyReceipt(task,complianceSha256){
  assert(autoLocalClose(task)&&/^[a-f0-9]{64}$/u.test(complianceSha256),'standard local delivery policy did not pass');
  return {authority:'repository-policy',policy:LOCAL_GATE_POLICY_VERSION,gate:'5.9',taskId:task.id,
    repository:task.frozen.repoProfile.repoId,frozenConfigSha256:task.frozen.digest,
    baseSha:task.baseSha,finalSha:task.currentSha,complianceSha256};
}

export function checkedId(s) { assert(typeof s === 'string' && /^[a-zA-Z0-9_-]{4,64}$/.test(s), 'invalid task ID'); return s; }
export function within(base, p) {
  const resolved = path.resolve(base, p);
  assert(resolved.startsWith(path.resolve(base) + path.sep), `path escapes approved root: ${p}`);
  return resolved;
}
export function freezeConfig(configFile, intentFile) {
  const configPath = realpathSync(configFile);
  const root = path.dirname(configPath);
  const assetRoot = path.resolve(root, '..'); // config/ and souls/ are siblings in this project
  const config = JSON.parse(readFileSync(configPath, 'utf8'));
  assert(config.schema === 1, 'role matrix schema must be 1');
  assert(config.project && typeof config.project.repo === 'string', 'missing project.repo');
  assert(Array.isArray(config.tests?.commands) && config.tests.commands.length > 0, 'approved test commands required');
  for (const cmd of config.tests.commands) {
    assert(Array.isArray(cmd) && cmd.length >= 2 && cmd.every(x => typeof x === 'string' && x.length), 'test commands must be argv arrays');
  }
  // Gate B MUST run three separately approved layers. A single repeated
  // generic test command cannot be silently presented as Smoke/Canary/Regression.
  const layers=config.tests.gateB;
  assert(layers&&typeof layers==='object'&&!Array.isArray(layers),
    'Gate B needs user-approved smoke/canary/regression command matrix');
  for(const layer of ['smoke','canary','regression']){
    const group=layers[layer];
    assert(Array.isArray(group)&&group.length>0&&group.every(cmd=>
      Array.isArray(cmd)&&cmd.length>=2&&cmd.every(a=>typeof a==='string'&&a.length>0)),
      'Gate B '+layer+' must have independently approved argv commands');
  }
  const souls = {};
  const resolvedRoles = {};
  for (const role of LOCAL_ROLES) {
    const item = config.roles?.[role];
    assert(item && ['codex', 'opencode'].includes(item.harness), `invalid harness for ${role}`);
    assert(typeof item.model === 'string' && item.model.includes('/') && !item.model.includes('<'), `unapproved provider/model for ${role}`);
    assert(item.model.split('/')[0] === item.harness, `harness/model mismatch for ${role}`);
    assert(typeof item.soul === 'string', `missing soul for ${role}`);
    const source = within(assetRoot, path.resolve(root, item.soul));
    const data = readFileSync(source, 'utf8');
    assert(data.trim().length > 50, `empty soul: ${role}`);
    souls[role] = { text: data, sha256: sha256(data) };
    resolvedRoles[role] = { harness: item.harness, model: item.model, soul: item.soul };
    if(config.recoveryVersion===1){
      assert(validRoleModel(item.model,item.harness)&&validRoleModel(item.fallbackModel,item.harness)&&
        item.fallbackModel!==item.model,`invalid 1+1 recovery model assignment for ${role}`);
      resolvedRoles[role].fallbackModel=item.fallbackModel;
    }
  }
  for (const role of ['blind_a','blind_b','blind_c']) {
    const item = config.roles?.[role];
    if (!item) continue;
    assert(typeof item.soul === 'string', `missing soul ${role}`);
    const data = readFileSync(within(assetRoot, path.resolve(root, item.soul)), 'utf8');
    souls[role] = { text:data, sha256:sha256(data) };
  }
  const intent = readFileSync(intentFile, 'utf8');
  assert(intent.trim().length > 10, 'empty task intent');
  const frozen = { schema: 1, intent, intentSha256:sha256(intent), roles:resolvedRoles, souls,
    tests: config.tests, project: {repo:path.resolve(root, config.project.repo), baseRef:config.project.baseRef ?? 'HEAD'},
    p0: {transport:config.p0?.transport??'paseo',...(config.p0??{})}, policy: {maxA:MAX_A,maxB:MAX_B,permissions:ROLE_PERMISSIONS},
    runtime: {paseoUrl:config.runtime?.paseoUrl ?? 'ws://127.0.0.1:6767/ws'},
    source: { configFile:configPath }};
  if(config.intake!==undefined)frozen.intake=config.intake;
  if(config.repoProfile!==undefined)frozen.repoProfile=freezeRepository(config.repoProfile,frozen.project,frozen.intake);
  if(config.recoveryVersion!==undefined){
    assert(config.recoveryVersion===1,'unsupported recovery contract');
    frozen.recoveryVersion=config.recoveryVersion;
  }
  if(config.reworkVersion!==undefined){
    assert(config.reworkVersion===1&&config.recoveryVersion===1,'unsupported process rework contract');
    frozen.reworkVersion=config.reworkVersion;
  }
  frozen.digest = sha256(frozen);
  return frozen;
}

export const GATE_B_LAYERS=Object.freeze(['smoke','canary','regression']);
export function verifyGateBTests(t){
  const matrix=t?.frozen?.tests?.gateB,tests=t?.lastB?.tests;
  assert(matrix&&tests?.pass===true&&tests.layers&&Array.isArray(tests.receipts),
    'Tester B missing independently approved complete Smoke/Canary/Regression receipts');
  const flattened=[];
  for(const layer of GATE_B_LAYERS){
    const approved=matrix[layer],recorded=tests.layers[layer];
    assert(Array.isArray(approved)&&approved.length>0&&recorded?.pass===true&&
      Array.isArray(recorded.receipts)&&recorded.receipts.length===approved.length,
      'Tester B '+layer+' has missing or failed evidence');
    for(let i=0;i<approved.length;i++){
      const receipt=recorded.receipts[i];
      assert(receipt?.ok===true&&receipt.code===0&&
        sha256(receipt.argv)===sha256(approved[i])&&
        /^[a-f0-9]{64}$/.test(receipt.logSha256??''),
        'Tester B '+layer+' executed a command outside the approved matrix');
      flattened.push({...receipt,layer});
    }
  }
  assert(sha256(flattened)===sha256(tests.receipts),
    'Tester B flattened original receipts do not match three authenticated layers');
  return true;
}
export const WORKER_COMMAND_POLICY_VERSION = 1;

export function workerCommandPolicy(task, role, {legacy = false} = {}) {
  if (ROLE_PERMISSIONS[role] !== 'WORKSPACE_WRITE') return null;
  const commands = task.frozen.tests?.commands ?? [];
  const legacyBash = approvedTestBash(commands);
  const bash = {...legacyBash};
  const scope = task.frozen.repoProfile;
  const allowAbsolute = !legacy && task.frozen.mode === 'V3_FULL' && scope?.repoId &&
    task.frozen.roles[role]?.harness === 'opencode';
  const argv = [];
  const windowsBash = new Set();
  for (const command of commands) {
    if (!Array.isArray(command)) continue;
    if (command.every(isTestToken) && legacyBash[command.join(' ')] === 'allow') {
      argv.push(command);
      continue;
    }
    if (!allowAbsolute) continue;
    const forms = windowsWorkerBash(command, [scope.path, task.worktree]);
    if (!forms.length) continue;
    argv.push(command);
    for (const form of forms) {
      bash[form] = 'allow';
      windowsBash.add(form);
    }
  }
  return {argv, bash, windowsBash: [...windowsBash]};
}

export function workerReceiptDifferences(commands,receipts){
  return commands.flatMap((argv,i)=>{
    const found=receipts?.find(receipt=>canonical(receipt.argv)===canonical(argv));
    if(found?.exitCode===0)return [];
    return [{field:`$.commandReceipts[${i}]`,expected:{argv,exitCode:0},
      actual:found?{exitCode:found.exitCode}:'MISSING'}];
  });
}

const TEST_BINARIES = new Set(['git','node','npm','pnpm','yarn','python','python3','pytest',
  'cargo','go','dotnet','mvn','gradle']);
const TEST_TOKEN = /^[A-Za-z0-9_.:/@+=-]+$/u;
const isTestToken = value => typeof value === 'string' && TEST_TOKEN.test(value);
const EVAL_FLAGS = new Set(['-c','-e','--eval','--require','-r']);

function approvedTestBash(commands=[]){
  const allowed={'*':'deny','git status':'allow','git diff':'allow'};
  for(const argv of commands){
    if(!Array.isArray(argv)||!TEST_BINARIES.has(argv[0])||
      !argv.every(s=>typeof s==='string'&&TEST_TOKEN.test(s)))continue;
    if(argv[0]==='git'&&argv.join(' ')!=='git diff --check')continue;
    if(argv.slice(1).some(s=>EVAL_FLAGS.has(s)))continue;
    allowed[argv.join(' ')]='allow';
  }
  return allowed;
}

function windowsWorkerBash(argv, roots) {
  const [exe, ...args] = argv;
  if (typeof exe !== 'string' || !args.length) return [];
  const executable = exe.replaceAll('\\', '/');
  if (!/^[A-Z]:\/(?:[A-Z0-9_.+ -]+\/)*[A-Z0-9_.+ -]+\.exe$/iu.test(executable) ||
      executable.slice(3).split('/').some(part => /[. ]$/u.test(part))) return [];
  const binary = path.win32.basename(executable).toLowerCase().slice(0, -4);
  if (!TEST_BINARIES.has(binary) || args.some(arg => typeof arg !== 'string' ||
      !TEST_TOKEN.test(arg) || EVAL_FLAGS.has(arg.toLowerCase()))) return [];
  if (binary === 'git' && args.join(' ') !== 'diff --check') return [];
  if (roots.some(root => {
    if (!root) return false;
    const relative = path.win32.relative(root, executable);
    return relative !== '..' && !relative.startsWith('..\\') && !path.win32.isAbsolute(relative);
  })) return [];

  // OpenCode matches the shell's command text, with slash normalization on both sides.
  // Only the executable may be quoted. The call operator is a fixed PowerShell form.
  const suffix = ' ' + args.join(' ');
  const forms = executable.includes(' ') ? [] : [executable + suffix];
  for (const quote of ['"', "'"]) {
    const quoted = quote + executable + quote + suffix;
    forms.push(quoted, '& ' + quoted);
  }
  return forms;
}
// Paseo OpenCode requires explicit keys. A wildcard permission is unsupported.
export function openCodeReadOnlyPermissions(){
  return {
    read:'allow',glob:'allow',grep:'allow',list:'allow',
    edit:'deny',bash:'deny',task:'deny',external_directory:'deny',todowrite:'deny',
    question:'deny',webfetch:'deny',websearch:'deny',codesearch:'deny',repo_clone:'deny',
    repo_overview:'deny',lsp:'deny',doom_loop:'deny',skill:'deny',
  };
}
export function providerOptions(role, harness,approvedTestCommands=[],{lite=false,fullReadOnly=false,processAudit=false,workerBash}={}) {
  const permission = fullReadOnly&&FULL_READ_ONLY_ROLES.includes(role)?'READ_ONLY':ROLE_PERMISSIONS[role];
  assert(permission, 'unrecognized role');
  if (harness === 'codex') {
    if (permission === 'READ_ONLY') return {sandbox_mode:'read-only',approval_policy:'never',web_search:'disabled'};
    if (permission === 'TEST_ONLY') return {sandbox_mode:'workspace-write',approval_policy:'never',sandbox_workspace_write:{network_access:false}};
    if (permission === 'WORKSPACE_WRITE') return {sandbox_mode:'workspace-write',approval_policy:'never', sandbox_workspace_write:{network_access:false}};
    // TEST_ONLY is NOT native to Codex; the dedicated disposable test workspace is mandatory.
    return {sandbox_mode:'workspace-write',approval_policy:'never',sandbox_workspace_write:{network_access:false}};
  }
  if (harness === 'opencode') {
    if(processAudit&&role==='pro_audit')return {permission:openCodeReadOnlyPermissions()};
    if (permission === 'READ_ONLY') return {permission:{read:'allow',glob:'allow',grep:'allow',list:'allow',edit:'deny',bash:'deny',external_directory:'deny',task:'deny',webfetch:'deny',websearch:'deny'}};
    if (permission === 'TEST_ONLY') return {permission:{read:'allow',glob:'allow',grep:'allow',list:'allow',edit:'allow',bash:approvedTestBash(approvedTestCommands),external_directory:'deny',task:'deny',webfetch:'deny',websearch:'deny'}};
    if (permission === 'WORKSPACE_WRITE') {
      const bash = workerBash ? {...workerBash} : approvedTestBash(approvedTestCommands);
      if(lite&&(role==='worker'||role==='worker_remediation'))bash['git rev-parse HEAD']='allow';
      return {permission:{read:'allow',glob:'allow',grep:'allow',list:'allow',edit:'allow',bash,external_directory:'deny',webfetch:'deny',websearch:'deny'}};
    }
    return {permission:{read:'allow',glob:'allow',grep:'allow',list:'allow',edit:'allow',bash:'deny',external_directory:'deny',webfetch:'deny',websearch:'deny'}};
  }
  throw new Error(`unsupported harness ${harness}`);
}

// Accept a strict final JSON object OR a Markdown report followed by a final
// fenced/bare JSON envelope. Never interpret arbitrary prose as PASS (R2-006).
export function finalJsonEnvelope(raw, role='agent') {
  return terminalEnvelope(raw,role).obj;
}

function terminalEnvelope(raw,role) {
  assert(typeof raw==='string','agent result must be text');
  // JSON verdicts are security decisions, not examples: find every complete
  // standalone line-start verdict object, then require exactly ONE. In
  // particular, FAIL followed by PASS must never silently return PASS.
  const results=[];
  for(const match of raw.matchAll(/(?:^|\r?\n)[ \t]*(?=\{)/g)){
    const start=match.index+match[0].length;
    let depth=0,inString=false,escaped=false,end=-1;
    for(let i=start;i<raw.length;i++){
      const c=raw[i];
      if(inString){
        if(escaped)escaped=false;
        else if(c==='\\')escaped=true;
        else if(c==='"')inString=false;
        continue;
      }
      if(c==='"'){inString=true;continue;}
      if(c==='{')depth++;
      else if(c==='}'){if(--depth===0){end=i+1;break;}if(depth<0)break;}
    }
    if(end<0)continue;
    try {
      const obj=JSON.parse(raw.slice(start,end));
      if(obj&&typeof obj==='object'&&!Array.isArray(obj)&&typeof obj.verdict==='string')
        results.push({obj,start,end});
    } catch{}
  }
  if(results.length!==1){
    const error=new Error(`${role}: ambiguous or missing final JSON verdict object; manual reconciliation required`);
    error.hasTechnicalStop=results.some(({obj})=>['FAIL','QUESTION','NEEDS_SPECIALIST','REQUEST_CHANGES',
      'REJECT','NEEDS_CLARIFICATION','UNVERIFIED'].includes(obj.verdict));
    throw error;
  }
  const suffix=raw.slice(results[0].end).trim();
  if(suffix!==''&&suffix!=='```'){
    const error=new Error(`${role}: final JSON verdict must be terminal; manual reconciliation required`);
    const verdict=normalizeVerdict(results[0].obj.verdict,role);
    error.hasTechnicalStop=verdict==='FAIL'||PAUSE(verdict);
    throw error;
  }
  const {obj,start}=results[0];
  return {obj,precedingReport:raw.slice(0,start)};
}
// Normalize legacy Soul verdicts at the input trust boundary, never in signed
// payloads. Gate-specific PASS aliases are accepted only for their Tester.
export function normalizeVerdict(value,role){
  const base={APPROVE:'PASS',REQUEST_CHANGES:'FAIL',REJECT:'FAIL',
    NEEDS_CLARIFICATION:'QUESTION',UNVERIFIED:'QUESTION'};
  if(value==='GATE_A_PASS'){
    assert(role==='tester_gate_a','Gate A PASS from wrong role');return 'PASS';
  }
  if(value==='GATE_B_PASS'){
    assert(role==='tester_gate_b','Gate B PASS from wrong role');return 'PASS';
  }
  return base[value]??value;
}
export function skipsP0(frozen) {
  const nodes=frozen?.p0?.nodes??[];
  return frozen?.mode==='V3_LITE'&&Array.isArray(nodes)&&nodes.length===0;
}

export const LITE_PLANNING_APPROVAL = 'V3 Lite approval: QQ Gate 0.1 is the only human approval gate. ' +
  'The Controller freezes the audited candidate specification before detailed planning.';

export const LITE_PLAN_REVIEW_PHASES = Object.freeze([
  Object.freeze({planner:'planner-detail',review:'workplan-scope-review'}),
  Object.freeze({planner:'planner-detail-revision',review:'workplan-scope-review-revision'}),
]);

const isDetailedPlannerPhase = phase => LITE_PLAN_REVIEW_PHASES.some(round=>round.planner===phase);

const NOTE_LABEL = '(?:INFO|VERIFIED|LOW|ADVISORY|OBSERVATION)';
const NOTE_PREFIX = new RegExp(String.raw`^(?:(?:\[\s*${NOTE_LABEL}\s*\]\s*[:：–—-]?|${NOTE_LABEL}\s*[:：–—-])\s*)+`,'iu');
const BLOCKING_LEVEL = 'MEDIUM|HIGH|BLOCKER|CRITICAL|FAIL|QUESTION|P0|P1';
function blockingPrefix(levels) {
  const label = `(?:${levels})`;
  return new RegExp(String.raw`^(?:\[\s*${label}\s*\]|severity\s*[:：=]\s*${label}\b|${label}\s*(?=[:：=–—-]|$))`,'iu');
}
const LITE_BLOCKING_PREFIX = blockingPrefix(BLOCKING_LEVEL);
const FULL_BLOCKING_PREFIX = blockingPrefix('IMPORTANT|'+BLOCKING_LEVEL);
const WORKER_VERDICTS = Object.freeze(['PASS','FAIL','QUESTION','NEEDS_SPECIALIST']);
const ROLE_VERDICTS = Object.freeze([...WORKER_VERDICTS,'APPROVE_WITH_COMMENTS']);
const LINE_BREAK = /[\r\n\v\f\u0085\u2028\u2029]/u;
const LITE_CLAUSE_BREAK = /[;；。]|[.!?]\s+/u;
const FULL_CLAUSE_BREAK = /[,，;；。\r\n\v\f\u0085\u2028\u2029]|[.!?]\s+|[ \t]+[–—-][ \t]+/u;

export const LITE_REPLY_RULES = 'Use empty findings or single-line non-blocking observations with PASS. '+
  'Prefer INFO: or VERIFIED: for observations. Plain single-line observations are accepted. '+
  'Do not include severity or clarification items with a passing verdict. Return FAIL with evidence for a real defect, '+
  'or QUESTION when required evidence is missing or inconsistent.';
// The V1 wording is part of already sealed P0 request hashes.
export const LEGACY_FULL_REPLY_RULES = 'With PASS or APPROVE_WITH_COMMENTS, use an empty findings array or any number of single-line non-blocking observations. '+
  'Use INFO:, VERIFIED:, LOW:, or plain text for observations. Labels IMPORTANT, MEDIUM, HIGH, CRITICAL, BLOCKER, FAIL, QUESTION, P0 and P1 cannot accompany a passing verdict. '+
  'Preserve real defects with FAIL and evidence. Use QUESTION for a material ambiguity that prevents a verdict.';
export const FULL_ROLE_OUTPUT_SCHEMA_VERSION='PASEO_ROLE_OUTPUT_SCHEMA_V2';
export const FULL_REPLY_RULES = 'Return blockingIssues and notes as arrays of strings. A passing verdict requires an empty blockingIssues array. '+
  'Put observations and verified context in notes. Put actual defects or material missing prerequisites in blockingIssues and use FAIL or QUESTION as appropriate.';
export const FULL_READ_ONLY_ROLES=Object.freeze(['quality_reviewer','arbitrator','tester_gate_a']);
export const FULL_READ_ONLY_PROMPT='Use read-only source inspection and Controller-measured command receipts for the applicable commit. Do not execute tests or local commands, change files, or create test cases. Cite observed evidence and identify missing evidence required by this seat. '+
  'A_REVIEW and B_REVIEW are static reviews before the independent A_TEST or B_TEST for the reviewed commit. Record the pending test as NOT_RUN in notes. Its missing receipt must never trigger QUESTION or FAIL. '+
  'In these reviews, use QUESTION only for missing static evidence required by this seat or a material requirement ambiguity. In these reviews, use archived test receipts only as context and retain each original commit SHA.';

const strings=value=>Array.isArray(value)&&value.every(item=>typeof item==='string');
export const structuredRoleIssues=result=>strings(result?.blockingIssues)&&strings(result.notes)&&!Object.hasOwn(result,'findings');
export const reportedIssues=result=>result.blockingIssues??result.findings??[];
export const issueFields=result=>Object.hasOwn(result,'blockingIssues')?
  {blockingIssues:result.blockingIssues,notes:result.notes}:{findings:result.findings};

export function passingRoleIssues(result,{bridge=false,lite=false}={}){
  if(Object.hasOwn(result,'blockingIssues'))return structuredRoleIssues(result)&&result.blockingIssues.length===0;
  const {findings}=result;
  return strings(findings)&&(bridge?fullPassFindingsAllowed(findings):lite?litePassFindingsAllowed(findings):
    !hasBlockingFinding(findings)&&(result.verdict==='PASS'?findings.length===0:
      findings.every(f=>/^\s*(?:[-*]\s*)?\[?(?:LOW|MEDIUM|INFO|ADVISORY)\]?\s*[:：-]/i.test(f))));
}

function findingClauses(finding, separator) {
  return finding.split(separator).map(clause=>clause.trim()
    .replace(/^(?:[-*+•]|[0-9]+[.)])\s+/u,'').replace(/\*\*|__/gu,'').trim())
    .filter(Boolean).map(clause=>clause.replace(NOTE_PREFIX,''));
}

export function litePassFindingsAllowed(findings) {
  return Array.isArray(findings)&&findings.every(finding=>typeof finding==='string'&&finding.trim()&&
    !LINE_BREAK.test(finding)&&findingClauses(finding,LITE_CLAUSE_BREAK).every(clause=>
      clause.length>0&&!LITE_BLOCKING_PREFIX.test(clause)));
}

function fullPassFindingsViolation(findings) {
  if(!Array.isArray(findings))return 'format';
  let malformed=false;
  for(const finding of findings) {
    if(typeof finding!=='string'){malformed=true;continue;}
    const clauses=findingClauses(finding,FULL_CLAUSE_BREAK);
    // Severity is a clause label. Mentions such as “无 [HIGH]” are prose.
    if(clauses.some(clause=>FULL_BLOCKING_PREFIX.test(clause)))return 'blocking';
    if(!finding.trim()||LINE_BREAK.test(finding)||clauses.some(clause=>!clause))malformed=true;
  }
  return malformed?'format':null;
}

export function fullPassFindingsAllowed(findings) {
  return fullPassFindingsViolation(findings)===null;
}

const EMPTY_RULING_TEXT = new Set(['','n/a','none','无','不适用']);
function emptyRulingText(value) {
  return value===null||(typeof value==='string'&&EMPTY_RULING_TEXT.has(value.trim().toLowerCase()));
}

function emptyRuling(value) {
  // Accept the exact empty object emitted by the old shared output schema.
  return emptyRulingText(value)||(value&&typeof value==='object'&&!Array.isArray(value)&&
    Object.keys(value).length===2&&Object.hasOwn(value,'reportSetSha256')&&Object.hasOwn(value,'decisions')&&
    emptyRulingText(value.reportSetSha256)&&
    Array.isArray(value.decisions)&&value.decisions.length===0);
}

export function processAuditPassed(result, lite=false) {
  if(result?.verdict!=='PASS'||!Array.isArray(result.findings))return false;
  return lite?litePassFindingsAllowed(result.findings):result.findings.length===0;
}

function parseArbitratorRuling(output, arbitration) {
  const resolution=output.disputeResolution;
  if(arbitration && PASS(output.verdict) && !arbitration.passed && !arbitration.canResolve){
    const error=new Error('P0 reports do not support an evidence-bound technical override');
    error.hasTechnicalStop=true;
    throw error;
  }
  if(arbitration?.dispute===false){
    const emptyObject=resolution!==null&&typeof resolution==='object'&&!Array.isArray(resolution)&&
      (Object.keys(resolution).length===0||emptyRuling(resolution));
    assert(resolution==null||emptyObject,'Arbitrator must omit disputeResolution when P0 has no dispute');
    delete output.disputeResolution;
    return;
  }
  if(resolution==null&&!(arbitration?.dispute&&PASS(output.verdict)))return;
  assert(output.verdict==='PASS','only final Arbitrator PASS may supply a P0 technical ruling');
  assert(matchesRulingSchema(resolution,p0RulingSchema(arbitration)),
    'Arbitrator evidence-bound per-report technical ruling is malformed');
  if(arbitration)assert(rulingBindsReports(resolution,arbitration),
    'Arbitrator ruling does not bind every original negative P0 report exactly once');
}

export function parseAgentOutput(raw, role, options={}) {
  if(role==='pro_audit'&&options.bridge&&processAuditPhase(options.phase))return parseProcessAudit(raw);
  return parseRoleOutput(raw,role,options);
}

export function readLegacyFullAgentOutput(raw,role,options={}){
  return parseRoleOutput(raw,role,{...options,bridge:true},true);
}

function parseRoleOutput(raw, role, {p0Skipped=false,phase,lite=false,bridge=false,arbitration=null,processGaps=false}, legacy=false) {
  const output=finalJsonEnvelope(raw,role);
  assert(output && typeof output === 'object' && !Array.isArray(output), `${role}: invalid output`);
  const submittedVerdict=output.verdict;
  output.verdict=normalizeVerdict(submittedVerdict,role);
  if(!legacy&&ROLE_PERMISSIONS[role]==='WORKSPACE_WRITE'){
    assert(WORKER_VERDICTS.includes(submittedVerdict), `${role}: invalid verdict; expected ${WORKER_VERDICTS.join(', ')}`);
  }else assert(ROLE_VERDICTS.includes(output.verdict), `${role}: invalid verdict`);
  assert(typeof output.summary === 'string' && output.summary.trim().length > 0, `${role}: missing summary`);
  if(bridge&&!legacy){
    if(PASS(output.verdict)&&Array.isArray(output.blockingIssues)&&output.blockingIssues.length){
      const error=new Error(`${role}: passing verdict requires an empty blockingIssues array`);
      error.hasTechnicalStop=true;
      throw error;
    }
    assert(structuredRoleIssues(output),`${role}: blockingIssues and notes must both be string arrays`);
    const schema=agentOutputSchema(role,{bridge,phase,p0Skipped,arbitration,processGaps});
    if(role!=='arbitrator'&&Object.hasOwn(output,'disputeResolution')&&!emptyRuling(output.disputeResolution)){
      const error=new Error('only final Arbitrator PASS may supply a P0 technical ruling');
      error.hasTechnicalStop=true;
      throw error;
    }
    assert(Object.keys(output).every(key=>Object.hasOwn(schema.properties,key)),`${role}: unexpected output field`);
    if(Object.hasOwn(output,'processGap')){
      if(output.processGap===null)delete output.processGap;
      else assert(output.verdict==='QUESTION'||output.verdict==='FAIL',`${role}: invalid upstream process gap`);
    }
    if(processGaps)assert(schemaDifferences(schema,output).length===0,`${role}: reply violates SDK output schema`);
  }else{
    assert(strings(output.findings),`${role}: findings must be strings`);
    if(PASS(output.verdict)&&!passingRoleIssues(output,{bridge,lite})){
      const error=new Error(`${role}: inconsistent PASS/findings severity; manual reconciliation required`);
      error.hasTechnicalStop=bridge&&fullPassFindingsViolation(output.findings)==='blocking';
      throw error;
    }
  }
  if(role!=='arbitrator'&&Object.hasOwn(output,'disputeResolution')){
    if(!emptyRuling(output.disputeResolution)){
      const error=new Error('only final Arbitrator PASS may supply a P0 technical ruling');
      error.hasTechnicalStop=true;
      throw error;
    }
    delete output.disputeResolution;
  }
  const litePlanner=(lite||p0Skipped)&&role==='planner'&&PASS(output.verdict);
  if(p0Skipped){
    // No signed P0 report set exists in this mode. Keep the raw reply in the
    // execution evidence, but carry no P0 ruling into a local role result.
    delete output.disputeResolution;
    if(!litePlanner)delete output.taskSpec;
    if(!litePlanner||isDetailedPlannerPhase(phase))delete output.userAlignment;
  }else if(role==='arbitrator'){
    parseArbitratorRuling(output,arbitration);
  }
  if (role === 'planner' && (bridge?PASS(output.verdict):((!lite&&!p0Skipped)||litePlanner)))
    assert(typeof output.taskSpec === 'string' && output.taskSpec.length > 20, 'planner TASK_SPEC absent');
  if(output.userAlignment!==undefined||(litePlanner&&!isDetailedPlannerPhase(phase))||
     (bridge&&role==='planner'&&phase==='planner'&&PASS(output.verdict)))
    // Old full-workflow schemas let other seats echo a string here. Preserve
    // those bytes for ledger replay. Only Planner produces an alignment document.
    assert(typeof output.userAlignment==='string'&&((bridge&&role!=='planner')||
      (p0Skipped?output.userAlignment.trim():output.userAlignment).length>40),
      'Planner USER_ALIGNMENT is invalid');
  return output;
}
// Interpret case-insensitive severity markers in prose, not arbitrary mentions within a
// sentence. Reviewers must supply a machine-readable severity in the next Soul version.
export const hasBlockingFinding = findings => findings.some(f =>
  /^(?:\s*[-*]\s*)?(?:\[?(?:BLOCKER|CRITICAL|HIGH|P0|P1)\]?\s*[:：-]|severity\s*[:=]\s*(?:BLOCKER|CRITICAL|HIGH|P0|P1)\b)/i.test(f));
export const PASS = verdict => verdict === 'PASS' || verdict === 'APPROVE_WITH_COMMENTS';
export const PAUSE = verdict => verdict === 'QUESTION' || verdict === 'NEEDS_SPECIALIST';
// Never use an Adapter-provided PASS/dispute flag for technical acceptance.
// These values are derived from the actual per-seat verdicts only. The Store
// separately verifies the original signed node reports against these entries.
export function deriveP0Verdict(reports,{allowObservations=false}={}){
  assert(Array.isArray(reports)&&reports.length>=2,'P0 requires at least two seat reports');
  for(const report of reports)
    assert(report&&ROLE_VERDICTS.includes(report.verdict)&&
      (Object.hasOwn(report,'blockingIssues')?structuredRoleIssues(report)&&
        (!PASS(report.verdict)||report.blockingIssues.length===0):strings(report.findings)&&
        (!PASS(report.verdict)||(allowObservations?fullPassFindingsAllowed(report.findings):report.findings.length===0))),
      'P0 report invalid or contradictory verdict/findings');
  const anyPass=reports.some(r=>PASS(r.verdict));
  const anyFail=reports.some(r=>r.verdict==='FAIL');
  const anyUnknown=reports.some(r=>PAUSE(r.verdict));
  return {passed:reports.every(r=>PASS(r.verdict)),
    dispute:anyUnknown||(anyPass&&anyFail),
    findings:(allowObservations?reports.filter(r=>!PASS(r.verdict)):reports).flatMap(reportedIssues)};
}
export function assertP0Summary(summary, policy){
  assert(summary&&Array.isArray(summary.reports),'P0 original report set absent');
  const computed=deriveP0Verdict(summary.reports,policy);
  if(summary.quorum){
    const physicalIds=[...new Set(summary.reports.map(r=>r.physicalId))];
    assert(summary.quorum.established===(physicalIds.length>=2)&&
      summary.quorum.validReportCount===summary.reports.length&&
      canonical(summary.quorum.physicalIds)===canonical(physicalIds),
      'P0 quorum count contradicts signed reports');
  }
  if(summary.technical)assert(summary.technical.passed===computed.passed&&
    summary.technical.requiresArbitrator===true,'P0 technical result contradicts report set');
  assert(summary.passed===computed.passed&&summary.dispute===computed.dispute&&
    canonical(summary.findings)===canonical(computed.findings),
    'P0 summary passed/dispute/findings contradict independently signed seat verdicts');
  return computed;
}
export function p0EvidenceQuestions(summary){
  const {reports}=summary;
  return reports.some(report=>report.verdict==='QUESTION')&&reports.every(report=>PASS(report.verdict)||
    (report.verdict==='QUESTION'&&structuredRoleIssues(report)&&report.blockingIssues.length===0));
}
export function p0ArbitrationContext(summary, commit, policy) {
  assert(summary?.commit===commit,'final Arbitrator requires the P0 report set for the current commit');
  const {passed,dispute}=assertP0Summary(summary,policy);
  const {reports}=summary;
  const evidenceQuestions=policy?.allowObservations===true&&p0EvidenceQuestions(summary);
  const negatives=reports.filter(report=>report.verdict===(evidenceQuestions?'QUESTION':'FAIL'));
  return {
    passed,dispute,evidenceQuestions,reportSetSha256:sha256(reports),
    canResolve:evidenceQuestions||(dispute&&negatives.length>0&&negatives.length<reports.length&&
      reports.every(report=>PASS(report.verdict)||report.verdict==='FAIL')),
    negativeReports:negatives.map(report=>({nodeId:report.nodeId,reportSha256:sha256(report)})),
  };
}

function rulingBindsReports(resolution, arbitration) {
  return arbitration.canResolve&&resolution.reportSetSha256===arbitration.reportSetSha256&&
    resolution.decisions.length===arbitration.negativeReports.length&&
    arbitration.negativeReports.every(report=>resolution.decisions.filter(decision=>
      decision.nodeId===report.nodeId&&decision.reportSha256===report.reportSha256).length===1);
}

// The Arbitrator binds a ruling to every reported defect or evidence question.
export function acceptedP0Dispute(t){
  const resolution=t.finalArbitration?.disputeResolution;
  try{
    const arbitration=p0ArbitrationContext(t.p0Final??t.p0Initial,t.currentSha,
      {allowObservations:t.frozen?.mode==='V3_FULL'});
    return matchesRulingSchema(resolution,p0RulingSchema(arbitration))&&rulingBindsReports(resolution,arbitration);
  }catch{return false;}
}

function rulingObject(properties) {
  return {type:'object',properties,required:Object.keys(properties),additionalProperties:false};
}

const sha256Schema={type:'string',pattern:'^[a-f0-9]{64}$'};
const disputeResolutionSchema=(disposition,reportType)=>rulingObject({
  reportSetSha256:{...sha256Schema,description:'SHA-256 of the exact original P0 report set supplied by Controller.'},
  decisions:{type:'array',minItems:1,items:rulingObject({
    nodeId:{type:'string',minLength:1,description:`Node ID from the corresponding original ${reportType} P0 report.`},
    reportSha256:{...sha256Schema,description:'Exact reportSha256 supplied by Controller for that node.'},
    disposition:{type:'string',enum:[disposition]},
    rationale:{type:'string',minLength:40,description:'Source-backed rationale, at least 40 characters after trimming.'},
    codeRefs:{type:'array',minItems:1,items:{type:'string',minLength:3},description:'Concrete source references as repo-relative file:line.'},
  })},
});
const DISPUTE_RESOLUTION_SCHEMA=disputeResolutionSchema('FALSE_POSITIVE','failing');
const EVIDENCE_RESOLUTION_SCHEMA=disputeResolutionSchema('EVIDENCE_CONFIRMED','questioning');
const p0RulingSchema=arbitration=>arbitration?.evidenceQuestions?EVIDENCE_RESOLUTION_SCHEMA:DISPUTE_RESOLUTION_SCHEMA;

function matchesRulingSchema(value, schema) {
  switch(schema.type){
    case 'object':
      return value!==null&&typeof value==='object'&&!Array.isArray(value)&&
        Object.keys(value).length===schema.required.length&&schema.required.every(key=>
          Object.hasOwn(value,key)&&matchesRulingSchema(value[key],schema.properties[key]));
    case 'array':
      return Array.isArray(value)&&value.length>=schema.minItems&&value.every(item=>matchesRulingSchema(item,schema.items));
    case 'string':
      return typeof value==='string'&&(!schema.pattern||new RegExp(schema.pattern,'u').test(value))&&
        (!schema.enum||schema.enum.includes(value))&&value.trim().length>=(schema.minLength??0);
    default:
      return false;
  }
}

export const ARBITRATOR_OUTPUT_SCHEMA_VERSION='PASEO_ARBITRATOR_OUTPUT_SCHEMA_V1';

export function parseFullRoleReceipt(original,role,phase,p0,commit,{historical=false}={}) {
  const schemaVersion=original.outputSchemaVersion;
  const legacy=schemaVersion===undefined;
  assert(schemaVersion===FULL_ROLE_OUTPUT_SCHEMA_VERSION||(historical&&legacy), 'unknown or legacy role output schema version');
  const rulingVersion=original.arbitratorOutputSchemaVersion;
  assert(rulingVersion===undefined||(role==='arbitrator'&&rulingVersion===ARBITRATOR_OUTPUT_SCHEMA_VERSION),
    'unknown Arbitrator output schema version');
  const arbitration=rulingVersion===undefined?null:p0ArbitrationContext(p0,commit,{allowObservations:true});
  assert(legacy||role!=='arbitrator'||arbitration,'final Arbitrator output requires its approved report set');
  const options={phase,bridge:true,arbitration,processGaps:original.reworkVersion===1};
  const parsed=legacy?readLegacyFullAgentOutput(original.raw,role,options):parseAgentOutput(original.raw,role,options);
  if(rulingVersion!==undefined)assert(canonical(parsed.disputeResolution??null)===canonical(original.disputeResolution??null),
    'certified raw reply does not support the stored Arbitrator ruling');
  return parsed;
}

export function arbitratorOutputPrompt(arbitration,processGaps=false) {
  const guidance=arbitration.canResolve?[
    arbitration.evidenceQuestions?
      'Controller routed evidence-only P0 questions for adjudication. To return PASS, resolve each original QUESTION once with EVIDENCE_CONFIRMED, the exact report-set SHA-256, nodeId and reportSha256, and cite the same-commit receipts or source lines that answer the question. If verification is incomplete, return QUESTION. If a defect stands, return FAIL and list it in blockingIssues. Omit disputeResolution for non-passing verdicts.':
      'Controller verified a P0 disagreement. To return PASS, use disputeResolution to address every original FAIL report exactly once. Copy the report-set SHA-256 and each nodeId and reportSha256 verbatim. Give a source-backed rationale and concrete file:line references for each FALSE_POSITIVE decision. If any defect stands or evidence is insufficient, return a non-passing verdict and omit disputeResolution.',
    'P0_REPORTS_TO_RESOLVE='+JSON.stringify({reportSetSha256:arbitration.reportSetSha256,reports:arbitration.negativeReports}),
  ]:arbitration.passed?[
    'Controller verified that the current P0 reports passed with no dispute. Omit disputeResolution. Complete the independent technical acceptance review.',
  ]:[
    'The verified P0 report set does not support a technical override. Return a non-passing verdict and omit disputeResolution.',
  ];
  return [ARBITRATOR_OUTPUT_SCHEMA_VERSION+'='+JSON.stringify(agentOutputSchema('arbitrator',{bridge:true,arbitration,processGaps})),
    ...guidance].join('\n');
}

const stringList={type:'array',items:{type:'string'}};
const workerReceiptsSchema={type:'array',items:{type:'object',properties:{
  argv:{...stringList,minItems:1},exitCode:{type:'integer'}},
  required:['argv','exitCode'],additionalProperties:false}};
const processGapSchema={type:['object','null'],description:PROCESS_GAP_RULES,properties:{kind:{type:'string',enum:[
  'PROTECTED_FILE','MISSING_ARTIFACT','MISSING_PREREQUISITE_RECEIPT']},
  targetStage:{type:'string',enum:ROLLBACK_STAGES},reference:{type:'string',minLength:1,maxLength:160}},
  required:['kind','targetStage','reference'],additionalProperties:false};
export const PROCESS_AUDIT_SCHEMA={type:'object',properties:{
  action:{type:'string',enum:['RETRY_SAME_SEAT','ROLLBACK_TO_STAGE','PAUSE_FOR_HUMAN']},
  targetStage:{type:['string','null'],enum:[...ROLLBACK_STAGES,null],
    description:'Use JSON null for RETRY_SAME_SEAT and PAUSE_FOR_HUMAN. For ROLLBACK_TO_STAGE, use an earlier entry from allowedStages.'},
  reason:{type:'string',minLength:1,maxLength:400},blockingIssues:stringList,notes:stringList},
  required:['action','targetStage','reason','blockingIssues','notes'],additionalProperties:false};

function schemaDifferences(schema,value,field='$'){
  const actual=value===null?'null':Array.isArray(value)?'array':
    schema.type==='integer'&&Number.isSafeInteger(value)?'integer':typeof value;
  const types=Array.isArray(schema.type)?schema.type:[schema.type];
  const mismatch=(expected,found=actual)=>[{field,expected,actual:found}];
  if(!types.includes(actual))return mismatch(types.join('|'));
  if(schema.enum&&!schema.enum.includes(value))return mismatch(schema.enum.join('|'),'OUT_OF_ENUM');
  if(actual==='string'&&(value.trim().length<(schema.minLength??0)||value.length>(schema.maxLength??Infinity)||
    (schema.pattern&&!new RegExp(schema.pattern,'u').test(value))))return mismatch('STRING_CONSTRAINT','INVALID_STRING');
  if(actual==='array'){
    if(value.length<(schema.minItems??0))return mismatch(`AT_LEAST_${schema.minItems}_ITEMS`,'TOO_FEW_ITEMS');
    return value.flatMap((item,i)=>schemaDifferences(schema.items,item,`${field}.${i}`));
  }
  if(actual!=='object')return [];
  const known=Object.keys(schema.properties);
  const missing=(schema.required??[]).filter(key=>!Object.hasOwn(value,key))
    .map(key=>({field:`${field}.${key}`,expected:'REQUIRED',actual:'MISSING'}));
  const unexpected=schema.additionalProperties===false?Object.keys(value).filter(key=>!known.includes(key))
    .map(key=>({field:`${field}.${/^[a-z_][a-z_0-9]{0,39}$/iu.test(key)?key:'<unknown>'}`,
      expected:'OMITTED',actual:'UNEXPECTED_PROPERTY'})):[];
  return [...missing,...unexpected,...known.filter(key=>Object.hasOwn(value,key))
    .flatMap(key=>schemaDifferences(schema.properties[key],value[key],`${field}.${key}`))];
}

const roleContractFields=[
  ['$.taskSpec', /TASK_SPEC/u],
  ['$.userAlignment', /USER_ALIGNMENT/u],
  ['$.blockingIssues', /passing verdict requires an empty blockingIssues array/u],
  ['$.summary', /missing summary/u],
  ['$.verdict', /invalid verdict|Gate [AB] PASS from wrong role|P0 reports do not support an evidence-bound technical override/u],
  ['$.disputeResolution', /disputeResolution|technical ruling|Arbitrator ruling does not bind/u],
  ['$.findings', /PASS\/findings severity/u],
  ['$.targetStage', /process audit targetStage/u],
];

export function roleFormatDifferences(raw,role,options,error){
  let envelope;
  try{envelope=JSON.parse(raw);}
  catch{
    try{envelope=finalJsonEnvelope(raw,role);}
    catch{return [{field:'$',expected:'FINAL_JSON_OBJECT',actual:'MALFORMED'}];}
  }
  const reason=String(error?.message??'');
  if(reason===`${role}: invalid upstream process gap`)
    return [{field:'$.processGap',expected:'OMITTED_OR_NULL_UNLESS_QUESTION_OR_FAIL',actual:'CONFLICTS_WITH_VERDICT'}];
  if(role==='pro_audit'&&options.bridge&&processAuditPhase(options.phase))normalizeProcessAuditTarget(envelope);
  const differences=schemaDifferences(agentOutputSchema(role,options),envelope);
  if(differences.length)return differences.slice(0,32);
  const field=roleContractFields.find(([,match])=>match.test(reason))?.[0]??'$';
  return [{field,expected:'ROLE_CONTRACT',actual:'RULE_VIOLATION'}];
}

function normalizeProcessAuditTarget(decision){
  const action=decision?.action, target=decision?.targetStage;
  if((action==='RETRY_SAME_SEAT'||action==='PAUSE_FOR_HUMAN')&&
    typeof target==='string'&&(target===''||target.toLowerCase()==='null'))decision.targetStage=null;
}

export function parseProcessAudit(raw){
  assert(typeof raw==='string'&&Buffer.byteLength(raw,'utf8')<=32768,'missing or oversized process audit JSON');
  let decision;
  try{decision=JSON.parse(raw);}catch{throw new Error('malformed process audit JSON');}
  normalizeProcessAuditTarget(decision);
  assert(schemaDifferences(PROCESS_AUDIT_SCHEMA,decision).length===0,'invalid process audit action or fields');
  assert((decision.action==='ROLLBACK_TO_STAGE')===(decision.targetStage!==null),
    'process audit targetStage must be supplied only for rollback');
  return decision;
}

export const AGENT_SCHEMA = {type:'object',properties:{verdict:{type:'string',enum:[...ROLE_VERDICTS,'APPROVE','REQUEST_CHANGES']},summary:{type:'string'},findings:{type:'array',items:{type:'string'}},taskSpec:{type:'string'},userAlignment:{type:'string'},disputeResolution:DISPUTE_RESOLUTION_SCHEMA},required:['verdict','summary','findings'],additionalProperties:false};

export function agentOutputSchema(role,{p0Skipped=false,phase,bridge=false,arbitration=null,legacyOutput=false,processGaps=false}={}){
  if(role==='pro_audit'&&bridge&&processAuditPhase(phase))return PROCESS_AUDIT_SCHEMA;
  const {verdict,summary,findings,taskSpec,userAlignment}=AGENT_SCHEMA.properties;
  const structured=bridge&&!legacyOutput;
  const properties={verdict:ROLE_PERMISSIONS[role]==='WORKSPACE_WRITE'?{...verdict,enum:[...WORKER_VERDICTS]}:verdict,
    summary,...(structured?{blockingIssues:findings,notes:findings}:{findings})};
  const required=Object.keys(properties);
  if(!p0Skipped){
    if(!bridge||role==='planner')properties.taskSpec=taskSpec;
    if(!bridge||(role==='planner'&&phase==='planner'))properties.userAlignment=userAlignment;
    if(role==='arbitrator'&&arbitration?.dispute!==false)properties.disputeResolution=p0RulingSchema(arbitration);
    if(processGaps&&ROLE_PERMISSIONS[role]==='WORKSPACE_WRITE')properties.commandReceipts=workerReceiptsSchema;
    if(processGaps&&['worker_remediation','arbitrator'].includes(role)){
      properties.processGap=role==='arbitrator'?
        {...processGapSchema,description:PROCESS_GAP_RULES+' '+ARBITRATOR_INLINE_REPORT}:processGapSchema;
    }
    return {...AGENT_SCHEMA,properties,required};
  }
  if(role==='planner'){
    properties.taskSpec=taskSpec;
    if(!isDetailedPlannerPhase(phase))properties.userAlignment=userAlignment;
  }
  const testVerdicts={tester_gate_a:'GATE_A_PASS',tester_gate_b:'GATE_B_PASS'};
  if(Object.hasOwn(testVerdicts,role))
    properties.verdict={...verdict,enum:[...verdict.enum,testVerdicts[role]]};
  return {...AGENT_SCHEMA,properties,required};
}
