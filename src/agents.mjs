import {randomUUID} from 'node:crypto';
import {agentOutputSchema,assert,parseAgentOutput,finalJsonEnvelope,normalizeVerdict,PAUSE,sha256,skipsP0,
  ARBITRATOR_OUTPUT_SCHEMA_VERSION,FULL_ROLE_OUTPUT_SCHEMA_VERSION,FULL_READ_ONLY_ROLES,FULL_READ_ONLY_PROMPT,
  FULL_REPLY_RULES,LITE_REPLY_RULES,ROLE_PERMISSIONS,issueFields,recoveryEnabled,reworkEnabled,roleFormatDifferences,
  processAuditPhase,PROCESS_AUDIT_VERSION,workerCommandPolicy} from './policy.mjs';
import {dispatchRequest,LiteAuditRejected} from './lite-audit.mjs';
import {PREFLIGHT_TIMEOUT_MS,withDeadline} from './deadline.mjs';

const GROK_BUILD_EXHAUSTED='Grok: Grok Build usage balance exhausted';
const TERMINAL_DETAIL_UNAVAILABLE='Inspect the original error in Paseo';
const DEFAULT_SEAT_WAIT_MS=900_000;

export class SeatWaitTimeout extends Error {
  constructor({stage,role,phase,elapsedMs,timeoutMs}){
    super(`席位 ${role} 在 ${stage??phase} / ${phase} 等待回包超时，已等待 ${elapsedMs} 毫秒（预算 ${timeoutMs} 毫秒）。原派发需人工对账。`);
    this.code='SEAT_WAIT_TIMEOUT';
    this.details={stage,role,phase,elapsedMs,timeoutMs};
  }
}

export function terminalErrorDetails(result,agentId) {
  const finalError=result.final?.id===agentId&&result.final.status==='error'?result.final.lastError:null;
  const systemMessage=typeof result.lastMessage==='string'&&
    result.lastMessage.trimStart().startsWith('[System Error]')?result.lastMessage:null;
  let fallback=null;
  for(const candidate of [finalError,result.error,systemMessage]){
    if(!candidate||typeof candidate!=='object'&&(typeof candidate!=='string'||!candidate.trim()))continue;
    const text=typeof candidate==='string'?candidate.trim().replace(/^\[System Error\]\s*/u,''):'';
    let parsed=typeof candidate==='object'?candidate:null;
    if(text.startsWith('{'))try{parsed=JSON.parse(text);}catch{}
    const data=parsed?.data??parsed;
    const categories=[parsed?.name,parsed?.type,data?.name,data?.type,data?.code];
    const denied=categories.some(value=>typeof value==='string'&&
      /Permission|Forbidden|AccessDenied|Validation|Schema|Authentication|Authorization|Unauthorized/i.test(value));
    const code=denied?null:data?.statusCode;
    const connectionCode=denied?null:data?.code??data?.cause?.code;
    const upstreamConnection=typeof connectionCode==='string'&&
      ['UPSTREAM_TIMEOUT','API_CONNECTION_TIMEOUT','UND_ERR_CONNECT_TIMEOUT','ETIMEDOUT',
       'ECONNRESET','ECONNREFUSED','EAI_AGAIN'].includes(connectionCode)?connectionCode:null;
    const statusCode=Number.isInteger(code)&&code>=400&&code<=599?code:null;
    const isRetryable=typeof data?.isRetryable==='boolean'?data.isRetryable:null;
    const message=data?.message??text;
    const exhausted=(statusCode===402||statusCode===null)&&
      (message===`${GROK_BUILD_EXHAUSTED} (HTTP 402)`||(statusCode===402&&message===GROK_BUILD_EXHAUSTED));
    // Provider messages/headers can contain credentials. Publish only known text and typed fields.
    const details={message:exhausted?GROK_BUILD_EXHAUSTED:TERMINAL_DETAIL_UNAVAILABLE,
      statusCode:exhausted&&!denied?402:statusCode,isRetryable,originalErrorSha256:sha256(candidate),
      ...(upstreamConnection?{connectionCode:upstreamConnection}:{})};
    if(denied)return {...details,blockedCategory:true};
    if(exhausted||statusCode!==null||upstreamConnection)return details;
    if(!fallback||isRetryable!==null)fallback=details;
  }
  return fallback??{message:TERMINAL_DETAIL_UNAVAILABLE,statusCode:null,isRetryable:null,originalErrorSha256:null};
}

function formatTerminalError({message,statusCode,isRetryable}) {
  const details=[statusCode===null?null:`HTTP ${statusCode}`,
    isRetryable===null?null:`provider retryable=${isRetryable}`].filter(Boolean);
  return `${message}${details.length?` (${details.join('; ')})`:''}`;
}

// A completed but unusable execution, distinct from an unknown dispatch outcome.
export class InvalidLiteRoleReply extends Error {
  constructor(role,phase,reason,name,{receipt,evidenceSha256,retryable,terminalError=null}) {
    super(terminalError?`${role}/${phase} returned a terminal execution error: ${reason}. Evidence: ${name}`:
      receipt.code==='WORKTREE_GUARD_REJECTED'?`${role}/${phase} was rejected by the worktree guard: ${reason}. Evidence: ${name}`:
      `${role}/${phase} returned an invalid final reply: ${reason}. Original reply: ${name}`);
    Object.assign(this,{reason,receipt,evidenceSha256,retryable,terminalError});
  }
}

// Never import the SDK in simulation or contract tests: a missing daemon is not a test failure.
export class PaseoAgentRuntime {
  constructor(url,{attestor=null,lite=false,full=false,passwordEnv='PASEO_LOCAL_PASSWORD',
    connectTimeoutMs=15000,createTimeoutMs=30000,onProgress=null,
    waitTimeoutMs=Number(process.env.PASEO_V3_SEAT_WAIT_TIMEOUT_MS??DEFAULT_SEAT_WAIT_MS)}={}) {
    assert(Number.isSafeInteger(waitTimeoutMs)&&waitTimeoutMs>0&&waitTimeoutMs<=3_600_000,
      'seat wait timeout must be between 1 and 3600000 ms');
    this.url=url;this.client=null;this.attestor=attestor;this.lite=lite;this.full=full;this.passwordEnv=passwordEnv;
    this.connectTimeoutMs=connectTimeoutMs;this.createTimeoutMs=createTimeoutMs;this.onProgress=onProgress;
    this.waitTimeoutMs=waitTimeoutMs;
  }
  async open({signal}={}){
    // Use the explicit WebSocket endpoint; a bare host:port
    // can hang silently. Never try to connect to an unapproved remote target.
    const uri=new URL(this.url);
    assert(['ws:','wss:'].includes(uri.protocol)&&uri.pathname==='/ws'&&
      !uri.username&&!uri.password&&!uri.search&&!uri.hash,
      'Paseo endpoint must be an exact ws(s)://localhost:PORT/ws URL');
    assert(['127.0.0.1','localhost','[::1]'].includes(uri.hostname),
      'Paseo SDK must connect only to the local authenticated daemon');
    const {createPaseoClient}=await import('@getpaseo/client');
    const password=process.env[this.passwordEnv];
    signal?.throwIfAborted();
    const client=createPaseoClient({url:this.url,
      ...(signal?{connectTimeoutMs:PREFLIGHT_TIMEOUT_MS}:{}),
      ...(typeof password==='string'&&password.length>0?{password}:{})});
    const close=()=>withDeadline(()=>client.close(),3000,'local daemon close after failed connect').catch(()=>{});
    signal?.addEventListener('abort',close,{once:true});
    try{
      if(signal){await client.connect();signal.throwIfAborted();}
      else await withDeadline(()=>client.connect(),this.connectTimeoutMs,'local daemon connect');
      this.client=client;
    }catch(e){
      if(!signal?.aborted)await close();
      throw e;
    }finally{signal?.removeEventListener('abort',close);}
  }
  async findExistingAgent(agentId){
    assert(this.client&&typeof agentId==='string'&&agentId.length>0,
      'Paseo reconcile requires an existing Agent ID');
    // A new ref may have current() === null; refresh() fetches from daemon.
    const result=await this.client.agents.ref(agentId).refresh();
    return result?.agent??result;
  }
  async listAllAgents(){
    assert(this.client,'Paseo not connected');
    // In 0.15.3 background:true agents are omitted from default list().
    const response=await this.client.agents.list({includeBackground:true});
    const entries=Array.isArray(response)?response:response?.entries;
    assert(Array.isArray(entries),'unexpected Paseo background agent list shape');
    return entries.map(x=>x?.agent??x);
  }
  async reconcileRecordedDispatches(task,rows){
    assert(this.client&&task?.id&&Array.isArray(rows),
      'read-only original local dispatch reconciliation requires connected Paseo and ledger rows');
    const all=await this.listAllAgents();
    const scoped=all.filter(a=>a?.labels?.['p1-task']===task.id);
    const result=[];
    for(const d of rows){
      assert(d.task_id===task.id&&typeof d.id==='string'&&typeof d.phase==='string',
        'dispatch does not belong to the frozen task');
      if(d.phase.startsWith('P0:'))continue; // separate pinned remote P0 reconciliation
      const exact=scoped.filter(a=>a.labels?.['p1-dispatch']===d.id);
      for(const agent of exact)assert(agent.labels?.['p1-phase']===d.phase&&
        typeof agent.labels?.['p1-role']==='string',
        'remote Agent label contradicts persisted original dispatch phase');
      assert(exact.length<=1,'duplicate local Paseo Agent dispatch identity; BLOCKED');
      const ambiguous=scoped.filter(a=>a.labels?.['p1-phase']===d.phase&&
        !a.labels?.['p1-dispatch']);
      // Never assert "task absent" from an empty result: a missing/lost ACK
      // cannot be distinguished from an expired, renamed or inaccessible task.
      const found=exact[0];
      result.push({dispatchId:d.id,phase:d.phase,ledgerState:d.state,
        ledgerAgentId:d.agent_id??null,
        match:found?{id:found.id,status:found.status,role:found.labels?.['p1-role'],
          commit:found.labels?.['p1-commit']}:null,
        ambiguousLegacyAgents:ambiguous.map(a=>({id:a.id,status:a.status})),
        verdict:found&&d.agent_id!==null&&d.agent_id!==found.id?
          'IDENTITY_CONFLICT':found?'IDENTIFIED_NOT_RECOVERED':'UNKNOWN_NO_REDISPATCH'});
    }
    return {taskId:task.id,mode:'READ_ONLY_NO_SIDE_EFFECTS',
      observations:result,manualAttestationRequired:true};
  }
  async close(){if(this.client)await withDeadline(()=>this.client.close(),5000,'local daemon close');}
  async execute({task,role,phase,cwd,prompt,store,auditBinding=null,approvedRequestSha256=null,arbitration=null,dispatchId=randomUUID()}){
    assert(this.client,'Paseo not connected');
    const cfg=task.frozen.roles[role];assert(cfg,'missing role configuration');
    const soul=task.frozen.souls[role];assert(soul?.text,'missing frozen soul');
    const liteTask=this.lite&&task.frozen.mode==='V3_LITE';
    const fullTask=this.full&&task.frozen.mode==='V3_FULL';
    const p0Skipped=this.lite&&skipsP0(task.frozen);
    const model=fullTask&&recoveryEnabled(task)?store.modelForDispatch(task,role,phase,dispatchId):cfg.model;
    const processAudit=fullTask&&reworkEnabled(task)&&role==='pro_audit'&&processAuditPhase(phase);
    assert(!fullTask||role!=='pro_audit'||processAudit,'full Pro-Audit requires a bound process escalation');
    const request=dispatchRequest(task,role,cwd,liteTask||fullTask,{model,phase});
    const requestSha256=(liteTask||fullTask)?sha256(request):null;
    if(approvedRequestSha256!==null&&requestSha256!==approvedRequestSha256)
      throw new LiteAuditRejected('Paseo dispatch request differs from the audited role, model or permission');
    const worker=ROLE_PERMISSIONS[role]==='WORKSPACE_WRITE';
    const replyOptions={p0Skipped,phase,lite:liteTask,bridge:fullTask,arbitration,processGaps:reworkEnabled(task)};
    const outputSchema=agentOutputSchema(role,replyOptions);
    const commands=workerCommandPolicy(task,role,{legacy:request.workerCommandPolicyVersion===undefined});
    const prerequisites=reworkEnabled(task)?commands?.argv??[]:[];
    const localCommands=(liteTask||fullTask)&&commands?
      '\nFROZEN WORKER COMMANDS='+JSON.stringify(cfg.harness==='opencode'?commands.argv:task.frozen.tests?.commands??[]):'';
    const windowsCommands=commands?.windowsBash.length?
      '\nFROZEN WORKER BASH FORMS='+JSON.stringify(commands.windowsBash)+
      '\nRun one command per tool call. Copy one listed form for each absolute executable, using & only with PowerShell.' : '';
    const receiptRules=prerequisites.length?'\nPASS requires commandReceipts with the exact argv and observed exitCode for each prerequisite: '+JSON.stringify(prerequisites):'';
    const verdictRules=worker?'\nThe final Worker JSON verdict must be one of '+outputSchema.properties.verdict.enum.join(', ')+'.':'';
    const replyRules=processAudit?`\n${PROCESS_AUDIT_VERSION}=${JSON.stringify(outputSchema)}`:fullTask?`\nCurrent dispatch contract (${FULL_ROLE_OUTPUT_SCHEMA_VERSION}): ${FULL_REPLY_RULES}`:
      liteTask?'\nV3 Lite reply: '+LITE_REPLY_RULES:'';
    const readOnly=fullTask&&FULL_READ_ONLY_ROLES.includes(role)?'\n'+FULL_READ_ONLY_PROMPT:'';
    const baselineTests=['planner','spec_reviewer','worker','worker_remediation'].includes(role)?[
      '\nTest files already present in baseline HEAD are strictly read-only. The baseline is the frozen task commit. Do not edit, delete, rename, or append test cases to them.',
      'Put all new test cases in newly created, separate test files that match the target repository\'s test discovery naming (for example, tests/test_*.py for Python).',
      'During corrections, you may edit or remove tests introduced by this task after the frozen baseline, within the approved scope.',
      'Apply this rule in specifications, plans, reviews, and implementation. Flag any conflict with frozen requirements before changing files.',
    ].join('\n'):'';
    const processGapRules=outputSchema.properties.processGap?.description;
    const omitRuling=role!=='arbitrator'||p0Skipped||arbitration?.dispute===false;
    const systemPrompt=soul.text+baselineTests+localCommands+windowsCommands+verdictRules+replyRules+receiptRules+readOnly+
      (processGapRules?'\n'+processGapRules:'')+(omitRuling&&!processAudit?
      '\nOmit disputeResolution. Only the final Arbitrator may return a P0 technical ruling when authorized.':'');
    store.recordIntent(task.id,phase,dispatchId);
    this.onProgress?.({kind:'dispatch-start',dispatchId,role,model:request.model});
    // A create ACK is not proof that the provider ran. A lost ACK is UNCERTAIN, not retryable.
    const agent=await withDeadline(()=>this.client.agents.create({
      config:{provider:request.model,systemPrompt,options:request.options},
      cwd, title:`${task.id}:${phase}:${role}`, prompt,
      outputSchema,
      labels:{'p1-task':task.id,'p1-phase':phase,'p1-role':role,
        'p1-dispatch':dispatchId,'p1-commit':task.currentSha??'NOT_YET_ESTABLISHED',
        'p1-soul-sha':soul.sha256},
      background:true,
    }),this.createTimeoutMs,'local agent create');
    store.recordAck(dispatchId,agent.id);
    this.onProgress?.({kind:'activity'});
    const started=performance.now(),timeoutMs=this.waitTimeoutMs;
    const timeout=()=>new SeatWaitTimeout({stage:task.stage??null,role,phase,timeoutMs,
      elapsedMs:Math.round(performance.now()-started)});
    let result;
    try{result=await withDeadline(()=>agent.waitForFinish(timeoutMs),timeoutMs,'local seat wait');}
    catch(error){
      if(['P0_DEADLINE','DAEMON_REQUEST_TIMEOUT'].includes(error?.code))throw timeout();
      throw error;
    }
    if(result.status==='timeout')throw timeout();
    // Timeout and permissions can return a partial message. Only a terminal turn can be finalized.
    if(fullTask&&task.frozen.recoveryVersion===1)
      assert(result.final?.activeTurn==null&&(!result.final||result.final.id===agent.id&&
        result.final.status===result.status&&result.final.pendingPermissions?.length===0),
        'local role terminal identity or permission state does not match the dispatch');
    const terminalError=(liteTask||fullTask)&&result.status==='error'&&
      (typeof result.lastMessage==='string'||(result.final?.id===agent.id&&result.final.status==='error'));
    assert(result.status==='idle'||terminalError,
      `Paseo role ${role} not terminal idle: ${result.status}; inspect Agent ${agent.id}`);
    const metadata={role,phase,agentId:agent.id,dispatchId,model,harness:cfg.harness,
      soulSha256:soul.sha256,...((liteTask||fullTask)?{requestSha256}:{}),
      ...(fullTask?{outputSchemaVersion:processAudit?PROCESS_AUDIT_VERSION:FULL_ROLE_OUTPUT_SCHEMA_VERSION}:{}),
      ...(request.workerCommandPolicyVersion===undefined?{}:{workerCommandPolicyVersion:request.workerCommandPolicyVersion}),
      ...(reworkEnabled(task)?{reworkVersion:1}:{}),
      ...(arbitration?{arbitratorOutputSchemaVersion:ARBITRATOR_OUTPUT_SCHEMA_VERSION}:{})};
    const reject=(reason,retryable,details=null,differences=null)=>{
      const name=`invalid-reply-${dispatchId}.json`;
      // Keep the Store's rejected-attempt marker; distinguish the cause in the receipt.
      const receipt={...metadata,status:result.status,verdict:'INVALID_REPLY',
        evidenceSource:'PASEO_LOCAL_DAEMON',parseError:reason,...(differences?{differences}:{}),
        ...(details?{kind:'TERMINAL_ERROR',terminalError:details,raw:null}:{raw:result.lastMessage??null})};
      const evidence=store.artifact(task.id,name,receipt);
      store.recordTerminal(dispatchId);
      this.onProgress?.({kind:'dispatch-finish',dispatchId});
      throw new InvalidLiteRoleReply(role,phase,reason.replace(/; manual reconciliation required$/u,''),name,
        {receipt,evidenceSha256:evidence?.sha256,retryable,terminalError:details});
    };
    if(terminalError){
      const details=terminalErrorDetails(result,agent.id);
      if(fullTask&&task.frozen.recoveryVersion===1)details.verifiedTerminal=result.final?.id===agent.id&&
        result.final.status==='error'&&result.final.activeTurn==null&&
        Array.isArray(result.final.pendingPermissions)&&result.final.pendingPermissions.length===0;
      reject(`Paseo Agent ${agent.id}: ${formatTerminalError(details)}`,false,details);
    }
    let data;
    try{
      data=parseAgentOutput(result.lastMessage,role,replyOptions);
    }catch(error){
      if(!liteTask&&!fullTask)throw error;
      let technicalStop=error.hasTechnicalStop===true;
      if(!technicalStop&&typeof result.lastMessage==='string'){
        try {
          const verdict=normalizeVerdict(finalJsonEnvelope(result.lastMessage,role).verdict,role);
          technicalStop=verdict==='FAIL'||PAUSE(verdict);
        }catch{}
      }
      reject(error.message,!technicalStop&&typeof result.lastMessage==='string',null,
        reworkEnabled(task)?roleFormatDifferences(result.lastMessage,role,replyOptions,error):null);
    }
    if(processAudit){
      store.recordTerminal(dispatchId);
      this.onProgress?.({kind:'dispatch-finish',dispatchId});
      return {...metadata,...data,status:'idle',evidenceSource:'PASEO_LOCAL_DAEMON',raw:result.lastMessage};
    }
    const bare={...metadata,verdict:data.verdict,
      summary:data.summary,...issueFields(data),taskSpec:data.taskSpec??null,
      userAlignment:data.userAlignment??null,...(data.processGap?{processGap:data.processGap}:{}),
      ...(data.commandReceipts?{commandReceipts:data.commandReceipts}:{}),
      disputeResolution:role==='arbitrator'?data.disputeResolution??null:null,
      raw:result.lastMessage,...(fullTask?{status:result.status}:{}),...(auditBinding?{auditBinding}:{})};
    if(this.lite||this.full){
      store.recordTerminal(dispatchId);
      this.onProgress?.({kind:'dispatch-finish',dispatchId});
      return {...bare, evidenceSource:'PASEO_LOCAL_DAEMON'};
    }
    assert(this.attestor,'independent Paseo execution attestor not installed; BLOCKED');
    // No model or Controller key can sign this receipt. The IPC attestor must
    // independently observe the daemon and its final raw session.
    const attestation=await this.attestor.attestPaseo({
      task,role,phase,commit:task.currentSha??null,agentId:agent.id,dispatchId,raw:bare
    });
    store.recordTerminal(dispatchId);
    return {...bare,attestation};
  }
}
