import {setTimeout as delay} from 'node:timers/promises';

// A wall-clock deadline also bounds promises that ignore an SDK timeout.
// Expiry never means a remote mutation was rejected or terminated.
export async function withDeadline(operation, ms, label) {
  if (!Number.isFinite(ms) || ms <= 0) throw new Error('invalid deadline: '+label);
  const controller = new AbortController();
  let timer;
  const expired = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const error = new Error('P0 deadline exceeded: '+label+'; outcome UNKNOWN');
      error.code = 'P0_DEADLINE';
      reject(error);
      controller.abort();
    }, ms);
  });
  try { return await Promise.race([Promise.resolve().then(()=>operation(controller.signal)), expired]); }
  finally { clearTimeout(timer); }
}

export const PREFLIGHT_TIMEOUT_MS=45_000;
const preflightBackoffMs=[1_000,2_000];
const transientPreflightCodes=new Set([
  'P0_DEADLINE','DAEMON_REQUEST_TIMEOUT','DAEMON_CONNECTION_LOST',
  'ETIMEDOUT','ECONNRESET','ECONNREFUSED','EAI_AGAIN',
]);

export class PreflightProbeError extends Error {
  constructor(details){
    super(`Preflight ${details.nodeId}/${details.operation}: ${details.errorCode} on attempt ${details.attempt} after ${details.elapsedMs}ms (deadline ${details.timeoutMs}ms)`);
    this.code=details.errorCode;
    this.details=Object.freeze(details);
  }
}

// A late probe has no authority to alter the workflow or start work.
export async function readOnlyPreflight(operation,{nodeId,label,record=()=>{},sleep=delay,
  remaining=()=>Infinity,now=()=>performance.now()}){
  for(let attempt=1;attempt<=preflightBackoffMs.length+1;attempt++){
    const start=now();
    const timeoutMs=Math.min(PREFLIGHT_TIMEOUT_MS,Math.max(0,Math.floor(remaining())));
    let value,errorCode=null;
    try{
      if(timeoutMs===0)throw Object.assign(new Error('collection deadline'),{code:'P0_DEADLINE'});
      value=await withDeadline(operation,timeoutMs,`${nodeId}/${label}`);
    }catch(error){
      const codes=[error?.code,error?.cause?.code];
      errorCode=codes.find(code=>transientPreflightCodes.has(code))??'PREFLIGHT_CHECK_FAILED';
    }
    const wait=preflightBackoffMs[attempt-1]??0;
    const backoffMs=wait>0&&transientPreflightCodes.has(errorCode)&&remaining()>wait?wait:0;
    const receipt={nodeId,operation:label,attempt,timeoutMs,elapsedMs:Math.max(0,Math.round(now()-start)),errorCode,backoffMs};
    record(receipt);
    if(errorCode===null)return value;
    if(backoffMs===0)throw new PreflightProbeError(receipt);
    await sleep(backoffMs);
  }
}
