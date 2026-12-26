import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {assert,canonical,sha256} from './policy.mjs';
import {PaseoP0Error} from './p0_paseo.mjs';
import {validateBundleBytes,validateBundleManifest,bundleHash,checkoutCommit,digest,oid,transferReceipt,TRANSFER_MANIFEST_MAX_BYTES} from './p0_bundle.mjs';

const parent='/tmp';
const allocationPattern=/^paseo-p0-[a-f0-9]{32}$/u;
const checkoutHelper=()=>readFileSync(new URL('./p0_checkout.py',import.meta.url));
const nonce=()=>randomUUID().replaceAll('-','');
const keyOk=id=>typeof id==='string'&&/^[A-Za-z0-9_-]{1,128}$/u.test(id);
const receiptCap=8192;
const openCodeCachePath='.git/opencode';

function validOpenCodeCache(cache){
  return cache?.path===openCodeCachePath && cache.size===40 && oid(cache.projectId) &&
    cache.sha256===bundleHash(Buffer.from(cache.projectId,'ascii'));
}

export function checkoutPath(allocation){
  assert(typeof allocation==='string'&&allocationPattern.test(allocation),'invalid P0 allocation');
  return `${parent}/${allocation}/checkout`;
}

export function checkBundleRemoteCapabilities(remote) {
  const api=remote?.workspaceFiles, capability=api?.features?.();
  assert(capability?.fileByteWrites===true&&capability?.workspaceTerminals===true&&
    capability?.backgroundWorkspaces===true&&
    ['createEntry','read','write','remove','list'].every(k=>typeof api[k]==='function')&&
    typeof remote.workspaces?.create==='function'&&typeof remote.workspaces?.archive==='function'&&
    ['cancelAgent','agentHistory','deleteAgent'].every(key=>typeof remote[key]==='function'),
    'Paseo bundle workspace, Agent lifecycle or file API unavailable');
}

export function verifyGitReadback(manifest,result,operation,{requireProtection=false}={}) {
  validateBundleManifest(manifest);
  assert(['import','readback'].includes(operation)&&result?.operation===operation&&result.ok===true&&
    typeof result.nonce==='string'&&/^[a-f0-9]{32}$/u.test(result.nonce)&&
    result.head===checkoutCommit(manifest)&&result.tree===manifest.tree&&result.clean===true&&result.noRemotes===true&&
    typeof result.writeAccessBlocked==='boolean'&&
    (operation==='import'?result.bundleVerifyExit===0&&result.bundleSha256===manifest.bundleSha256:
      result.bundleVerifyExit===null&&result.bundleSha256===null),
    'P0 checkout HEAD, tree, clean state or bundle verification mismatch');
  if(manifest.transportMode)assert(canonical(result.transfer)===canonical(transferReceipt(manifest)),
    'P0 remote transfer receipt does not bind the manifest and snapshot');
  if(requireProtection||Object.hasOwn(result,'protection')||Object.hasOwn(result,'porcelainEntries')){
    const p=result.protection;
    assert(p&&typeof p.platform==='string'&&typeof p.capDacOverride==='boolean'&&
      (p.platform==='linux'?Number.isSafeInteger(p.effectiveUid)&&p.effectiveUid>=0:p.effectiveUid===null&&!p.capDacOverride)&&
      p.chmodApplied===(operation==='import'&&p.platform==='linux')&&typeof p.modeBitsReadOnly==='boolean'&&
      Number.isSafeInteger(p.entryCount)&&p.entryCount>0&&p.entryCount<=20000&&
      Number.isSafeInteger(p.writableEntries)&&p.writableEntries>=0&&p.writableEntries<=p.entryCount&&
      digest(p.fingerprintSha256)&&result.writeAccessBlocked===(p.writableEntries===0)&&
      result.porcelainEntries===0,'P0 checkout protection receipt missing or inconsistent');
    if(Object.hasOwn(p,'gitDirectorySha256')||Object.hasOwn(p,'openCodeProjectCache')){
      assert(digest(p.gitDirectorySha256)&&(p.openCodeProjectCache===null||
        (operation==='readback'&&validOpenCodeCache(p.openCodeProjectCache))),
        'P0 OpenCode project cache receipt missing or inconsistent');
    }
  }
  return result;
}

function verifySealedImport(manifest,receipt){
  const {protection}=verifyGitReadback(manifest,receipt,'import',{requireProtection:true});
  assert(protection.platform==='linux'&&protection.chmodApplied&&protection.modeBitsReadOnly,
    'P0 checkout mode bits were not sealed');
  return protection;
}

export function verifyCheckoutBeforeReview(manifest,receipt){
  const protection=verifySealedImport(manifest,receipt);
  assert(protection.effectiveUid!==0&&!protection.capDacOverride&&
    receipt.writeAccessBlocked===true&&protection.writableEntries===0,
    'P0 checkout write-access guard failed for unprivileged execution');
  return protection;
}

export function verifyCheckoutAfterReview(manifest,imported,observed){
  return verifyCheckoutContinuity(manifest,verifyCheckoutBeforeReview(manifest,imported),observed);
}

export function verifyRecordedCheckout(manifest,imported,observed){
  return verifyCheckoutContinuity(manifest,verifySealedImport(manifest,imported),observed);
}

function verifyCheckoutContinuity(manifest,before,observed){
  const {protection:after}=verifyGitReadback(manifest,observed,'readback',{requireProtection:true});
  assert(after.platform===before.platform&&after.effectiveUid===before.effectiveUid&&
    after.capDacOverride===before.capDacOverride&&after.modeBitsReadOnly&&
    after.entryCount===before.entryCount&&after.writableEntries===before.writableEntries&&
    after.fingerprintSha256===before.fingerprintSha256,'P0 checkout changed during review');
  const hasGitDirectory=Object.hasOwn(before,'gitDirectorySha256');
  assert(hasGitDirectory===Object.hasOwn(after,'gitDirectorySha256')&&
    (!hasGitDirectory||before.gitDirectorySha256===after.gitDirectorySha256||validOpenCodeCache(after.openCodeProjectCache)),
    'P0 Git directory changed without a validated OpenCode project cache');
  return after;
}

async function callWith(call,label,operation,options){
  try{return await call(label,operation,options);}
  catch(e){
    if(e instanceof PaseoP0Error||e?.code==='P0_DEADLINE')throw e;
    // Never forward raw daemon errors: they may contain resource or auth data.
    throw new Error('Paseo P0 operation failed: '+label);
  }
}

async function makeEntry(api,call,cwd,name,kind){
  const result=await callWith(call,'create-'+kind,()=>api.createEntry({cwd,parentPath:'.',name,kind}));
  assert(result?.success===true&&!result.error&&result.cwd===cwd&&
    [name,`${cwd}/${name}`].includes(result.path),'Paseo isolated entry did not bind the requested path');
}

async function put(api,call,cwd,name,bytes){
  await makeEntry(api,call,cwd,name,'file');
  const before=await callWith(call,'file-revision',()=>api.read(cwd,name,1024,10000));
  assert(before?.size===0&&before.bytes?.length===0&&typeof before.modifiedAt==='string',
    'Paseo file is not the newly allocated empty entry');
  const reply=await callWith(call,'write-file',()=>api.write({cwd,path:name,content:bytes.toString('base64'),
    contentEncoding:'base64',expectedModifiedAt:before.modifiedAt,
    ...(before.revision?{expectedRevision:before.revision}:{})}));
  assert(reply?.status==='written'&&reply.size===bytes.length,'Paseo file write conflicted or was incomplete');
  const after=await callWith(call,'file-readback',()=>api.read(cwd,name,bytes.length+1,10000));
  assert(after?.size===bytes.length&&Buffer.from(after.bytes??[]).equals(bytes),'Paseo file byte readback mismatch');
}

export function assertWorkspace(snapshot,placement){
  const s=snapshot?.workspace??snapshot;
  assert(keyOk(placement?.workspaceId)&&s?.id===placement.workspaceId&&
    (s.workspaceDirectory??s.directory)===placement.cwd&&!s.archivingAt&&!s.archivedAt,
    'Paseo workspace identity or isolation path mismatch');
}

async function taskStep(session,call,manifest,operation,expectedProtection=session.imported?.protection){
  const {workspace,api,placement}=session;
  const {cwd,workspaceId}=placement, root=cwd.slice(0,-'/checkout'.length), tag=nonce();
  const receipt=`${operation}-${tag}.json`;
  const needsFingerprint=['readback','cleanup-prepare'].includes(operation);
  const expectedFingerprint=needsFingerprint?expectedProtection?.fingerprintSha256:'-';
  assert(!needsFingerprint||digest(expectedFingerprint),'P0 checkout fingerprint missing');
  // A timed-out create/read must not turn into a successful workspace archive.
  session.fixedTerminalPending=true;
  const terminal=await callWith(call,'checkout-command',()=>workspace.terminals.create({
    cwd,name:`p0-${operation}-${tag}`,command:'/usr/bin/python3',
    args:['-I','-B','-S',`${root}/controller.py`,operation,root,tag,
      checkoutCommit(manifest),manifest.tree,manifest.bundleSha256,expectedFingerprint,
      ...(manifest.transportMode?[sha256(manifest)]:[])],
  }));
  const terminalMetadata=terminal?.current?.();
  assert(keyOk(terminal?.id)&&terminalMetadata?.id===terminal.id&&terminalMetadata.workspaceId===workspaceId&&
    terminalMetadata.cwd===cwd,'Paseo terminal creation did not bind the isolated workspace');
  // Short-lived PTY output may disappear when the process exits. Only consume
  // its atomic, nonce-bound file. Never trust echoed shell text or a success ACK.
  const result=await callWith(call,`checkout-${operation}-receipt`,async signal=>{
    while(!signal.aborted){
      let data;
      try{data=await api.read(root,receipt,receiptCap,1500);}
      catch{await delay(125,undefined,{signal});continue;}
      assert(!signal.aborted&&data?.size>0&&data.size<=receiptCap&&data.bytes?.length===data.size,
        'P0 checkout receipt missing or incomplete');
      const parsed=JSON.parse(Buffer.from(data.bytes).toString('utf8'));
      assert(parsed?.operation===operation&&parsed.nonce===tag&&typeof parsed.ok==='boolean',
        'P0 checkout receipt scope mismatch');
      return parsed;
    }
    throw new Error('P0 checkout receipt deadline');
  },{timeoutMs:30_000});
  // Confirm the fixed no-model terminal is no longer listed. This is not a
  // claim about any review provider, and it does not stop unrelated sessions.
  await callWith(call,'checkout-terminal-readback',async signal=>{
    while(!signal.aborted){
      const listing=await workspace.terminals.list();
      assert(Array.isArray(listing?.entries),'Paseo terminal listing unavailable');
      if(!listing.entries.some(item=>item.id===terminal.id))return;
      await delay(125,undefined,{signal});
    }
    throw new Error('P0 checkout terminal exit not observed');
  },{timeoutMs:5_000});
  session.fixedTerminalPending=false;
  assert(result.ok===true,result.errorCode==='CHECKOUT_CHANGED'?'P0 checkout changed during review':'P0 checkout command rejected');
  return {...result,terminalId:terminal.id};
}

// Allocation is chosen and journaled by the controller before the first write.
// Never open a shared /tmp workspace or reuse a registered review checkout.
export async function materializePaseoBundle({remote,call,bundle,allocation,onWorkspace}){
  const {manifest,bytes}=bundle;
  checkBundleRemoteCapabilities(remote);
  validateBundleBytes(manifest,bytes);
  const transfer=manifest.transportMode?Buffer.from(canonical(manifest),'utf8'):null;
  assert(!transfer||transfer.length<=TRANSFER_MANIFEST_MAX_BYTES,'P0 transfer manifest exceeds approved size');
  const api=remote.workspaceFiles, cwd=checkoutPath(allocation), root=`${parent}/${allocation}`;
  await makeEntry(api,call,parent,allocation,'directory');
  await makeEntry(api,call,root,'checkout','directory');
  const workspace=await callWith(call,'workspace-create',()=>remote.workspaces.create({
    source:{kind:'directory',path:cwd},title:allocation,background:true,idempotencyKey:allocation,
  }));
  const placement={workspaceId:workspace?.id,cwd,allocation};
  assertWorkspace(await callWith(call,'workspace-readback',()=>workspace.refresh()),placement);
  assert(typeof workspace.terminals?.create==='function'&&typeof workspace.terminals?.list==='function'&&
    typeof workspace.agents?.create==='function','Paseo isolated workspace API incomplete');
  const session={workspace,api,placement,fixedTerminalPending:false};
  onWorkspace(session);
  const helper=checkoutHelper();
  await put(api,call,root,'controller.py',helper);
  const prepared=await taskStep(session,call,manifest,'prepare');
  assert(prepared.prepared===true,'Paseo allocation is not exclusively owned');
  if(transfer)await put(api,call,root,'transfer.json',transfer);
  await put(api,call,root,'target.bundle',bytes);
  const imported=verifyGitReadback(manifest,await taskStep(session,call,manifest,'import'),'import',{requireProtection:true});
  session.imported=imported;
  session.helperSha256=bundleHash(helper);
  return session;
}

export async function readbackPaseoBundle({session,call,manifest}){
  assertWorkspace(await callWith(call,'workspace-post-readback',()=>session.workspace.refresh()),session.placement);
  return verifyGitReadback(manifest,await taskStep(session,call,manifest,'readback'),'readback',{requireProtection:true});
}

async function allocationAgents(remote,call,{cwd,workspaceId},agentId){
  const {PARENT_AGENT_ID_LABEL}=await import('@getpaseo/protocol/agent-labels');
  const root=cwd.slice(0,-'/checkout'.length);
  return callWith(call,'cleanup-agent-inventory',async signal=>{
    const matches=[],seen=new Set();
    let cursor;
    do{
      signal.throwIfAborted();
      const page=await remote.agentHistory({filter:{includeArchived:true,includeBackground:true},
        page:{limit:200,...(cursor?{cursor}:{})}});
      assert(Array.isArray(page?.entries)&&typeof page.pageInfo?.hasMore==='boolean'&&page.searchTruncated!==true,
        'P0 Agent inventory unavailable or incomplete');
      for(const {agent} of page.entries){
        assert(keyOk(agent?.id),'P0 Agent inventory identity missing');
        if(agent.id===agentId||agent.labels?.[PARENT_AGENT_ID_LABEL]===agentId||agent.workspaceId===workspaceId||
          agent.cwd===root||agent.cwd?.startsWith(root+'/'))matches.push(agent);
      }
      if(!page.pageInfo.hasMore)return matches;
      cursor=page.pageInfo.nextCursor;
      assert(typeof cursor==='string'&&cursor&&!seen.has(cursor),'P0 Agent inventory pagination did not advance');
      seen.add(cursor);
    }while(true);
  },{collection:false});
}

async function noTerminals({workspace,fixedTerminalPending},call){
  assert(!fixedTerminalPending,'P0 checkout terminal outcome unknown; retain allocation');
  const listing=await callWith(call,'cleanup-terminal-inventory',()=>workspace.terminals.list(),{collection:false});
  assert(Array.isArray(listing?.entries)&&listing.entries.length===0,'P0 allocation still has terminal references');
}

export async function inspectPaseoBundleCleanup({remote,session,call,agentId,verify}){
  const {placement}=session;
  assertWorkspace(await callWith(call,'cleanup-workspace-readback',()=>session.workspace.refresh(),{collection:false}),placement);
  await noTerminals(session,call);
  const matches=await allocationAgents(remote,call,placement,agentId);
  assert(matches.length===1,'P0 cleanup requires one exact Agent in its allocation');
  verify(matches[0],'idle');
}

export async function cleanupPaseoBundle({remote,session,call,manifest,checkout,agentId,verify,receipt}){
  const {placement}=session;
  const cleanupCall=(label,run,options)=>call(label,run,{...options,collection:false});
  const handle=remote.agents.ref(agentId);
  const archived=await callWith(cleanupCall,'cleanup-agent-close',()=>handle.archive());
  assert(Number.isFinite(Date.parse(archived?.archivedAt)),'P0 Agent close outcome unknown');
  receipt.agentArchivedAt=archived.archivedAt;
  const closed=await allocationAgents(remote,cleanupCall,placement,agentId);
  assert(closed.length===1&&closed[0].archivedAt===receipt.agentArchivedAt,
    'P0 archived Agent registration not uniquely observable');
  verify(closed[0],'closed');
  await noTerminals(session,cleanupCall);
  await callWith(cleanupCall,'cleanup-agent-delete',()=>remote.deleteAgent(agentId));
  receipt.agentDeleteAck=true;
  const remaining=await allocationAgents(remote,cleanupCall,placement,agentId);
  assert(remaining.length===0,'P0 Agent remains registered after delete ACK');
  receipt.remainingAgents=0;
  const prepared=await taskStep(session,cleanupCall,manifest,'cleanup-prepare',checkout.protection);
  verifyCheckoutAfterReview(manifest,session.imported,{...prepared,operation:'readback'});
  assert(prepared.protection.gitDirectorySha256===checkout.protection.gitDirectorySha256&&
    JSON.stringify(prepared.protection.openCodeProjectCache)===JSON.stringify(checkout.protection.openCodeProjectCache),
    'P0 checkout changed after POST certification');
  await noTerminals(session,cleanupCall);
  receipt.remainingTerminals=0;
  const archivedWorkspace=await archivePaseoBundle({remote,session,call:cleanupCall});
  receipt.archivedAt=archivedWorkspace.archivedAt;
  // Use the daemon's native file API on the journaled directory's exact name.
  const {allocation,cwd}=placement;
  assert(cwd===checkoutPath(allocation),'invalid P0 cleanup path');
  const ack=await callWith(cleanupCall,'cleanup-directory-delete',()=>session.api.remove({cwd:parent,path:allocation}));
  assert(ack?.success===true&&!ack.error&&ack.cwd===parent&&ack.path===allocation,
    'P0 physical deletion outcome unknown');
  receipt.directoryDeleteAck=true;
  await callWith(cleanupCall,'cleanup-directory-enoent',async()=>{
    try{await session.api.list(parent,allocation);}
    catch(error){
      // Paseo 0.15.3 rethrows the host stat message as Error without .code.
      if(error?.code==='ENOENT'||error?.message===`ENOENT: no such file or directory, stat '${parent}/${allocation}'`)return;
      throw error;
    }
    throw new Error('P0 allocation remains present after delete ACK');
  });
  receipt.directory='ENOENT';
  receipt.status='CLEANUP_COMPLETE';
}

export async function archivePaseoBundle({remote,session,call}){
  // Archive only the exact new allocation. Paseo archive is a lifecycle mark,
  // not an assertion that the working directory has physically been removed.
  assert(!session.fixedTerminalPending,'P0 checkout terminal outcome unknown; retain allocation');
  assertWorkspace(await callWith(call,'cleanup-workspace-readback',()=>session.workspace.refresh(),{collection:false}),session.placement);
  const ack=await callWith(call,'workspace-archive',()=>remote.workspaces.archive(session.placement.workspaceId),{collection:false});
  assert(!ack?.error&&ack?.workspaceId===session.placement.workspaceId&&typeof ack.archivedAt==='string'&&
    Number.isFinite(Date.parse(ack.archivedAt)),'P0 workspace archive outcome unknown');
  return {status:'ARCHIVE_ACK',archivedAt:ack.archivedAt};
}
