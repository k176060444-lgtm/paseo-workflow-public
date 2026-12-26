import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {must,p0GitSync,p0TreeSync} from './git.mjs';
import {assert,canonical,checkedId,executionTag,sha256} from './policy.mjs';
import {FULL_HISTORY_BUNDLE_BYTES,p0Transfer} from './repo-profile.mjs';
import {P0OutboundBlocked,createCredentialScan,credentialRules,addObject,scanDiffObjects,scanObjectStream} from './credential-guard.mjs';
import {snapshotPlan,treeEntries} from './p0_snapshot.mjs';

export const BUNDLE_EVIDENCE='PASEO_BUNDLE_V1';
export const BUNDLE_MAX_BYTES=FULL_HISTORY_BUNDLE_BYTES;
export const TRANSFER_MANIFEST_MAX_BYTES=2*1024*1024;
export const oid=x=>typeof x==='string'&&/^[a-f0-9]{40}$/.test(x);
export const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export const validCycle=x=>typeof x==='string'&&/^(?:initial-A|final-B)(?:[1-9]|10)(?:-[RS][a-f0-9]{12})?$/.test(x);
export const baseP0Cycle=cycle=>cycle?.replace(/-[RS][a-f0-9]{12}$/u,'');
export const p0ReviewCycle=(task,cycle)=>task.recoveryResume?.stage===task.stage
  ? `${cycle}-R${task.recoveryResume.nonce.slice(0,12)}` : task.executionEpoch?`${cycle}-S${executionTag(task.executionEpoch)}`:cycle;
export const bundleHash=bytes=>createHash('sha256').update(bytes).digest('hex');
export const usesBundle=task=>task?.frozen?.mode==='V3_FULL'&&task.frozen.p0?.evidenceMode===BUNDLE_EVIDENCE;

const snapshotKeys=['originalBaselineSha','originalFinalSha','originalTreeSha','snapshotBaselineSha',
  'snapshotFinalSha','snapshotBaselineTreeSha'];
export const checkoutCommit=manifest=>manifest.snapshotFinalSha??manifest.targetCommit;
const uniquePaths=files=>Array.isArray(files)&&files.every((file,i)=>typeof file==='string'&&file.length>0&&
  !file.includes('\0')&&!credentialRules(file).length&&(i===0||files[i-1]<file));

export function validateBundleManifest(manifest,{taskId,cycle,commit,tree,baselineSha,policy}={}) {
  assert(manifest?.schema===BUNDLE_EVIDENCE&&checkedId(manifest.taskId)&&validCycle(manifest.cycle)&&
    oid(manifest.targetCommit)&&oid(manifest.tree)&&digest(manifest.bundleSha256)&&
    Number.isSafeInteger(manifest.byteLength)&&manifest.byteLength>0,'invalid P0 bundle manifest');
  const extended=Object.hasOwn(manifest,'transportMode');
  const transfer=p0Transfer(extended?{transportMode:manifest.transportMode,maxBundleBytes:manifest.maxBundleBytes,
    excludePaths:manifest.excludePaths,outboundPolicy:manifest.outboundPolicy}:{});
  assert(transfer.outboundPolicy==='allow'&&manifest.byteLength<=transfer.maxBundleBytes&&
    (!extended||manifest.maxBundleBytes===transfer.maxBundleBytes&&manifest.outboundPolicy===transfer.outboundPolicy&&
      canonical(manifest.excludePaths)===canonical(transfer.excludePaths)), 'invalid P0 bundle transfer policy or size');
  const snapshot=transfer.transportMode==='snapshot_delta';
  if(snapshot){
    const excluded=manifest.excludedPaths;
    assert(snapshotKeys.every(key=>oid(manifest[key]))&&manifest.targetCommit===manifest.originalFinalSha&&
      manifest.snapshotBaselineSha!==manifest.snapshotFinalSha&&uniquePaths(excluded?.baseline)&&uniquePaths(excluded?.final)&&
      (!transfer.excludePaths.length?manifest.tree===manifest.originalTreeSha&&!excluded.baseline.length&&!excluded.final.length:true),
      'invalid P0 snapshot binding');
  }else assert(![...snapshotKeys,'excludedPaths',...(!extended?['maxBundleBytes','excludePaths','outboundPolicy']:[])]
    .some(key=>Object.hasOwn(manifest,key)), 'unexpected P0 snapshot or transfer fields');
  for(const [key,expected] of Object.entries({taskId,cycle,targetCommit:commit,
    [snapshot?'originalTreeSha':'tree']:tree,...(snapshot?{originalBaselineSha:baselineSha}:{})}))
    assert(expected===undefined||manifest[key]===expected,'P0 bundle '+key+' mismatch');
  if(policy!==undefined)assert(canonical(transfer)===canonical(p0Transfer(policy)), 'P0 bundle differs from frozen repository policy');
  return manifest;
}

export function verifyTaskBundleManifest(manifest,task,cycle,commit){
  const originalTree=p0TreeSync(task.worktree,commit);
  validateBundleManifest(manifest,{taskId:task.id,cycle,commit,tree:originalTree,baselineSha:task.baseSha,
    policy:task.frozen.repoProfile?.p0??{}});
  if(manifest.transportMode==='snapshot_delta'){
    const baselineTree=p0TreeSync(task.worktree,task.baseSha);
    const list=tree=>manifest.excludePaths.length?
      treeEntries(p0GitSync(task.worktree,'ls-tree','-rtz','--full-tree',tree)):[];
    const {fields}=snapshotPlan({baselineSha:task.baseSha,commit,baselineTree,originalTree,
      baselineEntries:list(baselineTree),finalEntries:list(originalTree),excludePaths:manifest.excludePaths});
    assert(Object.entries(fields).every(([key,value])=>canonical(manifest[key])===canonical(value)),
      'P0 snapshot differs from the deterministic frozen source');
  }
  return manifest;
}

export function validateBundleBytes(manifest,bytes) {
  validateBundleManifest(manifest);
  assert(Buffer.isBuffer(bytes)&&bytes.length===manifest.byteLength&&bundleHash(bytes)===manifest.bundleSha256,
    'P0 bundle byte length or SHA-256 mismatch');
}

export function transferReceipt(manifest){
  return {manifestSha256:sha256(manifest),bundleSha256:manifest.bundleSha256,
    ...(manifest.transportMode==='snapshot_delta'?Object.fromEntries(snapshotKeys.map(key=>[key,manifest[key]])):{})};
}

async function guardOutbound({git,run,baselineSha,commit,entries,excluded,transfer,promptFiles}){
  const objects=new Map(), scan=createCredentialScan();
  for(const {path:file,kind,oid:id} of entries){
    scan.path(file);
    if(kind==='blob')addObject(objects,id,file);
  }
  for(const file of excluded)scan.text(file,file); // Names can be sent in the manifest.
  for(const [file,text] of Object.entries(promptFiles))scan.text(file,text);
  const raw=['--raw','--no-abbrev','--no-renames','--no-ext-diff','--no-textconv','-z'];
  scanDiffObjects(await run(['diff',...raw,baselineSha,commit,'--'],{bytes:true}),objects,scan);
  const historical=transfer.transportMode==='full_history';
  if(historical||baselineSha!==commit){
    // format-patch exposes each task commit, including a credential that was
    // introduced and then removed within the approved baseline..final range.
    const range=historical?commit:`${baselineSha}..${commit}`;
    scanDiffObjects(await run(['log','-m','--root','--no-show-signature','--format=',...raw,range,'--'],{bytes:true}),
      objects,scan,{historical});
    const reachable=await git('rev-list',...(historical?['--objects','--no-object-names']:[]),range);
    for(const id of reachable.split('\n')){
      assert(oid(id),'invalid P0 reachable object ID');
      if(!objects.has(id))addObject(objects,id,`[Git object ${id}]`);
    }
  }
  if(objects.size){
    const {consume,finish}=scanObjectStream(objects,scan);
    await run(['cat-file','--batch'],{stdin:[...objects.keys()].join('\n')+'\n',onStdout:consume});
    finish();
  }
  scan.verify();
}

// The temporary bare repository advertises only the approved immutable commit.
// All source objects are read through an alternate, with new objects and refs
// written exclusively in the freshly allocated directory.
export async function createP0Bundle({repo,stagingRoot,taskId,cycle,commit,baselineSha=commit,policy,promptFiles={}}) {
  checkedId(taskId);
  assert(validCycle(cycle)&&oid(commit)&&oid(baselineSha),'invalid P0 bundle target');
  const transfer=p0Transfer(policy);
  if(transfer.outboundPolicy==='block')throw new P0OutboundBlocked('P0_OUTBOUND_POLICY_BLOCKED');
  assert(path.isAbsolute(repo)&&path.isAbsolute(stagingRoot),'P0 bundle needs absolute owned paths');
  const parent=fs.realpathSync(stagingRoot);
  assert(fs.lstatSync(stagingRoot).isDirectory()&&path.relative(stagingRoot,parent)===''&&
    fs.lstatSync(repo).isDirectory()&&path.relative(repo,fs.realpathSync(repo))==='',
    'P0 bundle paths must be real, owned directories without redirection');
  const dir=fs.mkdtempSync(path.join(parent,'p0-pack-'));
  const packRepo=path.join(dir,'git');
  const file=path.join(dir,'target.bundle');
  const env={GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:path.join(dir,'unused-config'),GIT_NO_REPLACE_OBJECTS:'1',
    GIT_GRAFT_FILE:path.join(dir,'unused-grafts'),GIT_OPTIONAL_LOCKS:'0',GIT_NO_LAZY_FETCH:'1',GIT_TERMINAL_PROMPT:'0',GIT_ALLOW_PROTOCOL:'file'};
  const run=(argv,opts={})=>must('git',['-c','core.fsmonitor=false',...argv],{cwd:repo,env,quiet:true,...opts});
  const git=(...argv)=>run(argv);
  const clean=async()=> (await git('rev-parse','--verify','HEAD'))===commit&&
    (await git('status','--porcelain=v1','--untracked-files=all'))==='';
  try {
    assert(await clean(),'P0 source checkout is dirty or HEAD is not the frozen commit');
    assert(await git('rev-parse','--is-shallow-repository')==='false','P0 bundle source must not be shallow');
    if(baselineSha!==commit)await git('merge-base','--is-ancestor',baselineSha,commit);
    const originalTree=await git('rev-parse','--verify',commit+'^{tree}');
    assert(oid(originalTree),'P0 bundle source tree is invalid');
    const snapshot=transfer.transportMode==='snapshot_delta';
    const list=async tree=>treeEntries(await run(['ls-tree','-rtz','--full-tree',tree],{bytes:true}));
    const finalEntries=await list(originalTree);
    let fields={tree:originalTree}, snapshotObjects=[], outgoing=finalEntries, excluded=[];
    if(snapshot){
      const baselineTree=baselineSha===commit?originalTree:await git('rev-parse','--verify',baselineSha+'^{tree}');
      const baselineEntries=baselineTree===originalTree?finalEntries:await list(baselineTree);
      const plan=snapshotPlan({baselineSha,commit,baselineTree,originalTree,baselineEntries,finalEntries,
        excludePaths:transfer.excludePaths});
      fields=plan.fields;
      snapshotObjects=plan.objects.values();
      const kept=(entries,omissions)=>{
        const paths=new Set(omissions);
        return entries.filter(item=>item.kind!=='tree'&&!paths.has(item.path));
      };
      const omissions=fields.excludedPaths;
      outgoing=[...kept(baselineEntries,omissions.baseline),...kept(finalEntries,omissions.final)];
      excluded=[...omissions.baseline,...omissions.final];
    }
    await guardOutbound({git,run,baselineSha,commit,entries:outgoing,excluded,transfer,promptFiles});
    const location=await git('rev-parse','--path-format=absolute','--git-path','objects');
    const packGit=(argv,opts={})=>must('git',argv,{cwd:dir,quiet:true,env:{...env,
      GIT_ALTERNATE_OBJECT_DIRECTORIES:JSON.stringify(location)},...opts});
    await packGit(['init','--quiet','--bare','--template=',packRepo]);
    const inPack=(argv,opts)=>packGit(['--git-dir='+packRepo,...argv],opts);
    for(const object of snapshotObjects){
      const written=await inPack(['hash-object','-w','-t',object.type,'--stdin'],{stdin:object.data});
      assert(written===object.oid,'P0 snapshot object differs from the planned object ID');
    }
    const target=fields.snapshotFinalSha??commit;
    await inPack(['update-ref','--no-deref','HEAD',target]);
    await inPack(['bundle','create',file,'HEAD']);
    const stat=fs.lstatSync(file);
    assert(stat.isFile()&&stat.size>0&&stat.size<=transfer.maxBundleBytes,'P0 bundle exceeds approved transfer size');
    assert(await inPack(['bundle','list-heads',file])===`${target} HEAD`,'P0 bundle must advertise only the exact frozen HEAD');
    await inPack(['bundle','verify',file]);
    assert(await clean(),'P0 source checkout changed during bundle creation');
    const bytes=fs.readFileSync(file);
    const extended=snapshot||transfer.maxBundleBytes!==BUNDLE_MAX_BYTES;
    const manifest={schema:BUNDLE_EVIDENCE,taskId,cycle,targetCommit:commit,...fields,
      bundleSha256:bundleHash(bytes),byteLength:bytes.length,...(extended?transfer:{})};
    validateBundleBytes(manifest,bytes);
    if(extended)assert(Buffer.byteLength(canonical(manifest),'utf8')<=TRANSFER_MANIFEST_MAX_BYTES,'P0 transfer manifest exceeds approved size');
    return {manifest:Object.freeze(manifest),bytes};
  } finally {
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
