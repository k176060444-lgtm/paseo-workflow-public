import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import {createHash,randomUUID} from 'node:crypto';
import path from 'node:path';
import { childEnv, verifyCommitEvidenceSync } from './git.mjs';
import { assert, canonical, checkedId, sha256 } from './policy.mjs';
import {addObject,createCredentialScan,scanDiffObjects,scanObjectStream} from './credential-guard.mjs';

export const DELIVERY_PATCH='delivery.patch';
export const DELIVERY_BUNDLE='delivery.bundle';
export const DELIVERY_REPORT='delivery-compliance.json';
export const DELIVERY_FILES=[DELIVERY_PATCH,DELIVERY_BUNDLE,DELIVERY_REPORT];
const REF_PREFIX='refs/heads/paseo/closed/';
const JOURNAL='delivery-journal.json';
const shaBytes=bytes=>createHash('sha256').update(bytes).digest('hex');

function deliveryGit(home,cwd,args,{stdout='pipe',input,bytes=false,allowMissing=false,maxBuffer=16*1024*1024}={}){
  const env=childEnv({GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:path.join(home,'unused-gitconfig'),
    GIT_NO_REPLACE_OBJECTS:'1',GIT_NO_LAZY_FETCH:'1',GIT_ALLOW_PROTOCOL:'file',GIT_TERMINAL_PROMPT:'0',
    GIT_GRAFT_FILE:path.join(home,'unused-grafts'),
    GIT_OPTIONAL_LOCKS:'0',LC_ALL:'C'});
  const git=process.env.PASEO_V3_GIT??'git';
  const result=spawnSync(git,['-c','core.fsmonitor=false','-c',`core.hooksPath=${path.join(home,'unused-hooks')}`,...args],
    {cwd,env,input,encoding:bytes?null:'utf8',stdio:['pipe',stdout,'pipe'],timeout:120_000,
      maxBuffer,windowsHide:true});
  if(allowMissing&&!result.error&&result.status===2)return null;
  assert(!result.error&&result.status===0,`delivery git ${args[0]} failed (${result.error?.code??result.status})`);
  return bytes?result.stdout:result.stdout?.trim();
}

function deliveryRefs(task){
  const businessId=checkedId(task.frozen.intake?.taskId??task.id);
  const suffix=sha256(checkedId(task.id)).slice(0,16);
  return [REF_PREFIX+businessId,REF_PREFIX+businessId.slice(0,47)+'-'+suffix];
}

function deliveryRefHead(task,taskDir,ref){
  assert(deliveryRefs(task).includes(ref),'delivery ref is outside the task namespace');
  const repo=task.frozen.project.repo;
  const symbolic=deliveryGit(taskDir,repo,['for-each-ref','--format=%(refname) %(symref)',ref]);
  const line=symbolic.split('\n').find(value=>value===ref||value.startsWith(ref+' '));
  assert(!line||line.trimEnd()===ref,'symbolic delivery ref is forbidden');
  return deliveryGit(taskDir,repo,['show-ref','--exists',ref],{allowMissing:true})===null?null:
    deliveryGit(taskDir,repo,['show-ref','--hash','--verify',ref]);
}

function selectDeliveryRef(task,taskDir,reserved){
  for(const ref of deliveryRefs(task)){
    const head=deliveryRefHead(task,taskDir,ref);
    if((head===null||head===task.currentSha)&&(!reserved.has(ref)||reserved.get(ref)===task.currentSha))return ref;
  }
  throw new Error('task-specific delivery ref already points to another commit');
}

function verifyDeliveryContent(task,dir){
  assert(task.frozen.repoProfile?.p0?.outboundPolicy!=='block','CLOSED delivery refused by outboundPolicy=block');
  const {repo}=task.frozen.project, {baseSha,currentSha}=task;
  const git=(args,options)=>deliveryGit(dir,repo,args,options);
  const raw=['--raw','--no-abbrev','--no-renames','--no-ext-diff','--no-textconv','-z'];
  const range=`${baseSha}..${currentSha}`;
  const scan=createCredentialScan(), objects=new Map();
  scanDiffObjects(git(['log','-m','--no-show-signature','--format=',...raw,range,'--'],{bytes:true}),
    objects,scan,{historical:true});
  for(const id of git(['rev-list','--objects','--no-object-names',range]).split('\n')){
    assert(/^[a-f0-9]{40}$/u.test(id),'invalid delivery Git object ID');
    if(!objects.has(id))addObject(objects,id,`[Git object ${id}]`);
  }
  const ids=[...objects.keys()];
  const sizes=git(['cat-file','--batch-check=%(objectname) %(objectsize)'],{input:ids.join('\n')+'\n'}).split('\n');
  assert(sizes.length===ids.length,'incomplete delivery object inventory');
  let batch=[], bytes=0;
  const scanBatch=()=>{
    if(!batch.length)return;
    const reader=scanObjectStream(batch.map(id=>[id,objects.get(id)]),scan);
    reader.consume(git(['cat-file','--batch'],{input:batch.join('\n')+'\n',bytes:true,maxBuffer:bytes}));
    reader.finish();
    batch=[]; bytes=0;
  };
  for(const [index,row] of sizes.entries()){
    const [id,size]=row.split(' '), length=Number(size);
    assert(id===ids[index]&&Number.isSafeInteger(length)&&length>=0,'unreadable delivery Git object');
    if(bytes+length>8*1024*1024)scanBatch();
    batch.push(id);
    bytes+=length+128; // cat-file header and delimiter
  }
  scanBatch();
  scan.verify();
}

export function buildDelivery(task,taskDir,reserved=new Map()){
  const {baseSha,currentSha,worktree}=task;
  const {repo}=task.frozen.project;
  const ref=selectDeliveryRef(task,taskDir,reserved);
  assert(baseSha!==currentSha,'delivery requires a nonempty baseline-to-final commit range');
  assert(path.relative(taskDir,fs.realpathSync(taskDir))===''&&path.relative(repo,fs.realpathSync(repo))===''&&
    path.relative(worktree,path.join(taskDir,'worktree'))===''&&path.relative(worktree,fs.realpathSync(worktree))==='',
  'delivery paths must bind the admitted repository and Controller worktree');
  verifyCommitEvidenceSync(repo,baseSha,currentSha,worktree);
  verifyDeliveryContent(task,taskDir);
  const temp=fs.mkdtempSync(path.join(taskDir,'delivery-'));
  const patch=path.join(temp,DELIVERY_PATCH), bundle=path.join(temp,DELIVERY_BUNDLE);
  const git=(cwd,...args)=>deliveryGit(temp,cwd,args);
  try{
    const common=cwd=>git(cwd,'rev-parse','--path-format=absolute','--git-common-dir');
    const [head,headRef,root]=git(worktree,'rev-parse','HEAD','--symbolic-full-name','HEAD','--show-toplevel').split(/\r?\n/u);
    assert(head===currentSha&&headRef==='HEAD'&&path.relative(root,worktree)===''&&path.relative(common(repo),common(worktree))==='',
      'delivery worktree must belong to the target repository at the approved detached HEAD');
    assert(git(worktree,'status','--porcelain=v1','--untracked-files=all')==='', 'delivery worktree must be clean');
    const range=`${baseSha}..${currentSha}`;
    assert(git(repo,'rev-list','--merges',range)==='', 'delivery range must contain linear Controller commits');
    const output=fs.openSync(patch,'wx',0o600);
    try{
      deliveryGit(temp,repo,['format-patch','--stdout','--binary','--full-index','--no-signature','--no-cover-letter',
        '--no-notes','--no-thread','--no-color','--no-ext-diff','--no-textconv',range,'--'],{stdout:output});
    }finally{fs.closeSync(output);}
    // The worktree's detached HEAD is an advertised name. Excluding the exact
    // baseline makes it a prerequisite and omits its reachable object history.
    git(worktree,'bundle','create',bundle,'HEAD',`^${baseSha}`);
    assert(git(repo,'bundle','list-heads',bundle)===`${currentSha} HEAD`, 'delivery bundle must advertise the exact final HEAD');
    git(repo,'bundle','verify',bundle);
    const bundleBytes=fs.readFileSync(bundle), patchBytes=fs.readFileSync(patch);
    const end=bundleBytes.indexOf('\n\n');
    const header=end>0 ? bundleBytes.subarray(0,end).toString('utf8').split('\n').slice(1) : [];
    const prerequisites=header.filter(line=>line.startsWith('-')).map(line=>line.split(' ',1)[0]);
    assert(prerequisites.length===1&&prerequisites[0]===`-${baseSha}`, 'delivery bundle must require only the approved baseline');
    assert(patchBytes.length>0&&bundleBytes.length>0,'delivery artifacts must be nonempty');
    return {ref,patchBytes,bundleBytes};
  }finally{
    for(const file of [patch,bundle])fs.rmSync(file,{force:true});
    fs.rmdirSync(temp);
  }
}

export function deliveryChanges(task,dir,delivery){
  verifyDeliveryRef(task,dir,delivery.ref);
  const diff=option=>deliveryGit(dir,task.frozen.project.repo,['diff',option,'-z','--no-renames',
    '--no-ext-diff','--no-textconv',delivery.baseSha,delivery.finalSha,'--'],{bytes:true}).toString('utf8');
  const counts=diff('--numstat'), changes=diff('--name-status');
  assert(counts.endsWith('\0'),'missing or incomplete delivery change list');
  const entries=changes.slice(0,-1).split('\0'), statuses=new Map();
  assert(changes.endsWith('\0')&&entries.length%2===0,'invalid delivery change statuses');
  for(let i=0;i<entries.length;i+=2)statuses.set(entries[i+1],entries[i]);
  const files=counts.slice(0,-1).split('\0').map(row=>{
    const match=/^([0-9]+|-)\t([0-9]+|-)\t([\s\S]+)$/u.exec(row);
    assert(match,'invalid delivery change count');
    const number=value=>value==='-'?null:Number(value);
    const status=statuses.get(match[3]);
    assert(['A','D','M','T'].includes(status),'missing delivery file status');
    return {path:match[3],status,added:number(match[1]),deleted:number(match[2])};
  });
  return {total:files.length,added:files.reduce((n,file)=>n+(file.added??0),0),
    deleted:files.reduce((n,file)=>n+(file.deleted??0),0),files};
}

export function createDeliveryRef(task,taskDir,ref){
  const head=deliveryRefHead(task,taskDir,ref);
  if(head===task.currentSha)return;
  assert(head===null,'delivery ref changed to another commit');
  // A racing writer cannot replace the ref after this read.
  deliveryGit(taskDir,task.frozen.project.repo,['update-ref','--stdin'],
    {input:`option no-deref\ncreate ${ref} ${task.currentSha}\n`});
}

export function verifyDeliveryRef(task,taskDir,ref){
  assert(deliveryRefHead(task,taskDir,ref)===task.currentSha,
    'persistent delivery ref does not point at the approved final commit');
}

export function reclaimClosedWorktree(store,id){
  return store.withLock(id,()=>{
    store.verify(id);
    const task=store.get(id),dir=store.dir(id);
    assert(task.stage==='CLOSED'&&task.status==='APPROVED_FOR_SEPARATE_RELEASE_REVIEW'&&
      !task.inflight&&store.dispatches(id).every(row=>row.state==='TERMINAL'),
    'worktree reclaim requires a verified CLOSED task and terminal dispatches');
    const delivery=store.closedDelivery(id);
    assert(delivery?.baseSha===task.baseSha&&delivery.finalSha===task.currentSha,
      'worktree reclaim requires the recorded final delivery');
    verifyDeliveryRef(task,dir,delivery.ref);
    const evidence=path.join(dir,'evidence');
    for(const [key,name] of [['patch',DELIVERY_PATCH],['bundle',DELIVERY_BUNDLE]]){
      const file=path.join(evidence,name);
      assert(delivery[key]?.name===name&&fs.lstatSync(file).isFile()&&
        shaBytes(fs.readFileSync(file))===delivery[key].sha256,'worktree reclaim delivery digest mismatch');
    }
    const worktree=path.join(dir,'worktree'),repo=task.frozen.project.repo;
    const same=(first,second)=>path.relative(first,second)==='';
    assert(task.worktree===worktree&&same(dir,fs.realpathSync(dir))&&same(repo,fs.realpathSync(repo)),
      'worktree reclaim path is outside the admitted task or repository');
    const git=(cwd,args)=>deliveryGit(dir,cwd,args);
    const registrations=()=>deliveryGit(dir,repo,['worktree','list','--porcelain','-z'],{bytes:true}).toString('utf8')
      .split('\0\0').map(row=>row.split('\0'))
      .filter(([name])=>name.startsWith('worktree ')&&same(worktree,name.slice(9)));
    const linked=registrations();
    let info;
    try{info=fs.lstatSync(worktree);}catch(error){if(error.code!=='ENOENT')throw error;}
    if(!info&&!linked.length)return {id,status:'ALREADY_REMOVED'};
    assert(info?.isDirectory()&&!info.isSymbolicLink()&&same(worktree,fs.realpathSync(worktree))&&
      linked.length===1&&linked[0].includes(`HEAD ${delivery.finalSha}`)&&linked[0].includes('detached'),
    'worktree reclaim requires the registered detached delivery checkout');
    assert(git(worktree,['status','--porcelain=v1','--untracked-files=all'])==='',
      'worktree reclaim refused a dirty checkout');
    git(repo,['worktree','remove','--',worktree]);
    assert(!fs.existsSync(worktree)&&registrations().length===0,'worktree reclaim readback failed');
    return {id,status:'REMOVED'};
  });
}

function writeDurable(file,data){
  const fd=fs.openSync(file,'wx',0o600);
  try{fs.writeFileSync(fd,data);fs.fsyncSync(fd);}
  finally{fs.closeSync(fd);}
}

export function prepareDeliveryJournal(task,dir,type,payload,approval,complianceSha256,reserved){
  const {ref,patchBytes,bundleBytes}=buildDelivery(task,dir,reserved);
  const staged=`delivery-data-${randomUUID()}`;
  const folder=path.join(dir,staged);
  fs.mkdirSync(folder,{mode:0o700});
  const approvalSha256=sha256(approval);
  const delivery={ref,baseSha:task.baseSha,finalSha:task.currentSha,
    patch:{name:DELIVERY_PATCH,sha256:shaBytes(patchBytes)},
    bundle:{name:DELIVERY_BUNDLE,sha256:shaBytes(bundleBytes)}};
  const report={taskId:task.id,repo:task.frozen.project.repo,repoId:task.frozen.repoProfile.repoId,
    complianceSha256,approvalSha256,delivery};
  const contents=[[payload.approvalFile,canonical(approval)],[DELIVERY_PATCH,patchBytes],
    [DELIVERY_BUNDLE,bundleBytes],[DELIVERY_REPORT,canonical(report)]];
  const files=Object.fromEntries(contents.map(([name,bytes])=>{
    assert(/^[a-zA-Z0-9._-]{1,100}$/u.test(name),'unsafe delivery artifact name');
    writeDurable(path.join(folder,name),bytes);
    return [name,shaBytes(bytes)];
  }));
  const journal={schema:1,id:task.id,stateSha256:sha256(task),type,payload,approvalSha256,complianceSha256,delivery,staged,files};
  const data=canonical(journal), temp=path.join(folder,JOURNAL);
  writeDurable(temp,data);
  fs.renameSync(temp,path.join(dir,JOURNAL));
  return {journal,journalSha256:shaBytes(data)};
}

export function readDeliveryJournal(task,dir,expected){
  const file=path.join(dir,JOURNAL);
  assert(fs.lstatSync(file).isFile(),'delivery journal must be a regular file');
  const bytes=fs.readFileSync(file);
  assert(shaBytes(bytes)===expected,'delivery journal SHA-256 mismatch');
  const journal=JSON.parse(bytes);
  assert(journal.schema===1&&journal.id===task.id&&journal.delivery.baseSha===task.baseSha&&
    journal.delivery.finalSha===task.currentSha&&deliveryRefs(task).includes(journal.delivery.ref)&&
    /^delivery-data-[a-f0-9-]{36}$/u.test(journal.staged),'delivery journal differs from the task and approved Git objects');
  return journal;
}

export function readDeliveryArtifact(dir,journal,name){
  const folder=path.join(dir,journal.staged), file=path.join(folder,name);
  assert(fs.lstatSync(folder).isDirectory()&&fs.lstatSync(file).isFile(),`missing prepared delivery artifact: ${name}`);
  assert(shaBytes(fs.readFileSync(file))===journal.files[name],`prepared delivery artifact SHA-256 mismatch: ${name}`);
  return file;
}
