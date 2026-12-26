import {spawn,spawnSync,execFileSync} from 'node:child_process';
import {createHash,randomUUID} from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {assert,sha256} from './policy.mjs';
import {matchesPathRule,reviewLimits} from './repo-profile.mjs';
import {reviewFiles,reviewMaterial} from './review-material.mjs';
import {credentialRules,redactCredentials} from './credential-guard.mjs';
import {snapshotExcludes,treeEntries} from './p0_snapshot.mjs';

// Child commands get only the environment they need, without Gateway credentials.
export function childEnv(extra={}) {
  const managed=process.env.PASEO_V3_LITE==='1'||process.env.PASEO_V3_FULL==='1'||process.platform==='win32';
  const systemRoot=managed?'SYSTEMROOT':'SystemRoot';
  const names=['PATH','Path',systemRoot,'WINDIR','COMSPEC','PATHEXT','USERPROFILE',
    'HOME','TMP','TEMP','TMPDIR','LANG','LC_ALL','XDG_CONFIG_HOME','XDG_CACHE_HOME'];
  const result={};
  for(const name of names) if(typeof process.env[name]==='string')result[name]=process.env[name];
  if(managed&&result.SYSTEMROOT===undefined&&typeof process.env.SystemRoot==='string')
    result.SYSTEMROOT=process.env.SystemRoot;
  return {...result,...extra};
}
const managedGit = () => process.env.PASEO_V3_LITE==='1'||process.env.PASEO_V3_FULL==='1'||process.platform==='win32';
function commandExecutable(bin) {
  if (managedGit() && bin==='git') return process.env.PASEO_V3_GIT??bin;
  if (managedGit() && bin==='node') return process.execPath;
  return bin;
}

export function execArgv(bin,args,{cwd,timeoutMs=120000,stdin,env,quiet=false,bytes:binary=false,onStdout}={}) {
  const managed=managedGit();
  const executable=commandExecutable(bin);
  const argv=managed&&bin==='git'?['-c','core.autocrlf=false','-c',
    'core.hooksPath='+ (process.platform==='win32'?'NUL':'/dev/null'),...args]:args;
  const stream=!quiet&&(process.env.PASEO_V3_LITE==='1'||process.env.PASEO_V3_FULL==='1')&&process.env.PASEO_V3_STREAM_CHILDREN==='1';
  return new Promise((resolve,reject)=>{
    const proc=spawn(executable,argv,{cwd,env:childEnv(env),shell:false,windowsHide:true,detached:process.platform!=='win32',stdio:['pipe','pipe','pipe']});
    const out=[],err=[];let bytes=0;let timedOut=false;let truncated=false;let settled=false;
    const killTree=()=>{
      if(process.platform==='win32'){
        const killer=spawn('taskkill',['/PID',String(proc.pid),'/T','/F'],{shell:false,windowsHide:true,
          stdio:stream?['ignore','pipe','pipe']:'ignore',env:childEnv()});
        if(stream){killer.stdout.pipe(process.stderr,{end:false});killer.stderr.pipe(process.stderr,{end:false});}
        killer.on('error',error=>{if(stream)console.error(error.message);proc.kill();});
      }
      else {try{process.kill(-proc.pid,'SIGKILL');}catch{proc.kill('SIGKILL');}}
    };
    const timer=setTimeout(()=>{timedOut=true;killTree();
      // OS process group termination requires separate Windows Job Object audit;
      // never wait forever for a descendant holding stdout/stderr open.
      setTimeout(()=>{if(!settled){settled=true;reject(new Error('process tree exit unverified after kill; reconcile manually'));}},10000).unref();
    },timeoutMs);
    const collect=(output,label)=>buffer=>{
      if(stream){
        process.stderr.write('['+bin+' '+label+'] ');
        process.stderr.write(buffer.includes(0)?buffer.toString('utf8').replaceAll('\0','\\0'):buffer);
      }
      bytes+=buffer.length;
      if(bytes>16*1024*1024){if(!truncated){truncated=true;killTree();}}
      else output.push(buffer);
    };
    proc.stdout.on('data',onStdout?buffer=>{
      if(settled)return;
      try{onStdout(buffer);}catch(error){settled=true;killTree();reject(error);}
    }:collect(out,'stdout'));
    proc.stderr.on('data',collect(err,'stderr'));
    proc.on('error',e=>{clearTimeout(timer);if(!settled){settled=true;reject(e);}});
    proc.on('close',(code,signal)=>{clearTimeout(timer);if(!settled){settled=true;resolve({code,signal,stdout:binary?Buffer.concat(out):Buffer.concat(out).toString('utf8'),stderr:Buffer.concat(err).toString('utf8'),timedOut,truncated});}});
    proc.stdin.on('error',error=>{if(error.code!=='EPIPE'&&!settled){settled=true;killTree();reject(error);}});
    proc.stdin.end(stdin);
  });
}
export async function must(bin,args,opts={}) {
  const r=await execArgv(bin,args,opts);
  assert(r.code===0&&!r.timedOut&&!r.truncated,`${bin} ${args[0]??''} failed (${r.code})${opts.quiet?'':': '+r.stderr.slice(0,500)}`);
  return opts.raw||opts.bytes?r.stdout:r.stdout.trim();
}
export async function git(cwd,...args) {return must('git',args,{cwd});}
export async function head(cwd){return git(cwd,'rev-parse','HEAD');}
export async function isClean(cwd){return (await git(cwd,'status','--porcelain','--untracked-files=all')).length===0;}
function addDetachedWorktree(repo,dir,sha,profile) {
  if(!profile) return git(repo,'worktree','add','--detach',dir,sha);
  return must('git',['-c','submodule.recurse=false','worktree','add','--detach',dir,sha],
    {cwd:repo,env:{GIT_LFS_SKIP_SMUDGE:'1',GIT_NO_LAZY_FETCH:'1',GIT_ALLOW_PROTOCOL:'file'}});
}
export async function prepare(repo,base,worktree,profile){
  assert(fs.existsSync(repo),'repository does not exist');
  assert(await isClean(repo),'repository must be clean before workspace creation');
  const baseSha=await git(repo,'rev-parse',`${base}^{commit}`);
  assert(/^[a-f0-9]{40}$/.test(baseSha),'invalid base Git SHA');
  assert(!fs.existsSync(worktree),'worktree already exists');
  fs.mkdirSync(path.dirname(worktree),{recursive:true,mode:0o700});
  await addDetachedWorktree(repo,worktree,baseSha,profile);
  assert(await head(worktree)===baseSha,'worktree base mismatch');
  await validateStaged(worktree,approvedGitlinks(repo,baseSha,profile));
  return baseSha;
}
const SENSITIVE_PATH=/(^|[\\/])(\.env(?:[.\w-]*)|\.ssh|\.aws|.*\.(?:pem|key|p12|pfx)|id_rsa|id_ed25519)([\\/]|$)/i;

// Parse Git porcelain v1 -z without trimming raw stdout. A rename/copy emits
// TWO NUL-terminated names; both are security-sensitive (R2-009).
export function porcelainPaths(raw){
  if(raw==='')return [];
  assert(raw.endsWith('\0'),'incomplete git porcelain -z output');
  const fields=raw.slice(0,-1).split('\0'), paths=[];
  for(let i=0;i<fields.length;i++){
    const field=fields[i];
    assert(field.length>=4&&field[2]===' ','malformed git porcelain record');
    const xy=field.slice(0,2);
    assert(/^[ MADRCU?!]{2}$/.test(xy),'unrecognized git status');
    paths.push(field.slice(3));
    if(/[RC]/.test(xy)){assert(i+1<fields.length,'missing rename/copy source path');paths.push(fields[++i]);}
  }
  return paths;
}
function safeChange(dir,p){
  assert(typeof p==='string'&&p.length>0&&!p.includes('\0'),'invalid git path');
  // Never silently normalize Git paths: Windows may alias whitespace/dots
  // and Unicode format characters, while Git tracks their literal bytes.
  // Reject ambiguous components before checking their sensitive basename.
  const parts=p.split(/[\\/]/);
  for(const part of parts){
    assert(part.length>0&&part!=='.'&&part!=='..','unsafe git path component');
    assert(part===part.trim()&&!/[. ]$/.test(part),
      `ambiguous whitespace or trailing-dot Git path: ${p}`);
    assert(!/[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2800\u3164\uffa0]/u.test(part),
      `unsafe control/format character in Git path: ${p}`);
  }
  const comparable=parts.map(part=>part.normalize('NFKC')).join('/');
  assert(!SENSITIVE_PATH.test(comparable),`refusing to commit sensitive-looking file: ${p}`);
  const root=path.resolve(dir), file=path.resolve(root,p);
  assert(file.startsWith(root+path.sep),'git change outside worktree');
  if(fs.existsSync(file))assert(!fs.lstatSync(file).isSymbolicLink(),`symlink in change: ${p}`);
}
// Existing tests, test discovery/configuration and test scripts are immutable
// to Worker/Remediation. Adding new test cases is allowed; weakening the
// approved baseline is never a permitted side effect of code implementation.
const PROTECTED_TEST_CONFIG=/(^|\/)(?:package(?:-lock)?\.json|pytest\.ini|tox\.ini|pyproject\.toml|setup\.cfg|jest\.config\.[^/]+|vitest\.config\.[^/]+|playwright\.config\.[^/]+|karma\.conf\.[^/]+|tsconfig(?:\.[^/]+)?\.json)$/i;
const TEST_PATH=/(^|\/)(?:tests?|__tests__)(\/|$)|(?:^|\/)(?:test_[^/]+\.py|[^/]+\.(?:test|spec)\.[cm]?[jt]sx?)$/i;
const CONVENTIONAL_CASE=/(?:^|\/)(?:[^/]+\.(?:test|spec)\.[cm]?[jt]sx?|test_[^/]+\.py)$/u;
function baselineTestPath(file,patterns,fallback=TEST_PATH){
  if(!patterns) return fallback.test(file);
  return patterns.some(rule=>{
    const name=rule.includes('/')?file:path.posix.basename(file);
    return process.platform==='win32'?path.posix.matchesGlob(name.toLowerCase(),rule.toLowerCase()):
      path.posix.matchesGlob(name,rule);
  });
}
function rejectTestChange(file,reason){
  throw new ChangeFenceError({outsideAllowedPaths:[],protectedFiles:[file],overLimit:null}, `${reason}: ${file}`);
}
const pinnedReadEnv={GIT_NO_LAZY_FETCH:'1',GIT_ALLOW_PROTOCOL:'file'};
export async function trackedAtCommit(dir,commit,file){
  assert(/^[a-f0-9]{40}$/u.test(commit??''),'test protection requires a frozen commit ID');
  const raw=await must('git',['--no-replace-objects','--literal-pathspecs','ls-tree','--full-tree','-z',commit,'--',file],
    {cwd:dir,env:pinnedReadEnv,quiet:true,raw:true});
  return treeEntries(raw).some(entry=>entry.path===file&&entry.kind!=='tree');
}
async function enforceBaselineTestIntegrity(dir,baseSha,paths,allowProtectedFiles=false,patterns){
  for(const p of paths){
    if(PROTECTED_TEST_CONFIG.test(p)){
      if(!allowProtectedFiles)rejectTestChange(p,'Worker may not alter test scripts/configuration without separate human approval');
      continue;
    }
    if(!baselineTestPath(p,patterns))continue;
    safeChange(dir,p);
    if(await trackedAtCommit(dir,baseSha,p))
      rejectTestChange(p,'Worker may never edit/delete/rename existing tests from the frozen baseline');
  }
}
export async function checkWorkerChanges(dir,patterns,{baseSha,expectedSha,scope,allowSubmodules}={}){
  const raw=await must('git',['--no-optional-locks','status','--porcelain','-z','--untracked-files=all'],{cwd:dir,raw:true});
  const dirty=porcelainPaths(raw),base=baseSha??await head(dir);
  if(scope)await checkScopedChanges(dir,{baseSha:base,expectedSha,scope,allowSubmodules},dirty);
  await enforceBaselineTestIntegrity(dir,base,dirty,Boolean(scope?.allowProtectedFiles)||!scope,patterns);
  return raw!=='';
}
export async function protectedWorkflowPath(dir,relative,patterns,baseSha){
  if(typeof relative!=='string'||!/^([A-Za-z0-9_.-]+\/)*[A-Za-z0-9_.-]+$/u.test(relative)||
    relative.split('/').some(part=>part==='.'||part==='..'))return false;
  if(!baselineTestPath(relative,patterns)&&!PROTECTED_TEST_CONFIG.test(relative))return false;
  safeChange(dir,relative);
  return trackedAtCommit(dir,baseSha??await head(dir),relative);
}
async function validateStaged(dir,gitlinks=new Map()){
  const diff=await must('git',['diff','--cached','--name-only','-z'],{cwd:dir,raw:true});
  for(const p of diff.split('\0').filter(Boolean))safeChange(dir,p);
  const entries=await must('git',['ls-files','--stage','-z'],{cwd:dir,raw:true});
  for(const item of entries.split('\0').filter(Boolean)){
    const match=/^(\d{6}) ([0-9a-f]{40,64}) [0-3]\t([\s\S]*)$/.exec(item);
    assert(match,'malformed git index record');
    const [,mode,id,file]=match;
    safeChange(dir,file);
    assert(mode!=='120000'&&(mode!=='160000'||gitlinks.get(file)===id),
      `symlink/gitlink in index (including inherited base): ${file}`);
  }
}
const LOCKFILE=/(?:^|\/)(?:[^/]+\.lockb?|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.ya?ml|requirements[-_.]lock\.txt)$/iu;

export class ChangeFenceError extends Error {
  constructor(violations,message){
    const {outsideAllowedPaths,protectedFiles,overLimit}=violations;
    const findings=message?[message]:[
      ...(outsideAllowedPaths.length ? ['Outside allowedPaths: '+JSON.stringify(outsideAllowedPaths)] : []),
      ...(protectedFiles.length ? ['Protected files require approval: '+JSON.stringify(protectedFiles)] : []),
      ...(overLimit ? [`maxChangedFiles ${overLimit.limit} exceeded (${overLimit.paths.length}): ${JSON.stringify(overLimit.paths)}`] : []),
    ];
    super(findings.join('\n'));
    this.code='WORKTREE_GUARD_REJECTED';
    this.violations=violations;
    this.findings=findings;
  }
}

function assertChangeFence(dir,scope,paths,gitlinks){
  const files=[...new Set(paths)].sort();
  for(const file of files)safeChange(dir,file);
  const outsideAllowedPaths=files.filter(file=>!scope.allowedPaths.some(rule=>matchesPathRule(file,rule)));
  const protectedFiles=files.filter(file=>gitlinks.has(file)||(!scope.allowProtectedFiles &&
    (LOCKFILE.test(file)||PROTECTED_TEST_CONFIG.test(file)||scope.protectedFiles.some(rule=>matchesPathRule(file,rule)))));
  const overLimit=files.length>scope.maxChangedFiles ? {limit:scope.maxChangedFiles,paths:files} : null;
  if(outsideAllowedPaths.length||protectedFiles.length||overLimit)
    throw new ChangeFenceError({outsideAllowedPaths,protectedFiles,overLimit});
}

async function changedPaths(dir,from,to){
  const raw=await must('git',['diff','--no-renames','--name-only','-z',from,to,'--'],{cwd:dir,raw:true});
  return raw.split('\0').filter(Boolean);
}

async function recordCommitDiffCheck(dir,baseSha,commit,record){
  if(!record||baseSha===commit)return;
  const args=['diff','--check','--no-ext-diff','--no-textconv',baseSha,commit,'--'];
  const result=await execArgv('git',args,{cwd:dir,quiet:true,
    env:{GIT_NO_LAZY_FETCH:'1',GIT_ALLOW_PROTOCOL:'file',GIT_NO_REPLACE_OBJECTS:'1'}});
  const sample=text=>result.truncated?'[OUTPUT LIMIT EXCEEDED]':redactCredentials(text).slice(0,4096);
  record({argv:['git',...args],baseSha,commit,code:result.code,
    timedOut:result.timedOut,truncated:result.truncated,stdout:sample(result.stdout),stderr:sample(result.stderr)});
  assert(result.code===0&&!result.timedOut&&!result.truncated,'Controller git diff --check failed');
}

async function checkScopedChanges(dir,{scope,baseSha,expectedSha,allowSubmodules},dirty){
  const committed=(await must('git',['log','--format=','--name-only','--no-renames','-z',
    `${baseSha}..${expectedSha}`,'--'],{cwd:dir,raw:true})).split('\0').filter(Boolean);
  const gitlinks=approvedGitlinks(dir,baseSha,{allowSubmodules});
  assertChangeFence(dir,scope,[...committed,...dirty],gitlinks);
  return {committed,gitlinks};
}

async function commitScopedWorktree(dir,tag,{scope,baseSha,expectedSha,baselineTestPatterns,allowSubmodules},raw,onDiffCheck){
  assert([baseSha,expectedSha].every(sha=>/^[a-f0-9]{40}$/u.test(sha)), 'pre-commit fence requires frozen Git object IDs');
  const [headSha,headRef,worktreeRoot]=(await git(dir,'rev-parse','HEAD','--symbolic-full-name','HEAD','--show-toplevel')).split(/\r?\n/u);
  assert(headSha===expectedSha&&headRef==='HEAD'&&path.relative(dir,worktreeRoot)==='',
    'pre-commit fence requires the exact detached task worktree');
  const dirty=porcelainPaths(raw);
  const {committed,gitlinks}=await checkScopedChanges(dir,{scope,baseSha,expectedSha,allowSubmodules},dirty);
  await enforceBaselineTestIntegrity(dir,baseSha,dirty,scope.allowProtectedFiles,baselineTestPatterns);
  if(!raw){await validateStaged(dir,gitlinks);return expectedSha;}
  await git(dir,'add','--all');
  await validateStaged(dir,gitlinks);
  const tree=await git(dir,'write-tree');
  const staged=await changedPaths(dir,expectedSha,tree);
  assertChangeFence(dir,scope,[...committed,...staged],gitlinks);
  await enforceBaselineTestIntegrity(dir,baseSha,staged,scope.allowProtectedFiles,baselineTestPatterns);
  // Commit the inspected immutable tree. A later index mutation cannot enter it.
  const snapshot=await must('git',['ls-tree','-r','-z',tree],{cwd:dir,raw:true});
  for(const {mode,kind,oid,path:file} of treeEntries(snapshot)){
    assert((kind==='blob'&&['100644','100755'].includes(mode))||
      (mode==='160000'&&kind==='commit'&&gitlinks.get(file)===oid),
    'symlink/gitlink or unsupported entry in candidate tree');
    safeChange(dir,file);
  }
  if(!staged.length){assert(await isClean(dir),'worktree remains dirty after freeze');return expectedSha;}
  const next=await git(dir,'-c','user.name=P1 Controller','-c','user.email=p1@localhost',
    'commit-tree',tree,'-p',expectedSha,'-m',`P1 ${tag}`);
  await recordCommitDiffCheck(dir,expectedSha,next,onDiffCheck);
  await git(dir,'update-ref','--no-deref','HEAD',next,expectedSha);
  try{assert(await isClean(dir),'worktree remains dirty after freeze');}
  catch(error){
    try{await git(dir,'update-ref','--no-deref','HEAD',expectedSha,next);}
    catch(restoreError){throw new AggregateError([error,restoreError],'frozen Worker HEAD needs reconciliation');}
    throw error;
  }
  return next;
}

export async function commitWorktree(dir,tag,policy,{onDiffCheck,baseSha}={}) {
  const raw=await must('git',['status','--porcelain','-z','--untracked-files=all'],{cwd:dir,raw:true});
  if(policy)return commitScopedWorktree(dir,tag,policy,raw,onDiffCheck);
  const previous=await head(dir),baseline=baseSha??previous;
  const paths=porcelainPaths(raw);
  for(const p of paths)safeChange(dir,p);
  await enforceBaselineTestIntegrity(dir,baseline,paths);
  if(raw) {
    await git(dir,'add','--all');
    // Inspect the actual index before commit. A rename's source and destination
    // were validated above, and the post-add scan detects newly staged paths.
    const after=await must('git',['status','--porcelain','-z','--untracked-files=all'],{cwd:dir,raw:true});
    for(const p of porcelainPaths(after))safeChange(dir,p);
    await enforceBaselineTestIntegrity(dir,baseline,porcelainPaths(after));
    await validateStaged(dir);
    await must('git',['-c','user.name=P1 Controller','-c','user.email=p1@localhost','commit','-m',`P1 ${tag}`],{cwd:dir});
  }
  await validateStaged(dir); // Includes clean worktrees with unsafe inherited index.
  assert(await isClean(dir),'worktree remains dirty after freeze');
  const commit=await head(dir);
  await recordCommitDiffCheck(dir,previous,commit,onDiffCheck);
  return commit;
}
export async function assertUnchanged(dir,sha){
  assert(await head(dir)===sha,'commit changed during read-only/test stage');
  assert(await isClean(dir),'worktree changed during read-only/test stage');
}
// Supply read-only seats with commit objects and a bounded diff without opening
// their shell or requiring access to a linked worktree's external gitdir.
export async function rollbackWorker(repo,dir,sha,{target=sha}={}){
  const same=(a,b)=>path.relative(path.resolve(a),path.resolve(b))==='';
  assert(/^[a-f0-9]{40}$/u.test(sha)&&!same(repo,dir)&&same(fs.realpathSync(dir),dir)&&
    same(await git(dir,'rev-parse','--show-toplevel'),dir),'unsafe Worker rollback target');
  const common=await git(dir,'rev-parse','--path-format=absolute','--git-common-dir');
  const source=await git(repo,'rev-parse','--path-format=absolute','--git-common-dir');
  assert(same(common,source)&&await head(dir)===sha,'Worker rollback must bind its original Git checkout and commit');
  if(target!==sha){
    assert(/^[a-f0-9]{40}$/u.test(target)&&await git(dir,'rev-parse','--symbolic-full-name','HEAD')==='HEAD',
      'stage rollback requires the Controller detached worktree and a full object ID');
    await git(dir,'merge-base','--is-ancestor',target,sha);
    await assertUnchanged(dir,sha);
    await git(dir,'switch','--detach',target);
  }
  await git(dir,'restore',`--source=${target}`,'--staged','--worktree','--','.');
  await git(dir,'clean','-fdx','--','.');
  await assertUnchanged(dir,target);
  assert(!(await git(dir,'status','--porcelain','--ignored=matching','--untracked-files=all')),
    'Worker rollback left ignored or untracked files');
}

export async function reviewEvidence(dir,baseSha,currentSha,review,{includeParent=false}={}){
  assert([baseSha,currentSha].every(sha=>/^[a-f0-9]{40}$/.test(sha??'')),
    'review evidence requires frozen Git commits');
  const run=(argv,options={})=>must('git',['--no-replace-objects',...argv],{cwd:dir,quiet:true,
    env:{GIT_NO_LAZY_FETCH:'1',GIT_ALLOW_PROTOCOL:'file'},...options});
  assert(await run(['rev-parse','HEAD'])===currentSha,'review evidence checkout HEAD differs from frozen commit');
  const ancestry=await run(['rev-list','--parents','-n','1',currentSha,'--']);
  const [measuredSha,...parents]=ancestry.split(' ');
  assert(measuredSha===currentSha&&parents.every(sha=>/^[a-f0-9]{40}$/.test(sha)),
    'review evidence commit lineage mismatch');
  const limits=reviewLimits(review);
  const readDiff=async fromSha=>{
    const diffArgs=['--no-ext-diff','--no-textconv','--no-color','--no-renames',fromSha,currentSha,'--'];
    const [names,stats]=await Promise.all([
      run(['diff','--name-status','-z',...diffArgs],{raw:true}),
      run(['diff','--numstat','-z',...diffArgs],{raw:true}),
    ]);
    const fileChanges=reviewFiles(names,stats);
    const material=reviewMaterial(fileChanges,limits);
    await run(['diff','--unified=3',...diffArgs],{onStdout:material.consume});
    return {...material.finish(),...(includeParent?{fileChanges}:{})};
  };
  const evidence={baseSha,currentSha,parents,...await readDiff(baseSha)};
  const [parentSha]=parents; // Controller work is based on the first parent.
  if(includeParent&&currentSha!==baseSha&&parentSha&&parentSha!==baseSha)
    evidence.parentDiff={baseSha:parentSha,currentSha,...await readDiff(parentSha)};
  return evidence;
}
// Tester runs only in an isolated throwaway checkout. Preserve every tracked
// file exactly; allow only NEW conventional test cases, never test harness config.
export const TEST_CHECKOUT_STATUS=Object.freeze(['git','--no-optional-locks','status','--porcelain','-z','--untracked-files=all']);

export async function assertTestWorkspace(dir,commit,patterns){
  assert(await head(dir)===commit,'Tester checkout HEAD changed');
  const [bin,...args]=TEST_CHECKOUT_STATUS;
  return testCasesInStatus(dir,await must(bin,args,{cwd:dir,raw:true}),patterns);
}

export async function inspectTestCheckout(dir,commit,patterns){
  const checkoutPath=fs.realpathSync(dir);
  const [bin,...args]=TEST_CHECKOUT_STATUS;
  const [objects,location,stdout]=await Promise.all([
    git(checkoutPath,'--no-replace-objects','rev-parse','HEAD','HEAD^{tree}'),
    git(checkoutPath,'rev-parse','--show-toplevel','--symbolic-full-name','HEAD'),
    must(bin,args,{cwd:checkoutPath,raw:true}),
  ]);
  const [commitSha,treeSha]=objects.split(/\r?\n/u);
  const [root,ref]=location.split(/\r?\n/u);
  assert(commitSha===commit&&/^[a-f0-9]{40}$/u.test(treeSha),'Tester checkout commit or tree mismatch');
  assert(ref==='HEAD'&&path.relative(checkoutPath,root)==='',
    'Tester receipt requires the root of its detached checkout');
  return {checkoutPath,commitSha,treeSha,cleanWorktree:stdout==='',
    status:{argv:TEST_CHECKOUT_STATUS,code:0,stdout},addedTests:testCasesInStatus(checkoutPath,stdout,patterns)};
}

function testCasesInStatus(dir,raw,patterns){
  const files=[];
  for(const field of raw.split('\0').filter(Boolean)){
    assert(field.startsWith('?? '),'Tester changed a tracked/staged file; TEST_ONLY violation');
    const p=field.slice(3);safeChange(dir,p);
    assert(baselineTestPath(p,patterns,CONVENTIONAL_CASE)&&!PROTECTED_TEST_CONFIG.test(p),
      'Tester may add only new independent test case files: '+p);
    const full=path.resolve(dir,p);
    assert(fs.lstatSync(full).isFile()&&!fs.lstatSync(full).isSymbolicLink(),
      'Tester added nonregular test file');
    const content=fs.readFileSync(full,'utf8');
    assert(Buffer.byteLength(content)<=512000,'Tester added oversized test case');
    files.push({path:p,sha256:sha256(content)});
  }
  return files.sort((a,b)=>a.path.localeCompare(b.path));
}
const CONTROL_FILES=['config/bridge.json','scripts/runner.mjs'];
function controlHashes(root){
  return CONTROL_FILES.map(relative=>{
    const file=path.resolve(root,relative);
    try {
      const stat=fs.lstatSync(file);
      assert(stat.isFile()&&path.relative(file,fs.realpathSync(file))==='','redirected control file');
      return createHash('sha256').update(fs.readFileSync(file)).digest('hex');
    } catch {
      throw new Error(`TEST_CONTROL_INTEGRITY: cannot verify ${relative}`);
    }
  });
}

function validateTestArgv(argv,label){
  assert(Array.isArray(argv)&&argv.length>0&&argv.every(arg=>typeof arg==='string'&&arg.length>0&&
    !arg.includes('\0')),`${label}: invalid test argv`);
  assert(!credentialRules(argv.join(' ')).length,`${label}: credentials are forbidden in test argv`);
}

async function testCheckpointVerifier(dir,{sha,patterns,addedTests}){
  const options={cwd:dir,env:pinnedReadEnv,quiet:true,raw:true};
  const [raw,index]=await Promise.all([
    must('git',['--no-replace-objects','ls-tree','-rz',sha],options),
    must('git',['ls-files','-t','-z'],options),
  ]);
  const sparsePaths=new Set(index.split('\0').filter(entry=>entry.startsWith('S ')).map(entry=>entry.slice(2)));
  const paths=[...treeEntries(raw).filter(entry=>entry.kind==='blob').map(entry=>entry.path),
    ...addedTests.map(test=>test.path)];
  const fingerprint=file=>{
    const full=path.join(dir,file);
    try{
      const stat=fs.lstatSync(full);
      if(stat.isFile()&&path.relative(full,fs.realpathSync(full))==='')
        return `${stat.mode & 0o111}:${createHash('sha256').update(fs.readFileSync(full)).digest('hex')}`;
    }catch(error){
      if(error.code!=='ENOENT')throw error;
      if(sparsePaths.has(file))return null;
    }
    throw new Error(`TEST_CHECKOUT_INTEGRITY: checkpoint file missing or redirected: ${file}`);
  };
  const exams=sha256(addedTests);
  const verifyExams=async()=>assert(sha256(await assertTestWorkspace(dir,sha,patterns))===exams,
    'TEST_CHECKOUT_INTEGRITY: independent exam files changed');
  await verifyExams();
  const before=paths.map(fingerprint);
  return async()=>{
    for(const [index,file] of paths.entries())
      assert(before[index]===fingerprint(file),`TEST_CHECKOUT_INTEGRITY: checkpoint file changed: ${file}`);
    await verifyExams();
  };
}

export async function testRun(dir,commands,taskStore,taskId,prefix,{bindCheckout=false,controlRoot=null,checkpoint=null}={}){
  const all=[], baseline=controlRoot?controlHashes(controlRoot):null;
  const verifyCheckout=checkpoint?await testCheckpointVerifier(dir,checkpoint):null;
  const verifyControls=()=>{
    if(!baseline)return;
    const current=controlHashes(controlRoot);
    for(const [index,relative] of CONTROL_FILES.entries())
      assert(current[index]===baseline[index],`TEST_CONTROL_INTEGRITY: ${relative} changed around frozen test execution`);
  };
  for (let i=0;i<commands.length;i++) {
    const argv=commands[i];
    validateTestArgv(argv,'frozen test command');
    verifyControls();
    let result;
    // Only sanitized evidence is persisted. The Runner stream would record raw chunks.
    try{result=await execArgv(argv[0],argv.slice(1),{cwd:dir,timeoutMs:15*60*1000,quiet:true});}
    finally{
      verifyControls();
      if(verifyCheckout)await verifyCheckout();
    }
    const sample=text=>result.truncated?'[OUTPUT LIMIT EXCEEDED]':redactCredentials(text);
    const log=taskStore.artifact(taskId,`${prefix}-test-${i+1}.json`,{argv,code:result.code,
      stdout:sample(result.stdout),stderr:sample(result.stderr),timedOut:result.timedOut,truncated:result.truncated,
      ...(bindCheckout?{checkoutPath:dir}:{})});
    all.push({argv,code:result.code,logSha256:log.sha256,logPath:log.path,ok:result.code===0&&!result.timedOut&&!result.truncated});
    if(!all.at(-1).ok)break;
  }
  return {pass:all.length===commands.length&&all.every(x=>x.ok),receipts:all};
}
export async function makeTestCheckout(repo,sha,dir,profile) {
  assert(!fs.existsSync(dir),'test checkout already exists');
  fs.mkdirSync(path.dirname(dir),{recursive:true,mode:0o700});
  await addDetachedWorktree(repo,dir,sha,profile);
  assert(await head(dir)===sha,'test checkout SHA mismatch');
  return dir;
}

const ADMISSION_ENTRY_LIMIT=20_000;
const LFS_SIGNATURE='^version https://(git-lfs|hawser)[.]github[.]com/spec/v1';

function approvedGitlinks(repo,commit,profile){
  if(profile?.allowSubmodules!==true)return new Map();
  return new Map(treeEntries(p0GitSync(repo,'ls-tree','-rz',commit)).filter(entry=>entry.mode==='160000')
    .map(entry=>[entry.path,entry.oid]));
}

function hasLfsPointers(repo,commit){
  const result=spawnSync(process.env.PASEO_V3_GIT??'git',['--no-optional-locks','--no-replace-objects',
    '-c','core.fsmonitor=false','-c','grep.recurseSubmodules=false','-C',repo,'grep','-l','-z','--no-textconv',
    '-E','-e',LFS_SIGNATURE,commit,'--'],{env:childEnv({GIT_NO_LAZY_FETCH:'1',GIT_ALLOW_PROTOCOL:'file'}),
    stdio:['ignore','pipe','pipe'],windowsHide:true,maxBuffer:16*1024*1024,timeout:15_000});
  assert(!result.error&&[0,1].includes(result.status),'Gate 0.1: cannot inspect baseline LFS pointers');
  if(result.status===1)return false;
  const names=new TextDecoder('utf-8',{fatal:true}).decode(result.stdout).split('\0').filter(Boolean);
  for(const name of names){
    assert(name.startsWith(commit+':'),'Gate 0.1: invalid Git LFS candidate');
    if(Number(p0GitSync(repo,'cat-file','-s',name).toString('ascii').trim())>1024)continue;
    const pointer=p0GitSync(repo,'cat-file','blob',name).toString('utf8');
    if(/^version https:\/\/(?:git-lfs|hawser)\.github\.com\/spec\/v1\r?\n/u.test(pointer)&&
      /^oid sha256:[a-f0-9]{64}\r?$/mu.test(pointer)&&/^size [0-9]+\r?$/mu.test(pointer))return true;
  }
  return false;
}

function executableExists(bin,cwd){
  const executable=commandExecutable(bin);
  const direct=path.isAbsolute(executable)||/[\\/]/u.test(executable);
  const isWindows=process.platform==='win32';
  const locations=direct?[path.resolve(cwd,executable)]:(process.env.PATH??'').split(path.delimiter)
    .filter(Boolean).map(directory=>path.resolve(cwd,directory.replace(/^"|"$/gu,''),executable));
  return locations.some(location=>{
    const candidates=isWindows&&!path.extname(location)?[location+'.exe',location+'.com']:[location];
    return candidates.some(file=>{
      if(isWindows&&!/\.(?:exe|com)$/iu.test(file))return false;
      try{fs.accessSync(file,fs.constants.X_OK);return fs.statSync(file).isFile();}
      catch{return false;}
    });
  });
}

export function preflightRepository({repo,baseRef},profile,tests,{needsP0=true}={}){
  const baseline=()=>{
    const head=p0GitSync(repo,'rev-parse','HEAD^{commit}').toString('ascii').trim();
    const ref=p0GitSync(repo,'rev-parse','--symbolic-full-name','HEAD').toString('utf8').trim();
    assert(head===baseRef&&ref===(profile.baseBranch===null?'HEAD':`refs/heads/${profile.baseBranch}`),
      'Gate 0.1: repository branch or SHA differs from the admitted baseline');
  };
  baseline();
  const entries=treeEntries(p0GitSync(repo,'ls-tree','-rz',baseRef));
  assert(entries.length<=ADMISSION_ENTRY_LIMIT,
    `Gate 0.1: ${entries.length} tracked entries exceed the remote limit of ${ADMISSION_ENTRY_LIMIT}`);
  const links=entries.filter(entry=>entry.mode==='160000');
  if(links.length){
    assert(profile.allowSubmodules===true,'Gate 0.1: Git submodules require Profile allowSubmodules=true');
    assert(!needsP0||(profile.p0.transportMode==='snapshot_delta'&&
      links.every(entry=>snapshotExcludes(entry.path,profile.p0.excludePaths))),
    'Gate 0.1: P0 requires snapshot_delta exclusions for every approved submodule path');
  }
  assert(profile.allowLfs===true||!hasLfsPointers(repo,baseRef),
    'Gate 0.1: Git LFS pointers require Profile allowLfs=true');
  for(const [layer,commands] of [['Gate A',tests?.commands],...['smoke','canary','regression']
    .map(name=>['Gate B '+name,tests?.gateB?.[name]])]){
    assert(Array.isArray(commands)&&commands.length>0,`Gate 0.1: ${layer} test commands are empty`);
    for(const [index,argv] of commands.entries()){
      const label=`Gate 0.1: ${layer} command ${index+1}`;
      validateTestArgv(argv,label);
      assert(executableExists(argv[0],repo),`${label} executable does not resolve to a runnable file`);
    }
  }
  baseline();
}

export function p0TreeSync(repo,commit){
  assert(typeof commit==='string'&&/^[a-f0-9]{40}$/u.test(commit),'P0 requires an exact commit object ID');
  const tree=p0GitSync(repo,'rev-parse','--verify',commit+'^{tree}').toString('ascii').trim();
  assert(/^[a-f0-9]{40}$/u.test(tree),'P0 Git tree object ID is invalid');
  return tree;
}

export function p0GitSync(repo,...args){
  return readGitSync(repo,['--no-replace-objects','-c','core.fsmonitor=false',...args],true);
}

function syncGit(repo,...args){return readGitSync(repo,args,false);}

function readGitSync(repo,args,quiet){
  assert(typeof repo==='string'&&fs.existsSync(repo),'Git repository missing');
  const bin=process.env.PASEO_V3_GIT??'git';
  const argv=['--no-optional-locks','-C',repo,...args];
  const options={encoding:quiet?null:'utf8',env:childEnv(quiet?{GIT_NO_LAZY_FETCH:'1',GIT_ALLOW_PROTOCOL:'file'}:{}),
    windowsHide:true,timeout:15000,maxBuffer:(quiet?16:1)*1024*1024};
  const log=(process.env.PASEO_V3_LITE==='1'||process.env.PASEO_V3_FULL==='1')?process.env.PASEO_V3_TASK_LOG:null;
  if(quiet){
    try{return execFileSync(bin,argv,{...options,stdio:['ignore','pipe','pipe']});}
    catch{throw new Error('P0 Git object readback failed');}
  }
  if(!log)return execFileSync(bin,argv,{...options,stdio:['ignore','pipe','pipe']}).trim();
  const capture=`${log}.git-${randomUUID()}.tmp`;
  const file=fs.openSync(capture,'wx');
  let err;
  try{
    err=fs.openSync(log,'a');
    fs.writeSync(err,`\n[git sync ${args[0]} stderr]\n`);
    const child=spawnSync(bin,argv,{...options,stdio:['ignore',file,err]});
    const output=fs.readFileSync(capture);
    fs.writeSync(err,`\n[git sync ${args[0]} stdout]\n`);
    fs.writeSync(err,output);
    if(child.error)throw child.error;
    assert(child.status===0,`git ${args[0]} exited ${child.status}`);
    return output.toString('utf8').trim();
  }finally{
    if(err!==undefined)fs.closeSync(err);
    fs.closeSync(file);
    fs.rmSync(capture,{force:true});
  }
}
// A synchronous trust boundary for human approval/recovery. No model calls,
// no network and no writes. Checks real Git object, ancestry and exact HEAD.
export function verifyCommitEvidenceSync(repo,baseSha,commitSha,worktree,previousSha=null){
  const valid=sha=>typeof sha==='string'&&/^[0-9a-f]{40}$/.test(sha);
  assert(valid(baseSha)&&valid(commitSha),'Git SHA must be a full 40-char object ID');
  try{
    syncGit(repo,'cat-file','-e',baseSha+'^{commit}');
    syncGit(repo,'cat-file','-e',commitSha+'^{commit}');
    assert(syncGit(repo,'rev-parse',baseSha+'^{commit}')===baseSha,
      'approved base SHA is not a commit');
    assert(syncGit(repo,'rev-parse',commitSha+'^{commit}')===commitSha,
      'final SHA is not a commit');
    syncGit(repo,'merge-base','--is-ancestor',baseSha,commitSha);
    if(previousSha!==null){
      assert(valid(previousSha),'previous Git SHA must be full 40 characters');
      syncGit(repo,'merge-base','--is-ancestor',previousSha,commitSha);
    }
    assert(typeof worktree==='string'&&fs.existsSync(worktree),
      'approved worktree missing');
    assert(syncGit(worktree,'rev-parse','HEAD')===commitSha,
      'final SHA does not match exact worktree HEAD');
    return {baseSha,commitSha};
  }catch(e){
    throw new Error('Git commit existence, ancestry or worktree HEAD unverified: '+
      String(e.message).slice(0,200));
  }
}
