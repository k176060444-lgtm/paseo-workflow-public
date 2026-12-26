import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';

const objectId = /^[0-9a-f]{40}$/u;

export function treeEntries(raw) {
  if(typeof raw!=='string'){
    raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(raw);
  }
  if(!raw)return [];
  assert(raw.endsWith('\0'),'incomplete P0 tree listing');
  return raw.slice(0,-1).split('\0').map(row=>{
    const match=/^(\d{6}) (blob|tree|commit) ([a-f0-9]{40})\t([\s\S]+)$/u.exec(row);
    assert(match,'invalid P0 tree entry');
    const [,mode,kind,oid,path]=match;
    return {mode,kind,oid,path};
  });
}

function excludeGlob(rule) {
  const pattern=rule.replace(/\/$/u,'').split('/').map(segment=>{
    if(segment==='**')return '(?:[^/]+/)*';
    return [...segment].map(c=>c==='*'?'[^/]*':c==='?'?'[^/]':c.replace(/[.\\^$+()]/gu,'\\$&')).join('')+'/';
  }).join('');
  return new RegExp('^'+pattern,'u');
}

export function snapshotExcludes(file, rules) {
  return rules.some(rule=>excludeGlob(rule).test(file+'/'));
}

function gitObject(type, data) {
  const oid=createHash('sha1').update(`${type} ${data.length}\0`).update(data).digest('hex');
  return {type,data,oid};
}

// Calculate the exact SHA-1 Git tree without mutating the source or the ledger
// replay environment. Preserve unchanged subtrees and Git's byte ordering.
function filteredTree(original, entries, rules, objects) {
  const excluded=entries.filter(entry=>rules.some(rule=>rule.test(entry.path+'/')));
  if(!excluded.length)return {tree:original,excluded:[]};
  const omitted=new Set(excluded.map(entry=>entry.path));
  const dirs=new Map([['',[]]]);
  for(const entry of entries){
    const dir=entry.path.slice(0,Math.max(0,entry.path.lastIndexOf('/')));
    if(!dirs.has(dir))dirs.set(dir,[]);
    dirs.get(dir).push({...entry,name:entry.path.slice(dir?dir.length+1:0)});
  }
  const visit=(dir,previous)=>{
    const parts=[];
    const children=dirs.get(dir)??[];
    for(const entry of children){
      if(omitted.has(entry.path))continue;
      const isTree=entry.kind==='tree';
      const oid=isTree?visit(entry.path,entry.oid):entry.oid;
      if(oid)parts.push(Buffer.from(`${isTree?'40000':entry.mode} ${entry.name}\0`),Buffer.from(oid,'hex'));
    }
    if(dir&&children.length&&!parts.length)return null;
    // ls-tree lists direct children in Git tree order, including tree suffixes.
    const object=gitObject('tree',Buffer.concat(parts));
    if(object.oid!==previous)objects.set(object.oid,object);
    return object.oid;
  };
  return {tree:visit('',original),excluded:excluded.filter(entry=>entry.kind!=='tree'||!dirs.get(entry.path)?.length)
    .map(entry=>entry.path).sort()};
}

export function snapshotPlan({baselineSha,commit,baselineTree,originalTree,baselineEntries=[],finalEntries=[],excludePaths}) {
  assert([baselineSha,commit,baselineTree,originalTree].every(sha=>objectId.test(sha??'')),'invalid P0 snapshot source');
  const rules=excludePaths.map(excludeGlob), objects=new Map();
  const before=filteredTree(baselineTree,baselineEntries,rules,objects);
  const after=filteredTree(originalTree,finalEntries,rules,objects);
  const identity='Paseo P0 <snapshot@paseo.invalid> 0 +0000';
  const makeCommit=(tree,original,parent)=>gitObject('commit',Buffer.from(`tree ${tree}\n${parent?`parent ${parent}\n`:''}`+
    `author ${identity}\ncommitter ${identity}\n\nPaseo P0 snapshot of ${original}\n`));
  const baseline=makeCommit(before.tree,baselineSha), final=makeCommit(after.tree,commit,baseline.oid);
  for(const entry of [baseline,final])objects.set(entry.oid,entry);
  return {objects, fields:{originalBaselineSha:baselineSha,originalFinalSha:commit,originalTreeSha:originalTree,
    snapshotBaselineSha:baseline.oid,snapshotFinalSha:final.oid,snapshotBaselineTreeSha:before.tree,
    tree:after.tree,excludedPaths:{baseline:before.excluded,final:after.excluded}}};
}
