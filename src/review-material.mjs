import assert from 'node:assert/strict';
import {StringDecoder} from 'node:string_decoder';
import {credentialRules,safeCredentialPath} from './credential-guard.mjs';

function records(value) {
  if(!value)return [];
  assert(value.endsWith('\0'),'incomplete Git review file list');
  return value.slice(0,-1).split('\0');
}

function lineCount(value) {
  if(value==='-')return null; // Git's numstat marks binary files with '-'.
  assert(/^\d+$/u.test(value)&&Number.isSafeInteger(Number(value)),'invalid Git review line count');
  return Number(value);
}

export function reviewFiles(names,stats) {
  const fields=records(names), rows=records(stats);
  assert(fields.length===rows.length*2,'Git review file list and line counts differ');
  return rows.map((row,i)=>{
    const match=/^(-|\d+)\t(-|\d+)\t([\s\S]+)$/u.exec(row);
    const [status,file]=fields.slice(i*2,i*2+2);
    assert(match&&match[3]===file&&/^[A-Z](?:\d+)?$/u.test(status),'invalid Git review file entry');
    return {path:safeCredentialPath(file),status,added:lineCount(match[1]),deleted:lineCount(match[2])};
  });
}

export function reviewMaterial(files,{maxPatchChars,maxFileListChars}) {
  const decoder=new StringDecoder('utf8'), marker='\ndiff --git ';
  const patch=[], preview=[], omitted=new Set(), hidden=new Set();
  let patchLength=0,fileLength=0,listComplete=true,diffComplete=true,index=-1;
  let pending='\n', section='', overlap='', overLimit=false,sensitive=false;
  const append=text=>{
    if(index<0){assert(text===''||text==='\n','invalid Git review patch header');return;}
    const scan=overlap+text;
    sensitive||=credentialRules(scan).length>0;
    overlap=scan.slice(-1024);
    if(overLimit||sensitive)return;
    overLimit=patchLength+section.length+text.length>maxPatchChars;
    section=overLimit?'':section+text;
  };
  const endSection=()=>{
    if(index<0)return;
    const file=files[index];
    if(overLimit||sensitive){
      diffComplete=false;
      omitted.add(index);
      if(sensitive)hidden.add(file.path);
    }else{
      patch.push(section);
      patchLength+=section.length;
    }
    section=''; overlap=''; overLimit=false; sensitive=false;
  };
  const consume=(text,done=false)=>{
    const data=pending+text;
    let from=0, at;
    while((at=data.indexOf(marker,from))!==-1){
      append(data.slice(from,at+1));
      endSection();
      assert(++index<files.length,'Git review patch contains an unexpected file');
      from=at+1;
    }
    const stop=done?data.length:Math.max(from,data.length-marker.length+1);
    append(data.slice(from,stop));
    pending=data.slice(stop);
  };
  return {
    consume:buffer=>consume(decoder.write(buffer)),
    finish(){
      consume(decoder.end(),true);
      endSection();
      assert(index+1===files.length,'Git review patch omits a file');
      for(const [i,file] of files.entries()){
        const display=/[\x00-\x1f\x7f]/u.test(file.path)?JSON.stringify(file.path):file.path;
        const line=`${file.status}\t${display}`;
        const length=line.length+(preview.length?1:0);
        if(fileLength+length>maxFileListChars){listComplete=false;omitted.add(i);}
        else {preview.push(line);fileLength+=length;}
      }
      return {files:preview.join('\n'),filesComplete:listComplete,patch:patch.join(''),patchComplete:diffComplete,
        ...(omitted.size?{fileChanges:files,TRUNCATED_FILES:[...new Set(files.filter((_,i)=>omitted.has(i)).map(f=>f.path))]}:{}),
        ...(hidden.size?{REDACTED_FILES:[...hidden]}:{})};
    },
  };
}
